"""
Snapshot module for CipherTrap.

Creates encrypted, integrity-verified backups ("snapshots") of a monitored
folder. Each snapshot stores:
- The encrypted bytes of every file (AES-256-GCM via crypto_utils)
- A manifest listing every file's original SHA-256 hash and relative path
- The manifest itself is hashed, so tampering with the manifest (e.g.
  swapping which hash belongs to which file) is also detectable

This is intentionally simple (no delta/incremental snapshots) to keep the
MVP scope manageable -- each snapshot is a full copy.
"""

from __future__ import annotations

import json
import time
import uuid
import hmac
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.config import EXTERNAL_VAULT_DIR

from core.crypto_utils import (
    decrypt_file_with_password,
    encrypt_file,
    generate_salt,
    sha256_hash,
    sha256_hash_file,
    derive_key,
)


@dataclass
class SnapshotManifest:
    snapshot_id: str
    created_at: float
    source_folder: str
    files: dict[str, str]  # relative_path -> original sha256 hash

    def as_dict(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "created_at": self.created_at,
            "source_folder": self.source_folder,
            "files": self.files,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SnapshotManifest":
        return cls(**data)


def create_snapshot(
    source_folder: str | Path,
    vault_folder: str | Path,
    password: str,
    *,
    exclude_names: set[str] | None = None,
) -> SnapshotManifest:
    """
    Create an encrypted snapshot of every file in `source_folder`, storing
    the encrypted copies + manifest inside `vault_folder`.

    `exclude_names` can be used to skip honeyfiles or other files that
    shouldn't be part of the "clean" backup.
    """
    source = Path(source_folder).expanduser().resolve()
    vault = Path(vault_folder).expanduser().resolve()
    exclude_names = exclude_names or set()
    external_vault = EXTERNAL_VAULT_DIR.expanduser().resolve() if EXTERNAL_VAULT_DIR else None
    if external_vault and (external_vault == vault or vault in external_vault.parents or external_vault in vault.parents):
        raise ValueError("External vault must be a separate directory from the local vault.")

    if not source.is_dir():
        raise NotADirectoryError(f"{source} is not a directory")

    snapshot_id = f"snap_{uuid.uuid4().hex[:12]}"
    snapshot_dir = vault / snapshot_id
    snapshot_dir.mkdir(parents=True, exist_ok=False)

    file_hashes: dict[str, str] = {}
    # One slow key derivation per snapshot; each file still gets its own nonce.
    salt = generate_salt()
    key = derive_key(password, salt)

    try:
        for file_path in source.rglob("*"):
            # Never follow symlinks: a monitored folder may contain links to
            # secrets outside its boundary. Also avoid backing up the vault itself
            # when a user configures it beneath the source folder.
            if file_path.is_symlink() or not file_path.is_file():
                continue
            resolved_file = file_path.resolve(strict=True)
            if source != resolved_file and source not in resolved_file.parents:
                continue
            if vault == resolved_file or vault in resolved_file.parents:
                continue
            if external_vault and (external_vault == resolved_file or external_vault in resolved_file.parents):
                continue
            if file_path.name in exclude_names:
                continue

            relative_path = file_path.relative_to(source)
            plaintext = file_path.read_bytes()
            original_hash = sha256_hash(plaintext)
            file_hashes[str(relative_path)] = original_hash

            # Encrypt and write to the vault, preserving folder structure but
            # storing as .enc files so plaintext extensions aren't leaked.
            encrypted_path = snapshot_dir / (str(relative_path) + ".enc")
            encrypted_path.parent.mkdir(parents=True, exist_ok=True)

            blob = encrypt_file(plaintext, key, salt=salt).to_bytes()
            encrypted_path.write_bytes(blob)

        manifest = SnapshotManifest(
            snapshot_id=snapshot_id,
            created_at=time.time(),
            source_folder=str(source),
            files=file_hashes,
        )

        manifest_path = snapshot_dir / "manifest.json"
        manifest_json = json.dumps(manifest.as_dict(), sort_keys=True)
        manifest_path.write_text(manifest_json)

        # Store a signed hash of the manifest alongside it for tamper detection
        # Authenticate the manifest with a password-derived key. Unlike a plain
        # adjacent SHA-256 file, an HMAC cannot be regenerated without the vault password.
        manifest_salt = os.urandom(16)
        manifest_key = derive_key(password, manifest_salt)
        manifest_mac = hmac.new(manifest_key, manifest_json.encode("utf-8"), "sha256").hexdigest()
        (snapshot_dir / "manifest.hmac.json").write_text(json.dumps({
            "version": 1,
            "salt": manifest_salt.hex(),
            "hmac": manifest_mac,
        }, sort_keys=True))
        # Keep legacy digest as a non-authenticating compatibility checksum only.
        manifest_hash_path = snapshot_dir / "manifest.sha256"
        manifest_hash_path.write_text(sha256_hash(manifest_json.encode("utf-8")))
    except BaseException:
        shutil.rmtree(snapshot_dir, ignore_errors=True)
        raise

    # Optional second copy: stage on the destination volume, verify every
    # copied file, then atomically rename into place. External copies are
    # append-only; local retention pruning never deletes them.
    if external_vault:
        _replicate_snapshot(snapshot_dir, external_vault, snapshot_id)

    return manifest


def _replicate_snapshot(source_dir: Path, external_vault: Path, snapshot_id: str) -> Path:
    """Copy a completed encrypted snapshot to an optional external vault."""
    external_vault.mkdir(parents=True, exist_ok=True)
    if external_vault == source_dir.resolve() or external_vault in source_dir.resolve().parents:
        raise ValueError("External vault cannot be the snapshot directory or one of its parents.")
    destination = external_vault / snapshot_id
    if destination.exists():
        raise FileExistsError(f"External snapshot already exists: {destination}")
    staging = external_vault / f".{snapshot_id}.staging-{uuid.uuid4().hex}"
    try:
        shutil.copytree(source_dir, staging)
        for source_file in source_dir.rglob("*"):
            if source_file.is_file():
                relative = source_file.relative_to(source_dir)
                copied = staging / relative
                if not copied.is_file() or sha256_hash_file(source_file) != sha256_hash_file(copied):
                    raise IOError(f"External snapshot verification failed for {relative}")
        os.replace(staging, destination)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return destination


def verify_snapshot_manifest(snapshot_dir: str | Path, password: str | None = None) -> bool:
    """Verify a manifest HMAC. Legacy snapshots are accepted only via their
    historical checksum when no password-authenticated sidecar exists.

    Legacy SHA-256 sidecars detect accidental corruption, not a malicious
    attacker able to replace both files; new snapshots always use HMAC.
    """
    snapshot_path = Path(snapshot_dir)
    manifest_path = snapshot_path / "manifest.json"
    if not manifest_path.is_file():
        return False
    try:
        manifest_bytes = manifest_path.read_bytes()
        hmac_path = snapshot_path / "manifest.hmac.json"
        if hmac_path.is_file():
            if not password:
                return False
            metadata = json.loads(hmac_path.read_text(encoding="utf-8"))
            if metadata.get("version") != 1:
                return False
            salt = bytes.fromhex(metadata["salt"])
            if len(salt) != 16:
                return False
            key = derive_key(password, salt)
            actual = hmac.new(key, manifest_bytes, "sha256").hexdigest()
            return hmac.compare_digest(actual, str(metadata.get("hmac", "")))

        # Read-only compatibility for snapshots created before manifest HMAC.
        legacy_path = snapshot_path / "manifest.sha256"
        if not legacy_path.is_file():
            return False
        actual = sha256_hash(manifest_bytes)
        return hmac.compare_digest(actual, legacy_path.read_text().strip())
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False


def load_manifest(snapshot_dir: str | Path) -> SnapshotManifest:
    manifest_path = Path(snapshot_dir) / "manifest.json"
    data = json.loads(manifest_path.read_text())
    return SnapshotManifest.from_dict(data)


def list_snapshots(vault_folder: str | Path) -> list[str]:
    """Return snapshot IDs available in the vault, newest first."""
    vault = Path(vault_folder)
    if not vault.is_dir():
        return []
    snapshot_dirs = [d for d in vault.iterdir() if d.is_dir() and d.name.startswith("snap_")]
    snapshot_dirs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
    return [d.name for d in snapshot_dirs]
