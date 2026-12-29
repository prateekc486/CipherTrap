"""
Recovery module for CipherTrap.

Restores files from an encrypted snapshot created by snapshot.py. Verifies
the manifest hasn't been tampered with before trusting it, and verifies
each restored file's hash matches what's recorded in the manifest.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from core.crypto_utils import EncryptedPayload, decrypt_file, derive_key, sha256_hash, DecryptionError
from core.snapshot import load_manifest, verify_snapshot_manifest


class RecoveryError(Exception):
    """Raised when a snapshot cannot be safely restored."""


@dataclass
class RestoreResult:
    restored_files: list[str]
    failed_files: list[str]
    manifest_verified: bool


def restore_snapshot(
    vault_folder: str | Path,
    snapshot_id: str,
    destination_folder: str | Path,
    password: str,
    *,
    only_files: list[str] | None = None,
) -> RestoreResult:
    """
    Restore files from `snapshot_id` in the vault into `destination_folder`.

    If `only_files` is given, only those relative paths are restored;
    otherwise every file in the snapshot is restored.

    Raises RecoveryError if the manifest itself appears tampered with --
    restoring from a manifest that can't be trusted defeats the purpose
    of integrity verification.
    """
    vault = Path(vault_folder).expanduser().resolve()
    # A snapshot identifier must be a single safe directory name.
    if not snapshot_id or snapshot_id in {".", ".."} or Path(snapshot_id).name != snapshot_id or "/" in snapshot_id or "\\" in snapshot_id:
        raise RecoveryError("Invalid snapshot identifier")
    snapshot_dir = (vault / snapshot_id).resolve()
    if snapshot_dir.parent != vault:
        raise RecoveryError("Snapshot path escapes the vault")
    destination = Path(destination_folder).expanduser().resolve()

    if not snapshot_dir.is_dir():
        raise RecoveryError(f"Snapshot not found: {snapshot_id}")

    manifest_ok = verify_snapshot_manifest(snapshot_dir, password)
    if not manifest_ok:
        raise RecoveryError(
            f"Manifest for snapshot {snapshot_id} failed integrity verification -- "
            "refusing to restore from a potentially tampered backup."
        )

    manifest = load_manifest(snapshot_dir)
    if manifest.snapshot_id != snapshot_id or not isinstance(manifest.files, dict):
        raise RecoveryError("Snapshot manifest metadata is invalid")
    destination.mkdir(parents=True, exist_ok=True)

    restored: list[str] = []
    failed: list[str] = []

    targets = only_files if only_files is not None else list(manifest.files.keys())

    keys: dict[bytes, bytes] = {}  # salt -> key, so each salt is derived once

    for relative_path in targets:
        # Accept only normalized relative paths; reject POSIX and Windows traversal.
        if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path:
            failed.append(str(relative_path))
            continue
        posix_path = PurePosixPath(relative_path)
        windows_path = PureWindowsPath(relative_path)
        if posix_path.is_absolute() or windows_path.is_absolute() or windows_path.drive or ".." in posix_path.parts or ".." in windows_path.parts:
            failed.append(relative_path)
            continue
        expected_hash = manifest.files.get(relative_path)
        if expected_hash is None:
            failed.append(relative_path)
            continue

        encrypted_path = (snapshot_dir / (relative_path + ".enc")).resolve()
        if snapshot_dir not in encrypted_path.parents:
            failed.append(relative_path)
            continue
        if not encrypted_path.is_file():
            failed.append(relative_path)
            continue

        try:
            blob = encrypted_path.read_bytes()
            payload = EncryptedPayload.from_bytes(blob)
            if payload.salt not in keys:
                keys[payload.salt] = derive_key(password, payload.salt)
            plaintext = decrypt_file(payload, keys[payload.salt])
        except (DecryptionError, ValueError):
            failed.append(relative_path)
            continue

        actual_hash = sha256_hash(plaintext)
        if actual_hash != expected_hash:
            # File decrypted but doesn't match the recorded hash -- something
            # is wrong (corrupted vault file, or manifest/backup mismatch).
            failed.append(relative_path)
            continue

        # Create parent directories one component at a time, checking each
        # existing/resolved component before proceeding through symlinks.
        parent = destination
        safe_parent = True
        for component in posix_path.parts[:-1]:
            parent = parent / component
            if parent.exists() and parent.is_symlink():
                resolved_parent = parent.resolve(strict=False)
                if destination != resolved_parent and destination not in resolved_parent.parents:
                    safe_parent = False
                    break
            parent.mkdir(exist_ok=True)
            resolved_parent = parent.resolve(strict=False)
            if destination != resolved_parent and destination not in resolved_parent.parents:
                safe_parent = False
                break
        if not safe_parent:
            failed.append(relative_path)
            continue
        out_path = parent / posix_path.parts[-1]
        resolved_out = out_path.resolve(strict=False)
        if destination != resolved_out and destination not in resolved_out.parents:
            failed.append(relative_path)
            continue
        resolved_out.write_bytes(plaintext)
        restored.append(relative_path)

    return RestoreResult(restored_files=restored, failed_files=failed, manifest_verified=manifest_ok)
