"""
Compares a folder with its newest snapshot so the backup script can warn when
many files are missing or look encrypted. Used to switch off auto-delete; it never stops a backup.
"""
from __future__ import annotations

import math
from pathlib import Path

from core.crypto_utils import sha256_hash
from core.risk_engine import HIGH_ENTROPY_THRESHOLD, shannon_entropy
from core.snapshot import list_snapshots, load_manifest

MIN_SUSPICIOUS_FILES = 5
SUSPICIOUS_FRACTION = 0.3


class BackupBlocked(RuntimeError):
    """Raised when a folder looks attacked."""


def looks_encrypted(data: bytes) -> bool:
    """High entropy, or for small files: binary and close to the maximum for its size."""
    sample = data[:4096]
    if shannon_entropy(sample) >= HIGH_ENTROPY_THRESHOLD:
        return True
    if not 28 <= len(sample) < 512:  # AES-GCM output is at least 28 bytes
        return False
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return shannon_entropy(sample) >= 0.85 * math.log2(len(sample))


def _latest_snapshot(source: Path, vault: Path, before: float | None = None):
    """Newest (id, manifest) of this folder, optionally taken before a time."""
    best = None
    for snapshot_id in list_snapshots(vault):
        try:
            manifest = load_manifest(vault / snapshot_id)
        except (OSError, ValueError, TypeError):
            continue
        if Path(manifest.source_folder) != source:
            continue
        if before is not None and manifest.created_at > before:
            continue
        if best is None or manifest.created_at > best[1].created_at:
            best = (snapshot_id, manifest)
    return best


def check_safe_to_backup(source: str | Path, vault: str | Path, before: float | None = None) -> None:
    """Raise BackupBlocked if the folder looks attacked compared with a snapshot."""
    source, vault = Path(source).resolve(), Path(vault)
    found = _latest_snapshot(source, vault, before)
    if found is None:
        return
    snapshot_id, manifest = found
    suspicious = 0
    for relative, old_hash in manifest.files.items():
        path = source / relative
        if not path.is_file():
            suspicious += 1
            continue
        data = path.read_bytes()
        if sha256_hash(data) != old_hash and looks_encrypted(data):
            suspicious += 1
    if suspicious >= MIN_SUSPICIOUS_FILES and suspicious >= SUSPICIOUS_FRACTION * len(manifest.files):
        raise BackupBlocked(
            f"{suspicious} of {len(manifest.files)} files are missing or look encrypted "
            f"since {snapshot_id}"
        )
