"""
Keeps a high-risk alert on screen only while the damage is still there.

While an alert is active the dashboard records which files were hit. The alert
clears once the decoys are intact and those files are back to a clean state.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from core.backup_guard import looks_encrypted
from core.crypto_utils import sha256_hash
from core.honeyfiles import Honeyfile, check_honeyfile_integrity
from core.snapshot import list_snapshots, load_manifest


class DamageTracker:
    def __init__(self) -> None:
        self.encrypted: set[Path] = set()  # must be gone or readable again
        self.missing: set[Path] = set()    # must exist again
        self.known_good: set[str] = set()  # file hashes from before the attack
        self.backed_up: set[Path] = set()  # files that existed before the attack

    def start(self, vault: str | Path | None, before: float) -> None:
        """Forget the last alert and remember what clean files looked like."""
        self.__init__()
        if vault is None:
            return
        for snapshot_id in list_snapshots(vault):
            try:
                manifest = load_manifest(Path(vault) / snapshot_id)
            except (OSError, ValueError, TypeError):
                continue
            if manifest.created_at < before:
                self.known_good.update(manifest.files.values())
                source = Path(manifest.source_folder)
                self.backed_up.update(source / name for name in manifest.files)

    def _bad(self, path: Path) -> bool:
        try:
            data = path.read_bytes()
        except OSError:
            return True
        # A normal zip or photo also looks random; a matching backup hash clears it.
        return looks_encrypted(data) and sha256_hash(data) not in self.known_good

    def record(self, touched: Iterable[Path], renamed_from: Iterable[Path]) -> None:
        # Only backed-up files must come back. Editors create and delete temporary
        # files when a document is opened, and those never return.
        for path in touched:
            if path.is_file():
                if self._bad(path):
                    self.encrypted.add(path)
            elif not path.exists() and path in self.backed_up:
                self.missing.add(path)
        self.missing.update(p for p in renamed_from if p in self.backed_up and not p.exists())

    def waiting_for(self, honeyfiles: list[Honeyfile]) -> list[str]:
        """Names of the files that still stop the alert from clearing."""
        names = set()
        for honey in honeyfiles:
            try:
                if not check_honeyfile_integrity(honey):
                    names.add(f"{honey.path.name} (decoy changed)")
            except OSError:
                names.add(f"{honey.path.name} (decoy unreadable)")
        names.update(f"{p.name} (missing)" for p in self.missing if not p.is_file())
        names.update(f"{p.name} (still encrypted)" for p in self.encrypted
                     if p.is_file() and self._bad(p))
        return sorted(names)

    def is_clean(self, honeyfiles: list[Honeyfile]) -> bool:
        return not self.waiting_for(honeyfiles)
