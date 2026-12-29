"""
Which snapshots to keep.

Tiered retention spreads the slots over time: the 4 newest, the last snapshot
of each of the 3 previous hours, and of each of the 3 previous days.

Attack hold: once an attack is detected, a HOLD file is written to the vault
and nothing is deleted until the owner removes it.
"""
from __future__ import annotations

import logging
import shutil
import time
from datetime import datetime
from pathlib import Path

from core.backup_guard import BackupBlocked, check_safe_to_backup
from core.config import MAX_SNAPSHOTS
from core.snapshot import list_snapshots, load_manifest

HOLD_FILE = "HOLD"
RECENT, HOURLY, DAILY = 4, 3, 3
logger = logging.getLogger(__name__)


def start_hold(vault: str | Path, reason: str) -> None:
    Path(vault).mkdir(parents=True, exist_ok=True)
    if is_held(vault):
        return  # keep the time of the first detection
    (Path(vault) / HOLD_FILE).write_text(f"{time.time()}\n{reason}\n")


def is_held(vault: str | Path) -> bool:
    return (Path(vault) / HOLD_FILE).exists()


def end_hold(vault: str | Path) -> None:
    (Path(vault) / HOLD_FILE).unlink(missing_ok=True)


def check_safe_to_resume(source: str | Path, vault: str | Path) -> None:
    """Raise BackupBlocked while the folder still differs from the last clean snapshot."""
    if not is_held(vault):
        return
    try:
        held_at = float((Path(vault) / HOLD_FILE).read_text().split("\n")[0])
    except ValueError:  # hold written by an older version
        held_at = (Path(vault) / HOLD_FILE).stat().st_mtime
    check_safe_to_backup(source, vault, before=held_at)


def hold_if_attacked(source: str | Path, vault: str | Path) -> str | None:
    """Call before each snapshot. Returns the reason if an attack is seen."""
    try:
        check_safe_to_backup(source, vault)
    except BackupBlocked as exc:
        start_hold(vault, str(exc))
        return str(exc)
    except OSError as exc:  # unreadable files: be safe and delete nothing
        start_hold(vault, str(exc))
        return str(exc)
    return None


def select_to_keep(snapshots: list[tuple[str, float]], limit: int) -> set[str]:
    """`snapshots` is (id, created_at). Returns the ids to keep, at most `limit`."""
    ordered = sorted(snapshots, key=lambda s: s[1], reverse=True)
    if not ordered:
        return set()
    keep = [snap_id for snap_id, _ in ordered[:RECENT]]
    for fmt, slots in (("%Y-%m-%d %H", HOURLY), ("%Y-%m-%d", DAILY)):
        seen = {datetime.fromtimestamp(ordered[0][1]).strftime(fmt)}
        for snap_id, created in ordered:
            bucket = datetime.fromtimestamp(created).strftime(fmt)
            if bucket in seen:
                continue
            seen.add(bucket)
            keep.append(snap_id)
            if len(seen) > slots:
                break
    keep += [snap_id for snap_id, _ in ordered]  # fill any spare slots with newest
    return set(list(dict.fromkeys(keep))[:limit])


def prune(vault: str | Path, limit: int = MAX_SNAPSHOTS) -> list[str]:
    """Delete snapshots that no tier needs. Does nothing while on hold."""
    vault = Path(vault)
    if is_held(vault):
        return []
    snapshots = []
    for snap_id in list_snapshots(vault):
        try:
            created = float(load_manifest(vault / snap_id).created_at)
        except (OSError, ValueError, TypeError):
            created = (vault / snap_id).stat().st_mtime
        snapshots.append((snap_id, created))
    keep = select_to_keep(snapshots, max(1, limit))
    removed = []
    for snap_id, _ in snapshots:
        if snap_id not in keep:
            try:
                shutil.rmtree(vault / snap_id)
                removed.append(snap_id)
            except OSError as exc:
                logger.error("Failed to remove %s: %s", snap_id, exc)
    return removed
