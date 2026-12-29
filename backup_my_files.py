"""
Back up a folder into the vault, automatically and repeatedly.

Usage:
    python backup_my_files.py [folder]        # runs until Ctrl+C
    python backup_my_files.py --once          # one snapshot, then exit

The folder defaults to my_important_files. A snapshot is taken immediately,
then again every CIPHERTRAP_BACKUP_INTERVAL seconds (default 300). Up to
CIPHERTRAP_MAX_SNAPSHOTS are kept, spread over time; nothing is deleted after
an attack is detected. The dashboard reads
the same vault, so new snapshots appear there automatically.
"""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

from core.config import BACKUP_INTERVAL_SECONDS, MAX_SNAPSHOTS, VAULT_DIR, get_vault_password
from core.snapshot import create_snapshot
from core.backup_guard import BackupBlocked
from core.retention import check_safe_to_resume, end_hold, hold_if_attacked, is_held, prune


def take_snapshot(source: Path, password: str, check: bool = True) -> None:
    # Right after a resume the newest snapshots may hold encrypted files, so this
    # one snapshot is not compared with them. It becomes the new clean baseline.
    reason = hold_if_attacked(source, VAULT_DIR) if check else None
    if reason:
        print(f"ATTACK WARNING: {reason}.")
    snapshot = create_snapshot(source_folder=source, vault_folder=VAULT_DIR, password=password)
    stamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{stamp}] Snapshot ID: {snapshot.snapshot_id}  ({len(snapshot.files)} files)")
    if is_held(VAULT_DIR):
        print("  AUTO-DELETE IS OFF. Old snapshots are safe. Check your files, then run")
        print("  python backup_my_files.py --once --resume-cleanup")
    for snapshot_id in prune(VAULT_DIR, MAX_SNAPSHOTS):
        print(f"  removed old snapshot {snapshot_id}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Back up a folder into the vault.")
    parser.add_argument("folder", nargs="?", default="my_important_files",
                        help="folder to back up (default: my_important_files)")
    parser.add_argument("--once", action="store_true", help="take one snapshot and exit")
    parser.add_argument("--resume-cleanup", action="store_true",
                        help="turn auto-delete back on after you have checked your files")
    parser.add_argument("--force", action="store_true",
                        help="with --resume-cleanup: resume even if files look encrypted")
    args = parser.parse_args()

    source = Path(args.folder).expanduser().resolve()
    if not source.is_dir():
        sys.exit(f"Error: folder not found: {source}")
    if not any(p.is_file() for p in source.iterdir()):
        sys.exit(f"Error: no files found in {source}")

    password = get_vault_password()
    if args.resume_cleanup:
        if not args.force:
            try:
                check_safe_to_resume(source, VAULT_DIR)
            except BackupBlocked as exc:
                sys.exit(
                    f"NOT RESUMED: {exc}.\n"
                    "Nothing was backed up or deleted. Restore that snapshot, copy the files\n"
                    "back into this folder, then run the command again.\n"
                    "If these changes are your own, add --force."
                )
        end_hold(VAULT_DIR)

    if args.once:
        take_snapshot(source, password, check=not args.resume_cleanup)
        return

    print(f"Backing up {source} every {BACKUP_INTERVAL_SECONDS} seconds. Press Ctrl+C to stop.")
    try:
        check = not args.resume_cleanup
        while True:
            try:
                take_snapshot(source, password, check)
                check = True
            except Exception as exc:  # one failed backup must not stop the schedule
                print(f"Backup failed: {exc}. Trying again next round.")
            time.sleep(BACKUP_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        print("\nBackup stopped.")


if __name__ == "__main__":
    main()
