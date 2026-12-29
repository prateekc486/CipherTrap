import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.backup_guard import BackupBlocked
from core.retention import check_safe_to_resume, end_hold, hold_if_attacked, is_held, prune, select_to_keep
from core.snapshot import create_snapshot, list_snapshots


def test_four_days_of_backups_keep_recent_hourly_and_daily():
    now = datetime(2026, 1, 1, 0, 2)
    kept = []
    for i in range(4 * 288 + 150):  # every 5 minutes, ending around midday
        now += timedelta(minutes=5)
        kept.append((str(i), now.timestamp()))
        keep = select_to_keep(kept, 10)
        kept = [s for s in kept if s[0] in keep]
    times = [datetime.fromtimestamp(t) for _, t in kept]
    assert len(kept) == 10
    assert len({t.date() for t in times}) == 4          # today and 3 earlier days
    assert len({t.hour for t in times if t.date() == now.date()}) >= 4


def test_attack_switches_off_deletion_until_resumed(tmp_path):
    source, vault = tmp_path / "f", tmp_path / "v"
    source.mkdir()
    for i in range(10):
        (source / f"{i}.txt").write_text("hello " * 100)
    clean = create_snapshot(source, vault, "pw").snapshot_id

    for i in range(10):
        (source / f"{i}.txt").write_bytes(os.urandom(600))
    for _ in range(4):  # later runs look unchanged, the hold must still apply
        hold_if_attacked(source, vault)
        create_snapshot(source, vault, "pw")
        prune(vault, limit=2)

    assert is_held(vault)
    assert clean in list_snapshots(vault)
    assert len(list_snapshots(vault)) == 5

    end_hold(vault)
    prune(vault, limit=2)
    assert len(list_snapshots(vault)) == 2


def test_resume_is_refused_until_files_are_restored(tmp_path):
    source, vault = tmp_path / "f", tmp_path / "v"
    source.mkdir()
    for i in range(10):
        (source / f"{i}.txt").write_text("hello " * 100)
    create_snapshot(source, vault, "pw")
    for i in range(10):
        (source / f"{i}.txt").write_bytes(os.urandom(600))
    hold_if_attacked(source, vault)
    create_snapshot(source, vault, "pw")  # an encrypted snapshot must not count as clean

    with pytest.raises(BackupBlocked):
        check_safe_to_resume(source, vault)

    for i in range(10):
        (source / f"{i}.txt").write_text("hello " * 100)
    check_safe_to_resume(source, vault)


@pytest.mark.parametrize("size", [8, 40, 300, 5000])
def test_attack_is_seen_for_any_file_size(tmp_path, size):
    source, vault = tmp_path / "f", tmp_path / "v"
    source.mkdir()
    for i in range(10):
        (source / f"{i}.txt").write_text("a" * size)
    create_snapshot(source, vault, "pw")
    for i in range(10):
        (source / f"{i}.txt").write_bytes(os.urandom(size + 28))
    assert hold_if_attacked(source, vault)


def test_resume_works_after_encrypted_snapshots_were_saved(tmp_path):
    import subprocess
    source, vault = tmp_path / "f", tmp_path / "v"
    source.mkdir()
    originals = {f"{i}.pdf": os.urandom(3000) for i in range(10)}  # compressed-like
    for name, data in originals.items():
        (source / name).write_bytes(data)
    env = dict(os.environ, CIPHERTRAP_VAULT_DIR=str(vault), CIPHERTRAP_VAULT_PASSWORD="pw")
    script = Path(__file__).parent.parent / "backup_my_files.py"

    def backup(*extra):
        return subprocess.run([sys.executable, str(script), str(source), "--once", *extra],
                              env=env, capture_output=True, text=True, check=True).stdout

    backup()
    for name in originals:
        (source / name).write_bytes(os.urandom(3000))
    assert "ATTACK WARNING" in backup()          # saves an encrypted snapshot
    for name, data in originals.items():
        (source / name).write_bytes(data)
    assert "ATTACK WARNING" not in backup("--resume-cleanup")
    assert not is_held(vault)
    assert "ATTACK WARNING" not in backup()
