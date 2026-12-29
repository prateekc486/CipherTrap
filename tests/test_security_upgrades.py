from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.honeyfiles import deploy_honeyfiles
from core.snapshot import create_snapshot, verify_snapshot_manifest
from core.recovery import restore_snapshot, RecoveryError
from core.monitor import RawEventStats
from core.risk_engine import score_activity


def test_honeyfile_deployment_never_overwrites_existing_file(tmp_path):
    existing = tmp_path / "passwords_backup.txt"
    existing.write_text("REAL USER DATA", encoding="utf-8")
    honeys = deploy_honeyfiles(tmp_path, count=3)
    assert existing.read_text(encoding="utf-8") == "REAL USER DATA"
    assert len(honeys) == 3
    assert len({h.path for h in honeys}) == 3
    assert all(h.path.exists() for h in honeys)


def test_honeyfile_count_validation(tmp_path):
    with pytest.raises(ValueError):
        deploy_honeyfiles(tmp_path, count=99)


def test_manifest_hmac_rejects_wrong_password_and_tampering(tmp_path):
    source, vault = tmp_path / "source", tmp_path / "vault"
    source.mkdir(); vault.mkdir()
    (source / "notes.txt").write_text("safe data")
    snap = create_snapshot(source, vault, "correct-password")
    snap_dir = vault / snap.snapshot_id
    assert verify_snapshot_manifest(snap_dir, "correct-password") is True
    assert verify_snapshot_manifest(snap_dir, "wrong-password") is False
    (snap_dir / "manifest.json").write_text('{"files": {}}', encoding="utf-8")
    assert verify_snapshot_manifest(snap_dir, "correct-password") is False


def test_restore_rejects_path_traversal_without_writing_outside(tmp_path):
    source, vault, destination = tmp_path / "source", tmp_path / "vault", tmp_path / "restore"
    source.mkdir(); vault.mkdir(); destination.mkdir()
    (source / "safe.txt").write_text("safe")
    snap = create_snapshot(source, vault, "pw")
    result = restore_snapshot(vault, snap.snapshot_id, destination, "pw", only_files=["../outside.txt"])
    assert result.failed_files == ["../outside.txt"]
    assert not (tmp_path / "outside.txt").exists()


def test_restore_rejects_invalid_snapshot_id(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    with pytest.raises(RecoveryError):
        restore_snapshot(vault, "../escape", tmp_path / "restore", "pw")


def test_old_activity_does_not_contribute_to_risk_score(tmp_path):
    stale = RawEventStats(path=tmp_path / "old.txt", event_count=100, first_seen=1, last_seen=1)
    result = score_activity(raw_stats=[stale], honeyfiles=[], now=1000, activity_window_seconds=60)
    assert result.score == 0


def test_timestamped_extensions_expire_from_risk_window():
    result = score_activity(raw_stats=[], honeyfiles=[], changed_extensions={f".x{i}": 1 for i in range(12)}, now=1000, activity_window_seconds=60)
    assert result.score == 0


def test_snapshot_skips_symlinks_and_vault_inside_source(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    vault = source / "vault"
    vault.mkdir()
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("do not back up")
    try:
        (source / "linked-secret.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("This Windows runner does not permit creating symlinks.")
    (source / "normal.txt").write_text("normal")
    snap = create_snapshot(source, vault, "pw")
    assert set(snap.files) == {"normal.txt"}
    assert not (vault / snap.snapshot_id / "vault").exists()


def test_restore_refuses_destination_symlink_escape(tmp_path):
    source, vault, destination = tmp_path / "source", tmp_path / "vault", tmp_path / "restore"
    outside = tmp_path / "outside"
    source.mkdir(); vault.mkdir(); destination.mkdir(); outside.mkdir()
    (source / "sub").mkdir()
    (source / "sub" / "file.txt").write_text("protected")
    snap = create_snapshot(source, vault, "pw")
    (destination / "sub").symlink_to(outside, target_is_directory=True)
    result = restore_snapshot(vault, snap.snapshot_id, destination, "pw")
    assert "sub/file.txt" in result.failed_files or "sub\\file.txt" in result.failed_files
    assert not (outside / "file.txt").exists()
