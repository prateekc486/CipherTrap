import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.backup_guard import BackupBlocked, check_safe_to_backup
from core.honeyfiles import deploy_honeyfiles
from core.monitor import FolderMonitor
from core.risk_engine import score_activity
from core.snapshot import create_snapshot
from core.threat_intelligence import KNOWN_SIGNATURES, detect_malware_signature


def _files(folder, n=30):
    folder.mkdir()
    paths = [folder / f"doc{i}.txt" for i in range(n)]
    for p in paths:
        p.write_text("hello world " * 200)
    return paths


def _score(folder, action):
    with FolderMonitor(folder) as monitor:
        time.sleep(0.5)
        action()
        time.sleep(1.5)
        stats = monitor.all_raw_stats()
    samples = [s.path.read_bytes()[:4096] for s in stats if s.path.is_file()][:20]
    return score_activity(raw_stats=stats, honeyfiles=[], sampled_file_bytes=samples)


def test_real_attack_without_touching_decoys_is_high_risk(tmp_path):
    paths = _files(tmp_path / "f")

    def attack():
        for p in paths:
            p.write_bytes(os.urandom(2400))
            p.rename(p.with_name(p.name + ".locked"))

    assert _score(tmp_path / "f", attack).score >= 60


def test_editing_a_few_files_stays_normal(tmp_path):
    paths = _files(tmp_path / "f")

    def edit():
        for p in paths[:3]:
            p.write_text("edited by the user " * 100)

    assert _score(tmp_path / "f", edit).level == "Normal"


@pytest.mark.parametrize("sig", KNOWN_SIGNATURES, ids=lambda s: s.name)
def test_every_signature_is_detected(sig):
    files = [Path(f"doc{sig.extensions[0]}")]
    assert sig.name in detect_malware_signature(files, [], files).detected_malware


def test_backup_is_blocked_after_attack(tmp_path):
    paths = _files(tmp_path / "f", 10)
    vault = tmp_path / "vault"
    create_snapshot(tmp_path / "f", vault, "pw")
    check_safe_to_backup(tmp_path / "f", vault)
    for p in paths:
        p.write_bytes(os.urandom(2400))
    with pytest.raises(BackupBlocked):
        check_safe_to_backup(tmp_path / "f", vault)


def test_restarting_reuses_decoys(tmp_path):
    first = deploy_honeyfiles(tmp_path, count=3)
    second = deploy_honeyfiles(tmp_path, count=3)
    assert {h.path for h in first} == {h.path for h in second}
    assert len(list(tmp_path.iterdir())) == 3


def test_copying_many_new_files_stays_normal(tmp_path):
    _files(tmp_path / "f", 1)

    def copy_in():
        for i in range(100):
            (tmp_path / "f" / f"new{i}.txt").write_text("copied in")

    assert _score(tmp_path / "f", copy_in).level == "Normal"


def test_demo_simulator_reaches_high_risk(tmp_path):
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / ".ciphertrap_demo").touch()
    decoys = deploy_honeyfiles(folder, count=3)
    script = Path(__file__).parent / "simulate_attack.py"

    with FolderMonitor(folder) as monitor:
        time.sleep(0.5)
        subprocess.run([sys.executable, str(script), str(folder)], check=True, capture_output=True)
        time.sleep(1.5)
        stats = monitor.all_raw_stats()
    samples = [s.path.read_bytes()[:4096] for s in stats if s.path.is_file()][:20]
    result = score_activity(raw_stats=stats, honeyfiles=decoys, sampled_file_bytes=samples)
    assert result.score >= 80, result.reasons


def test_small_in_place_attack_with_decoys_is_likely_destructive(tmp_path):
    paths = _files(tmp_path / "f", 5)
    decoys = deploy_honeyfiles(tmp_path / "f", count=3)

    def attack():
        for p in paths + [d.path for d in decoys]:
            p.write_bytes(os.urandom(4000))

    with FolderMonitor(tmp_path / "f") as monitor:
        time.sleep(0.5)
        attack()
        time.sleep(1.5)
        stats = monitor.all_raw_stats()
    samples = [s.path.read_bytes()[:4096] for s in stats if s.path.is_file()]
    assert score_activity(raw_stats=stats, honeyfiles=decoys, sampled_file_bytes=samples).score >= 80
