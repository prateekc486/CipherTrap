import os
import zipfile

from core.alert import DamageTracker
from core.backup_guard import looks_encrypted
from core.honeyfiles import HONEYFILE_MARKER, _generate_decoy_content, deploy_honeyfiles
from core.threat_intelligence import analyze_file_entropy
from core.snapshot import create_snapshot


def test_alert_clears_only_after_files_are_restored(tmp_path):
    folder, vault = tmp_path / "files", tmp_path / "vault"
    folder.mkdir()
    note, photo, gone = folder / "a.txt", folder / "p.jpg", folder / "b.txt"
    note.write_text("hello world\n" * 100)
    photo.write_bytes(os.urandom(3000))  # normal files can look random
    gone.write_text("keep me\n" * 100)
    decoys = deploy_honeyfiles(folder, count=3)
    originals = {p: p.read_bytes() for p in folder.iterdir()}
    snapshot = create_snapshot(source_folder=folder, vault_folder=vault, password="pw-for-test")
    assert snapshot.snapshot_id

    tracker = DamageTracker()
    for path in originals:
        path.write_bytes(os.urandom(3000))
    locked = folder / "b.txt.locked"
    gone.rename(locked)
    tracker.start(vault, before=10**12)
    tracker.record([note, photo, locked, *[d.path for d in decoys]], [gone])
    assert not tracker.is_clean(decoys)

    for path, data in originals.items():
        path.write_bytes(data)
    assert not tracker.is_clean(decoys)  # the encrypted .locked copy is still there
    locked.unlink()
    assert tracker.is_clean(decoys)


def test_temporary_files_from_opening_a_document_do_not_hold_the_alert(tmp_path):
    folder, vault = tmp_path / "files", tmp_path / "vault"
    folder.mkdir()
    (folder / "a.txt").write_text("hello\n" * 100)
    create_snapshot(source_folder=folder, vault_folder=vault, password="pw-for-test")

    tracker = DamageTracker()
    tracker.start(vault, before=10**12)
    lock, swap = folder / ".~lock.a.txt#", folder / ".goutputstream-AB12"
    tracker.record([lock, swap], [swap])  # both already gone again
    assert tracker.is_clean([])


def test_office_and_pdf_decoys_are_real_low_entropy_documents(tmp_path):
    for name in ("x.docx", "x.xlsx", "x.pdf"):
        content = _generate_decoy_content(name)
        assert not looks_encrypted(content)
        assert analyze_file_entropy(content) <= 0.7
        path = tmp_path / name
        path.write_bytes(content)
        if name.endswith("pdf"):
            assert content.startswith(b"%PDF") and content.endswith(b"%%EOF\n")
        else:
            assert zipfile.ZipFile(path).testzip() is None


def test_old_text_decoys_are_upgraded(tmp_path):
    old = tmp_path / "company_confidential.docx"
    old.write_text(HONEYFILE_MARKER + "\nold text decoy\n")
    decoys = deploy_honeyfiles(tmp_path, count=3)
    assert old in [d.path for d in decoys]
    assert zipfile.is_zipfile(old)
