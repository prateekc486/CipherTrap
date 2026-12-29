import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.integrity import AuditLog
from core.snapshot import create_snapshot


def test_snapshot_is_replicated_to_external_vault(tmp_path, monkeypatch):
    import core.snapshot as snapshot_module

    source = tmp_path / "source"
    local_vault = tmp_path / "local-vault"
    external_vault = tmp_path / "removable-drive" / "CipherTrap"
    source.mkdir()
    local_vault.mkdir()
    (source / "report.txt").write_text("important data", encoding="utf-8")
    monkeypatch.setattr(snapshot_module, "EXTERNAL_VAULT_DIR", external_vault)

    snapshot = create_snapshot(source, local_vault, "test-password")
    local_copy = local_vault / snapshot.snapshot_id
    external_copy = external_vault / snapshot.snapshot_id

    assert local_copy.is_dir()
    assert external_copy.is_dir()
    assert (external_copy / "manifest.json").read_bytes() == (local_copy / "manifest.json").read_bytes()
    assert (external_copy / "report.txt.enc").read_bytes() == (local_copy / "report.txt.enc").read_bytes()
    assert snapshot_module.verify_snapshot_manifest(external_copy, "test-password")


def test_audit_pdf_download_contains_report_and_chain_status(tmp_path):
    pytest.importorskip("reportlab")
    from dashboard import app as dashboard_module

    audit = AuditLog(tmp_path / "audit.jsonl")
    audit.append("test_event", {"message": "PDF export test"})
    dashboard_module.state["audit_log"] = audit

    response = dashboard_module.app.test_client().get("/audit-log.pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")
    assert len(response.data) > 500
