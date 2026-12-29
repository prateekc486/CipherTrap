"""
CipherTrap Dashboard - Enhanced ransomware detection & protection system.

Features:
- Real-time risk scoring and threat detection
- Ransomware signature identification (LockBit, Ryuk, WannaCry, etc.)
- Honeyfile deployment and monitoring
- Automatic snapshot creation and recovery
- Audit logging with tampering detection

Run: python dashboard/app.py /path/to/protected_folder
Then open http://127.0.0.1:5000
"""

from __future__ import annotations

import sys
import threading
import time
import io
import json
from datetime import datetime
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent.parent))

from flask import Flask, jsonify, render_template, send_file

from core.monitor import FolderMonitor
from core.risk_engine import score_activity, filter_file_only_stats
from core.honeyfiles import deploy_honeyfiles, check_honeyfile_integrity
from core.integrity import AuditLog
from core.snapshot import list_snapshots
from core.threat_intelligence import detect_malware_signature, is_likely_encrypted
from core.auto_backup import SnapshotScheduler, DEFAULT_BACKUP
from core.config import VAULT_DIR, get_vault_password
from core.retention import start_hold
from core.alert import DamageTracker

app = Flask(__name__)

state = {
    "folder": None,
    "monitor": None,
    "honeyfiles": [],
    "directory_paths": set(),
    "changed_extensions": {},
    "vault_folder": None,
    "audit_log": None,
    "latest_assessment": None,
    "suspicious_patterns": [],
    "honeyfile_status": {},
    "modified_files": [],
    "encrypted_files": [],
    "scheduler": None,
    "vault_available": False,
    "alert_active": False,
    "damage": DamageTracker(),
    "renamed_from": {},
    "clean_checks": 0,
}

CLEAN_CHECKS_TO_CLEAR = 2  # about 4 seconds of a clean folder


def _background_scorer():
    while True:
        time.sleep(2)
        monitor: FolderMonitor | None = state["monitor"]
        if monitor is None:
            continue

        monitor.prune(60)
        raw_stats = filter_file_only_stats(monitor.all_raw_stats(), state["directory_paths"])
        samples = []
        modified_files = []
        encrypted_files = []

        for stat in sorted(raw_stats, key=lambda s: s.last_seen, reverse=True):
            try:
                if not stat.path.is_file():
                    continue
                modified_files.append(stat.path)
                if len(samples) < 20:
                    samples.append(stat.path.read_bytes()[:4096])
                    if is_likely_encrypted(stat.path):
                        encrypted_files.append(stat.path)
            except OSError:
                continue

        assessment = score_activity(
            raw_stats=raw_stats,
            honeyfiles=state["honeyfiles"],
            changed_extensions=state["changed_extensions"],
            sampled_file_bytes=samples,
        )
        now = time.time()
        state["changed_extensions"] = {
            ext: seen_at for ext, seen_at in state["changed_extensions"].items()
            if now - seen_at <= 60
        }
        # A high-risk result stays until the damaged files are clean again.
        held = state["alert_active"]
        previous = state["latest_assessment"]
        new_alert = False
        if assessment.score >= 60 and not held:
            state["damage"].start(state["vault_folder"], now)
            state["alert_active"] = new_alert = True
        if state["alert_active"]:
            renamed = [p for p, t in list(state["renamed_from"].items()) if now - t <= 60]
            state["damage"].record([s.path for s in raw_stats], renamed)

        if held and assessment.score > previous.score:
            new_alert = True
        if new_alert:
            start_hold(state["vault_folder"], "dashboard high-risk alert")

        if held:
            waiting = state["damage"].waiting_for(state["honeyfiles"])
            if waiting != state.get("last_waiting"):
                state["last_waiting"] = waiting
                if waiting:
                    print("Alert stays until these are restored: " + ", ".join(waiting), flush=True)
            clean = not waiting
            state["clean_checks"] = state["clean_checks"] + 1 if clean else 0
            if state["clean_checks"] >= CLEAN_CHECKS_TO_CLEAR:
                # Drop the attack and restore events so the score is current.
                monitor.reset_raw_stats()
                state["changed_extensions"] = {}
                state["renamed_from"] = {}
                state["alert_active"] = False
                state["clean_checks"] = 0
                state["last_waiting"] = None
                print("Files are clean again. Alert cleared.", flush=True)
                assessment = score_activity(raw_stats=[], honeyfiles=state["honeyfiles"])
                modified_files, encrypted_files = [], []
                if state["audit_log"]:
                    state["audit_log"].append("alert_cleared", {"reason": "files are clean again"})
            elif assessment.score < previous.score:
                assessment = previous
        state["latest_assessment"] = assessment
        state["modified_files"] = modified_files
        state["encrypted_files"] = encrypted_files
        
        # Threat Intelligence Detection
        threat_detection = detect_malware_signature(
            modified_files=modified_files,
            deleted_files=[],
            encrypted_files=encrypted_files,
        )
        
        patterns = [
            {
                "malware": malware,
                "confidence": f"{threat_detection.confidence_scores[malware]:.0%}",
                "description": f"Detected {malware} signature"
            }
            for malware in threat_detection.detected_malware
        ] + [
            {"malware": "Behavior", "confidence": "high", "description": pattern}
            for pattern in threat_detection.attack_patterns
        ]
        if patterns or not state["alert_active"]:
            state["suspicious_patterns"] = patterns

        # Check honeyfile integrity
        for honey in state["honeyfiles"]:
            is_intact = check_honeyfile_integrity(honey)
            was_intact = state["honeyfile_status"].get(str(honey.path), True)
            state["honeyfile_status"][str(honey.path)] = is_intact
            if was_intact and not is_intact and state["audit_log"]:
                state["audit_log"].append("honeyfile_compromised", {
                    "file": honey.path.name,
                    "risk_escalation": "HONEYFILE_TRIPPED"
                })

        logged = (assessment.score, len(assessment.reasons))
        if assessment.reasons and state["audit_log"] is not None and (new_alert or logged != state.get("last_logged")):
            state["last_logged"] = logged
            state["audit_log"].append("risk_assessment", assessment.as_dict())


def init_monitoring(folder: str, vault_folder: str, enable_auto_backup: bool = False) -> None:
    folder_path = Path(folder).expanduser().resolve()
    folder_path.mkdir(parents=True, exist_ok=True)
    vault_path = Path(vault_folder).expanduser().resolve()
    vault_path.mkdir(parents=True, exist_ok=True)

    state["folder"] = folder_path
    state["vault_folder"] = vault_path
    state["vault_available"] = True
    state["honeyfiles"] = deploy_honeyfiles(folder_path, count=3)
    state["audit_log"] = AuditLog(Path(__file__).parent.parent / "logs" / "audit_log.jsonl")

    def on_event(event):
        if event.source_path is not None and not event.is_directory:
            state["renamed_from"][event.source_path] = event.timestamp
        if event.is_directory:
            state["directory_paths"].add(event.path)
        elif event.path.suffix:
            state["changed_extensions"][event.path.suffix] = event.timestamp

    monitor = FolderMonitor(folder_path, callback=on_event, debounce_seconds=0.25)
    monitor.start()
    state["monitor"] = monitor
    
    # Initialize auto-backup scheduler (optional)
    if enable_auto_backup:
        scheduler = SnapshotScheduler(DEFAULT_BACKUP)
        scheduler.start(folder_path, vault_path, get_vault_password())
        state["scheduler"] = scheduler
        state["audit_log"].append("auto_backup_enabled", {
            "interval_seconds": DEFAULT_BACKUP.interval_seconds,
            "max_snapshots": DEFAULT_BACKUP.max_snapshots
        })

    threading.Thread(target=_background_scorer, daemon=True).start()


@app.route("/")
def index():
    return render_template("index.html", folder=str(state["folder"]), page="overview")


@app.route("/all")
def all_page():
    return render_template("index.html", folder=str(state["folder"]), page="all")


@app.route("/threat-detection")
def threat_detection_page():
    return render_template("index.html", folder=str(state["folder"]), page="threat-detection")


@app.route("/honeyfiles")
def honeyfiles_page():
    return render_template("index.html", folder=str(state["folder"]), page="honeyfiles")


@app.route("/backup-vault")
def backup_vault_page():
    return render_template("index.html", folder=str(state["folder"]), page="backup-vault")


@app.route("/audit-trail")
def audit_trail_page():
    return render_template("index.html", folder=str(state["folder"]), page="audit-trail")


@app.route("/api/status")
def api_status():
    assessment = state["latest_assessment"]
    
    honeyfile_status = []
    for h in state["honeyfiles"]:
        is_intact = state["honeyfile_status"].get(str(h.path), True)
        honeyfile_status.append({
            "name": h.path.name,
            "path": str(h.path),
            "compromised": not is_intact
        })
    
    snapshots = list_snapshots(state["vault_folder"]) if state["vault_folder"] else []

    return jsonify({
        "folder": str(state["folder"]),
        "risk_score": assessment.score if assessment else 0,
        "risk_level": assessment.level if assessment else "Normal",
        "reasons": assessment.reasons if assessment else [],
        "honeyfiles": honeyfile_status,
        "snapshots": snapshots,
        "suspicious_patterns": state["suspicious_patterns"],
        "vault_available": state["vault_available"],
        "encryption_detected": len(state["encrypted_files"]) > 0,
    })


@app.route("/api/audit-log")
def api_audit_log():
    if state["audit_log"] is None:
        return jsonify({"entries": [], "chain_verified": True})
    entries = [e.as_dict() for e in state["audit_log"].all_entries()][-50:]
    verified, bad_index = state["audit_log"].verify_chain()
    return jsonify({"entries": entries, "chain_verified": verified, "first_bad_index": bad_index})


@app.route("/audit-log.pdf")
def download_audit_pdf():
    """Download the complete audit log with its current hash-chain status."""
    if state["audit_log"] is None:
        entries = []
        chain_ok, bad_index = True, None
    else:
        entries = [entry.as_dict() for entry in state["audit_log"].all_entries()]
        chain_ok, bad_index = state["audit_log"].verify_chain()

    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            KeepTogether, PageBreak
        )
        from xml.sax.saxutils import escape
    except ImportError:
        return jsonify({
            "error": "PDF export requires reportlab. Install it with: python -m pip install reportlab"
        }), 501

    buffer = io.BytesIO()
    pdf = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=17*mm, leftMargin=17*mm,
        topMargin=17*mm, bottomMargin=17*mm,
        title="CipherTrap Audit Log", author="CipherTrap"
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="AuditTitle", parent=styles["Title"], alignment=TA_CENTER,
        textColor=colors.HexColor("#17324f"), fontSize=19, leading=23,
        spaceAfter=5*mm
    ))
    styles.add(ParagraphStyle(
        name="AuditSmall", parent=styles["BodyText"], fontSize=8,
        leading=11, wordWrap="CJK"
    ))
    story = [
        Paragraph("CIPHERTRAP — AUDIT LOG REPORT", styles["AuditTitle"]),
        Paragraph(
            "Generated: " + escape(datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")),
            styles["AuditSmall"]
        ),
        Paragraph(
            "Hash-chain status: <b>" + ("VERIFIED" if chain_ok else "INTEGRITY WARNING") + "</b>",
            styles["BodyText"]
        ),
        Paragraph("Total recorded events: <b>" + str(len(entries)) + "</b>", styles["BodyText"]),
        Spacer(1, 5*mm),
    ]
    if not chain_ok:
        story.append(Paragraph(
            "First invalid entry index: <b>" + escape(str(bad_index)) + "</b>",
            styles["BodyText"]
        ))
        story.append(Spacer(1, 3*mm))

    if not entries:
        story.append(Paragraph("No audit events have been recorded.", styles["BodyText"]))
    else:
        for entry in entries:
            timestamp = datetime.fromtimestamp(float(entry.get("timestamp", 0))).astimezone()
            details = json.dumps(entry.get("details", {}), ensure_ascii=False, sort_keys=True, indent=2)
            fields = [
                ["Entry", escape(str(entry.get("index", "")))],
                ["Time", escape(timestamp.strftime("%Y-%m-%d %H:%M:%S %Z"))],
                ["Event", escape(str(entry.get("event_type", "")))],
                ["Details", "<font name='Courier'>" + escape(details).replace("\\n", "<br/>") + "</font>"],
                ["Previous hash", "<font size='6'>" + escape(str(entry.get("previous_hash", ""))) + "</font>"],
                ["Entry hash", "<font size='6'>" + escape(str(entry.get("entry_hash", ""))) + "</font>"],
            ]
            table = Table(
                [[Paragraph("<b>" + k + "</b>", styles["AuditSmall"]),
                  Paragraph(v, styles["AuditSmall"])] for k, v in fields],
                colWidths=[29*mm, 145*mm], hAlign="LEFT"
            )
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaf0f6")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(KeepTogether([table, Spacer(1, 4*mm)]))

    def add_page_number(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawRightString(A4[0] - 17*mm, 9*mm, f"Page {document.page}")
        canvas.restoreState()

    pdf.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    buffer.seek(0)
    return send_file(
        buffer, mimetype="application/pdf", as_attachment=True,
        download_name="ciphertrap_audit_log.pdf"
    )


if __name__ == "__main__":
    folder_arg = sys.argv[1] if len(sys.argv) > 1 else "my_important_files"

    # Same vault as backup_my_files.py, so new snapshots show up here.
    init_monitoring(folder_arg, str(VAULT_DIR))
    app.run(debug=False, port=5000)
