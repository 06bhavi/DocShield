"""Built-in Mini-SIEM dashboard, Guardium policy management, CEF export, and GDPR dossiers."""

import json
from flask import Blueprint, Response, g, jsonify, request
from sqlalchemy import func

from app.models import Document, SecurityIncident, SecurityPolicy, SiemEvent
from app.services.mini_siem import BLOCKED_IPS, unblock_ip

bp_siem = Blueprint("siem", __name__, url_prefix="/api/v1")


@bp_siem.get("/siem/dashboard")
def siem_dashboard():
    db = g.db
    total_docs = db.query(Document).count()
    active_docs = db.query(Document).filter(Document.status == "ACTIVE").count()
    shredded_docs = db.query(Document).filter(Document.status == "SHREDDED").count()
    total_events = db.query(SiemEvent).count()

    sev_rows = (
        db.query(SiemEvent.severity, func.count(SiemEvent.id))
        .group_by(SiemEvent.severity)
        .all()
    )
    severity_counts = {sev: cnt for sev, cnt in sev_rows}

    recent_events = db.query(SiemEvent).order_by(SiemEvent.created_at.desc()).limit(30).all()
    incidents = db.query(SecurityIncident).order_by(SecurityIncident.detected_at.desc()).limit(15).all()
    policies = db.query(SecurityPolicy).order_by(SecurityPolicy.id.asc()).all()

    return jsonify({
        "metrics": {
            "total_documents": total_docs,
            "active_documents": active_docs,
            "shredded_documents": shredded_docs,
            "total_siem_events": total_events,
            "open_or_contained_incidents": len(incidents),
            "blocked_ips_count": len(BLOCKED_IPS),
            "severity_counts": severity_counts,
        },
        "blocked_ips": [
            {"ip": ip, "blocked_until": until.isoformat() + "Z"}
            for ip, until in BLOCKED_IPS.items()
        ],
        "policies": [
            {
                "id": p.id,
                "policy_name": p.policy_name,
                "policy_type": p.policy_type,
                "threshold_val": p.threshold_val,
                "window_seconds": p.window_seconds,
                "severity": p.severity,
                "auto_action": p.auto_action,
                "is_enabled": p.is_enabled,
            }
            for p in policies
        ],
        "incidents": [
            {
                "incident_code": inc.incident_code,
                "severity": inc.severity,
                "status": inc.status,
                "affected_records_count": inc.affected_records_count,
                "summary": inc.summary,
                "detected_at": inc.detected_at.isoformat() + "Z",
            }
            for inc in incidents
        ],
        "events": [
            {
                "event_uuid": ev.event_uuid,
                "source_module": ev.source_module,
                "actor_ip": ev.actor_ip,
                "doc_token": ev.doc_token,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "detail": json.loads(ev.detail_json),
                "cef_line": ev.cef_line,
                "created_at": ev.created_at.isoformat() + "Z",
            }
            for ev in recent_events
        ],
    })


@bp_siem.post("/siem/policies/<int:policy_id>/toggle")
def toggle_policy(policy_id: int):
    db = g.db
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).first()
    if not policy:
        return jsonify({"error": "Policy not found."}), 404
    policy.is_enabled = not policy.is_enabled
    db.commit()
    return jsonify({"id": policy.id, "policy_name": policy.policy_name, "is_enabled": policy.is_enabled})


@bp_siem.post("/siem/unblock-ip")
def admin_unblock_ip():
    data = request.get_json(silent=True) or {}
    ip_addr = str(data.get("ip") or "").strip()
    if not ip_addr:
        return jsonify({"error": "IP address is required."}), 400
    unblock_ip(ip_addr)
    return jsonify({"unblocked": ip_addr})


@bp_siem.get("/siem/export")
def export_siem_logs():
    db = g.db
    fmt = request.args.get("format", "cef").lower()
    events = db.query(SiemEvent).order_by(SiemEvent.created_at.desc()).limit(500).all()

    if fmt == "json":
        payload = [
            {
                "event_uuid": ev.event_uuid,
                "timestamp": ev.created_at.isoformat() + "Z",
                "source_module": ev.source_module,
                "actor_ip": ev.actor_ip,
                "doc_token": ev.doc_token,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "detail": json.loads(ev.detail_json),
            }
            for ev in events
        ]
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=docshield_siem_logs.json"},
        )

    cef_text = "\n".join(ev.cef_line for ev in events)
    return Response(
        cef_text,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=docshield_siem_logs.cef"},
    )


@bp_siem.get("/incidents/<incident_code>/gdpr-report")
def get_gdpr_breach_report(incident_code: str):
    db = g.db
    inc = db.query(SecurityIncident).filter(SecurityIncident.incident_code == incident_code).first()
    if not inc:
        return jsonify({"error": "Incident not found."}), 404
    return jsonify(json.loads(inc.breach_report_json or "{}"))
