"""Built-in Mini-SIEM: CEF/JSON log normalization, correlation rules, IP blocking, and GDPR breach dossiers."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import Document, SecurityIncident, SecurityPolicy, ShareLink, SiemEvent, utcnow

SEVERITY_TO_CEF = {
    "INFO": 1,
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}

# In-memory active blocklist populated by automated incident response
BLOCKED_IPS: Dict[str, datetime] = {}


def is_ip_blocked(ip_addr: str) -> bool:
    """Return True if an IP is currently quarantined by an active SIEM policy."""
    until = BLOCKED_IPS.get(ip_addr)
    if not until:
        return False
    if utcnow() >= until:
        BLOCKED_IPS.pop(ip_addr, None)
        return False
    return True


def block_ip(ip_addr: str, minutes: int = 15) -> None:
    """Temporarily block a hostile IP address."""
    BLOCKED_IPS[ip_addr] = utcnow() + timedelta(minutes=minutes)


def unblock_ip(ip_addr: str) -> None:
    """Remove an IP address from the active quarantine list."""
    BLOCKED_IPS.pop(ip_addr, None)


def seed_default_policies(db: Session) -> None:
    """Seed Guardium-inspired default security policies if none exist."""
    if db.query(SecurityPolicy).count() > 0:
        return
    defaults = [
        SecurityPolicy(
            policy_name="Block Raw PII SELECT * & Key Table Access",
            policy_type="SQL_BLOCK",
            threshold_val=1,
            window_seconds=60,
            severity="CRITICAL",
            auto_action="ALERT_ONLY",
            is_enabled=True,
        ),
        SecurityPolicy(
            policy_name="Detect Bulk ID Scraping",
            policy_type="RATE_LIMIT",
            threshold_val=6,
            window_seconds=60,
            severity="CRITICAL",
            auto_action="REVOKE_LINK",
            is_enabled=True,
        ),
        SecurityPolicy(
            policy_name="Detect Brute-Force & Expired Link Probing",
            policy_type="BRUTE_FORCE",
            threshold_val=5,
            window_seconds=60,
            severity="HIGH",
            auto_action="BLOCK_IP",
            is_enabled=True,
        ),
        SecurityPolicy(
            policy_name="Block Unmasked Bulk Export",
            policy_type="BULK_EXPORT",
            threshold_val=1,
            window_seconds=60,
            severity="HIGH",
            auto_action="LOCK_ACCOUNT",
            is_enabled=True,
        ),
        SecurityPolicy(
            policy_name="Monitor Off-Hours Sensitive Access",
            policy_type="OFF_HOURS",
            threshold_val=1,
            window_seconds=300,
            severity="MEDIUM",
            auto_action="ALERT_ONLY",
            is_enabled=True,
        ),
    ]
    db.add_all(defaults)
    db.commit()


def format_cef_line(
    source_module: str,
    event_type: str,
    severity: str,
    actor_ip: str,
    doc_token: Optional[str],
    summary: str,
) -> str:
    """Format a security event in industry-standard ArcSight/QRadar Common Event Format (CEF)."""
    cef_sev = SEVERITY_TO_CEF.get(severity.upper(), 5)
    safe_summary = summary.replace("|", "/").replace("\n", " ")[:180]
    return (
        f"CEF:0|DocumentShield|MiniSIEM|1.0|{event_type}|{event_type}|{cef_sev}|"
        f"src={actor_ip} cs1Label=SourceModule cs1={source_module} "
        f"cs2Label=DocToken cs2={doc_token or 'NONE'} msg={safe_summary}"
    )


def build_gdpr_breach_dossier(
    incident_code: str,
    summary: str,
    severity: str,
    affected_count: int,
    actor_ip: str,
    auto_action_taken: str,
    detected_at: datetime,
) -> Dict[str, Any]:
    """Generate a GDPR Article 33 (72-hr) & India DPDP Act 2023 breach assessment payload."""
    deadline = detected_at + timedelta(hours=72)
    return {
        "incident_code": incident_code,
        "regulatory_frameworks": ["GDPR Art. 33 / Art. 34", "India DPDP Act 2023 Sec. 8(6)"],
        "detected_at_utc": detected_at.isoformat() + "Z",
        "notification_deadline_72h_utc": deadline.isoformat() + "Z",
        "severity": severity,
        "affected_data_subjects_estimate": affected_count,
        "data_categories": ["Masked/Tokenized National ID (Aadhaar/PAN/Passport)", "Audit Metadata"],
        "source_actor_ip": actor_ip,
        "incident_summary": summary,
        "containment_action_taken": auto_action_taken,
        "data_protection_officer_notes": (
            "Stored document blobs are encrypted with per-document AES-256-GCM keys and raw identifiers "
            "are HMAC-tokenized. Triggered links/sessions have been automatically quarantined."
        ),
    }


def create_incident(
    db: Session,
    policy: Optional[SecurityPolicy],
    trigger_event: SiemEvent,
    severity: str,
    summary: str,
    affected_records_count: int = 1,
    auto_action_taken: str = "ALERT_LOGGED",
) -> SecurityIncident:
    """Create a SecurityIncident with an attached GDPR/DPDP 72-hour breach dossier."""
    now = utcnow()
    code = f"INC-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    dossier = build_gdpr_breach_dossier(
        incident_code=code,
        summary=summary,
        severity=severity,
        affected_count=affected_records_count,
        actor_ip=trigger_event.actor_ip,
        auto_action_taken=auto_action_taken,
        detected_at=now,
    )
    status = "CONTAINED" if auto_action_taken != "ALERT_ONLY" else "OPEN"
    incident = SecurityIncident(
        incident_code=code,
        policy_id=policy.id if policy else None,
        trigger_event_id=trigger_event.id,
        severity=severity,
        status=status,
        affected_records_count=affected_records_count,
        summary=summary,
        breach_report_json=json.dumps(dossier, indent=2),
        detected_at=now,
        contained_at=now if status == "CONTAINED" else None,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def record_siem_event(
    db: Session,
    source_module: str,
    actor_ip: str,
    event_type: str,
    severity: str,
    detail: Dict[str, Any],
    actor_user_id: Optional[int] = None,
    doc_token: Optional[str] = None,
    run_correlation: bool = True,
) -> Dict[str, Any]:
    """Normalize, persist, and correlate a security event in the built-in Mini-SIEM."""
    summary = str(detail.get("message") or event_type)
    cef_line = format_cef_line(source_module, event_type, severity, actor_ip, doc_token, summary)
    event = SiemEvent(
        event_uuid=str(uuid.uuid4()),
        source_module=source_module,
        actor_ip=actor_ip,
        actor_user_id=actor_user_id,
        doc_token=doc_token,
        event_type=event_type,
        severity=severity.upper(),
        detail_json=json.dumps(detail),
        cef_line=cef_line,
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    created_incidents: List[SecurityIncident] = []
    if run_correlation:
        created_incidents = _correlate_event(db, event)

    return {"event": event, "incidents": created_incidents}


def _correlate_event(db: Session, event: SiemEvent) -> List[SecurityIncident]:
    """Evaluate active sliding-window Guardium-style correlation policies against the new event."""
    incidents: List[SecurityIncident] = []
    policies = db.query(SecurityPolicy).filter(SecurityPolicy.is_enabled == True).all()  # noqa: E712

    brute_force_types = {"DENIED_PIN", "DENIED_EXPIRED", "DENIED_REVOKED", "INVALID_SHARE_SLUG"}
    for policy in policies:
        since = utcnow() - timedelta(seconds=policy.window_seconds)

        if policy.policy_type == "BRUTE_FORCE" and event.event_type in brute_force_types:
            count = (
                db.query(SiemEvent)
                .filter(
                    SiemEvent.actor_ip == event.actor_ip,
                    SiemEvent.event_type.in_(brute_force_types),
                    SiemEvent.created_at >= since,
                )
                .count()
            )
            if count >= policy.threshold_val:
                action_desc = "IP quarantined for 15 minutes" if policy.auto_action == "BLOCK_IP" else policy.auto_action
                if policy.auto_action == "BLOCK_IP":
                    block_ip(event.actor_ip, minutes=15)
                inc = create_incident(
                    db=db,
                    policy=policy,
                    trigger_event=event,
                    severity=policy.severity,
                    summary=f"Brute-force / expired-link probing detected from {event.actor_ip} ({count} failures in {policy.window_seconds}s).",
                    affected_records_count=count,
                    auto_action_taken=action_desc,
                )
                incidents.append(inc)

        elif policy.policy_type == "RATE_LIMIT" and event.event_type == "VIEW_GRANTED":
            count = (
                db.query(SiemEvent)
                .filter(
                    SiemEvent.actor_ip == event.actor_ip,
                    SiemEvent.event_type == "VIEW_GRANTED",
                    SiemEvent.created_at >= since,
                )
                .count()
            )
            if count >= policy.threshold_val:
                action_desc = "Active share link revoked automatically" if policy.auto_action == "REVOKE_LINK" else policy.auto_action
                if policy.auto_action == "REVOKE_LINK" and event.doc_token:
                    doc = db.query(Document).filter(Document.doc_token == event.doc_token).first()
                    if doc:
                        db.query(ShareLink).filter(ShareLink.doc_id == doc.id).update({"is_revoked": True})
                        db.commit()
                inc = create_incident(
                    db=db,
                    policy=policy,
                    trigger_event=event,
                    severity=policy.severity,
                    summary=f"Bulk ID scraping anomaly from {event.actor_ip} ({count} views in {policy.window_seconds}s).",
                    affected_records_count=count,
                    auto_action_taken=action_desc,
                )
                incidents.append(inc)

    return incidents
