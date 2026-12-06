"""Guardium-inspired Database Activity Monitor (DAM) & SQL policy enforcement engine."""

import re
from typing import Any, Dict, Optional

import sqlparse
from sqlalchemy.orm import Session

from app.models import SecurityPolicy
from app.services.mini_siem import create_incident, record_siem_event

SENSITIVE_TABLES = {"documents", "encryption_keys", "users", "access_audit_logs", "siem_events"}
SENSITIVE_COLUMNS = {"wrapped_dek", "password_hash", "pin_hash", "id_hmac_token", "nonce"}


def inspect_database_query(
    db: Session,
    sql_query: str,
    actor_ip: str = "127.0.0.1",
    actor_role: str = "VERIFIER",
    actor_user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Parse SQL intent and enforce Guardium-style database activity policies."""
    cleaned = sql_query.strip()
    if not cleaned:
        return {"allowed": False, "reason": "Empty SQL query.", "severity": "LOW", "incident_code": None}

    parsed_stmts = sqlparse.parse(cleaned)
    first_stmt = parsed_stmts[0] if parsed_stmts else None
    stmt_type = first_stmt.get_type() if first_stmt else "UNKNOWN"
    upper = cleaned.upper()

    violation_policy_type = None
    violation_reason = None
    severity = "INFO"

    # 1. Tampering / DDL / Audit Log destruction checks
    if stmt_type in ("DROP", "TRUNCATE", "ALTER") or re.search(
        r"\bDELETE\s+FROM\s+(ACCESS_AUDIT_LOGS|SIEM_EVENTS|ENCRYPTION_KEYS)\b", upper
    ):
        violation_policy_type = "SQL_BLOCK"
        violation_reason = "Blocked destructive DDL or audit-trail tampering attempt on protected vault tables."
        severity = "CRITICAL"

    # 2. Raw encryption key / credential column access
    elif any(col.upper() in upper for col in SENSITIVE_COLUMNS):
        violation_policy_type = "SQL_BLOCK"
        violation_reason = "Blocked direct query against cryptographic key/credential columns (wrapped_dek, password_hash, pin_hash)."
        severity = "CRITICAL"

    # 3. Unmasked SELECT * on sensitive tables by non-admin roles
    elif re.search(r"\bSELECT\s+\*\s+FROM\s+(" + "|".join(t.upper() for t in SENSITIVE_TABLES) + r")\b", upper):
        if actor_role.upper() != "ADMIN" or "ENCRYPTION_KEYS" in upper or "USERS" in upper:
            violation_policy_type = "SQL_BLOCK"
            violation_reason = "Blocked unmasked SELECT * wildcard dump on sensitive PII/Vault table."
            severity = "CRITICAL"

    # 4. Bulk export / exfiltration patterns (INTO OUTFILE / COPY / no LIMIT on bulk table)
    elif re.search(r"\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|COPY\s+.*\s+TO)\b", upper) or (
        "FROM DOCUMENTS" in upper and "LIMIT" not in upper and "COUNT(" not in upper and actor_role.upper() != "ADMIN"
    ):
        violation_policy_type = "BULK_EXPORT"
        violation_reason = "Blocked unbounded bulk data export from KYC documents table without LIMIT or aggregation."
        severity = "HIGH"

    if violation_policy_type:
        policy = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.policy_type == violation_policy_type, SecurityPolicy.is_enabled == True)  # noqa: E712
            .first()
        )
        siem_res = record_siem_event(
            db=db,
            source_module="DB_MONITOR",
            actor_ip=actor_ip,
            actor_user_id=actor_user_id,
            event_type=f"DAM_POLICY_VIOLATION_{violation_policy_type}",
            severity=severity,
            detail={
                "message": violation_reason,
                "sql_query": cleaned[:400],
                "stmt_type": stmt_type,
                "actor_role": actor_role,
            },
            run_correlation=False,
        )
        inc = create_incident(
            db=db,
            policy=policy,
            trigger_event=siem_res["event"],
            severity=severity,
            summary=f"Guardium DAM blocked {actor_role} query: {violation_reason}",
            affected_records_count=1,
            auto_action_taken="QUERY_BLOCKED_AT_GATEWAY",
        )
        return {
            "allowed": False,
            "stmt_type": stmt_type,
            "violated_policy": policy.policy_name if policy else violation_policy_type,
            "severity": severity,
            "reason": violation_reason,
            "incident_code": inc.incident_code,
        }

    # Permitted tokenized/aggregated query is still audited in the DAM log
    record_siem_event(
        db=db,
        source_module="DB_MONITOR",
        actor_ip=actor_ip,
        actor_user_id=actor_user_id,
        event_type="DAM_QUERY_ALLOWED",
        severity="INFO",
        detail={
            "message": "Compliant tokenized/aggregated query permitted by DAM.",
            "sql_query": cleaned[:400],
            "stmt_type": stmt_type,
            "actor_role": actor_role,
        },
        run_correlation=False,
    )
    return {
        "allowed": True,
        "stmt_type": stmt_type,
        "violated_policy": None,
        "severity": "INFO",
        "reason": "Query complies with Guardium DAM masking & least-privilege policies.",
        "incident_code": None,
    }
