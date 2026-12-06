"""SQLAlchemy ORM models matching the 9-table Document Shield security schema."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime for consistent SQLite/PostgreSQL storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="CITIZEN")  # CITIZEN, VERIFIER, ADMIN
    organization = Column(String(255), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    documents = relationship("Document", back_populates="owner")


class Document(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, index=True)
    doc_token = Column(String(64), unique=True, nullable=False, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    doc_type = Column(String(32), nullable=False)  # AADHAAR, PAN, PASSPORT, OTHER
    pii_classification = Column(String(64), nullable=False, default="HIGH_SENSITIVITY_PII")
    id_hmac_token = Column(String(128), nullable=True, index=True)
    detected_fields = Column(Text, nullable=False)  # JSON
    masked_fields = Column(Text, nullable=False)    # JSON
    purpose = Column(String(64), nullable=False)
    watermark_text = Column(String(255), nullable=False)
    blob_path = Column(String(512), nullable=False)
    status = Column(String(32), nullable=False, default="ACTIVE")  # ACTIVE, EXPIRED, REVOKED, SHREDDED
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    shredded_at = Column(DateTime, nullable=True)

    owner = relationship("User", back_populates="documents")
    encryption_key = relationship("EncryptionKey", back_populates="document", uselist=False)
    share_links = relationship("ShareLink", back_populates="document")
    audit_logs = relationship("AccessAuditLog", back_populates="document")


class EncryptionKey(Base):
    __tablename__ = "encryption_keys"

    id = Column(Integer, primary_key=True, index=True)
    doc_id = Column(Integer, ForeignKey("documents.id"), unique=True, nullable=False)
    wrapped_dek = Column(Text, nullable=False)
    nonce = Column(String(128), nullable=False)
    key_status = Column(String(32), nullable=False, default="ACTIVE")  # ACTIVE, SHREDDED
    created_at = Column(DateTime, default=utcnow, nullable=False)
    destroyed_at = Column(DateTime, nullable=True)

    document = relationship("Document", back_populates="encryption_key")


class ShareLink(Base):
    __tablename__ = "share_links"

    id = Column(Integer, primary_key=True, index=True)
    doc_id = Column(Integer, ForeignKey("documents.id"), nullable=False)
    share_slug = Column(String(128), unique=True, nullable=False, index=True)
    pin_hash = Column(String(255), nullable=True)
    max_views = Column(Integer, default=5, nullable=False)
    current_views = Column(Integer, default=0, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    device_lock_enabled = Column(Boolean, default=False, nullable=False)
    locked_device_hash = Column(String(128), nullable=True)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    document = relationship("Document", back_populates="share_links")


class AccessAuditLog(Base):
    __tablename__ = "access_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    doc_id = Column(Integer, ForeignKey("documents.id"), nullable=False)
    share_link_id = Column(Integer, ForeignKey("share_links.id"), nullable=True)
    viewer_ip = Column(String(64), nullable=False)
    user_agent = Column(String(512), nullable=True)
    action = Column(String(64), nullable=False)
    accessed_at = Column(DateTime, default=utcnow, nullable=False)

    document = relationship("Document", back_populates="audit_logs")


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id = Column(Integer, primary_key=True, index=True)
    policy_name = Column(String(128), unique=True, nullable=False)
    policy_type = Column(String(64), nullable=False)  # RATE_LIMIT, SQL_BLOCK, BRUTE_FORCE, OFF_HOURS, BULK_EXPORT
    threshold_val = Column(Integer, nullable=False, default=1)
    window_seconds = Column(Integer, nullable=False, default=60)
    severity = Column(String(32), nullable=False, default="HIGH")
    auto_action = Column(String(64), nullable=False, default="ALERT_ONLY")
    is_enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class SiemEvent(Base):
    __tablename__ = "siem_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uuid = Column(String(64), unique=True, nullable=False, index=True)
    source_module = Column(String(64), nullable=False)  # WEB_APP, OCR_ENGINE, VAULT_KMS, DB_MONITOR, KYC_BATCH
    actor_ip = Column(String(64), nullable=False, index=True)
    actor_user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    doc_token = Column(String(64), nullable=True, index=True)
    event_type = Column(String(128), nullable=False, index=True)
    severity = Column(String(32), nullable=False, index=True)  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    detail_json = Column(Text, nullable=False)
    cef_line = Column(Text, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(64), unique=True, nullable=False, index=True)
    policy_id = Column(Integer, ForeignKey("security_policies.id"), nullable=True)
    trigger_event_id = Column(Integer, ForeignKey("siem_events.id"), nullable=True)
    severity = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False, default="OPEN")  # OPEN, CONTAINED, RESOLVED
    affected_records_count = Column(Integer, default=1, nullable=False)
    summary = Column(Text, nullable=False)
    breach_report_json = Column(Text, nullable=True)
    detected_at = Column(DateTime, default=utcnow, nullable=False)
    contained_at = Column(DateTime, nullable=True)


class EnterpriseKycBatch(Base):
    __tablename__ = "enterprise_kyc_batches"

    id = Column(Integer, primary_key=True, index=True)
    batch_name = Column(String(255), nullable=False)
    uploaded_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    total_records = Column(Integer, nullable=False)
    pii_summary_json = Column(Text, nullable=False)
    risk_score = Column(Float, nullable=False)
    protection_applied = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
