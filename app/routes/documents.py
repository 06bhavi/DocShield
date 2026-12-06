"""Citizen Document Shield routes: upload, OCR discovery, masking, encryption, audit, and crypto-shredding."""

import base64
import json
import secrets
import uuid
from datetime import timedelta
from typing import Dict

from flask import Blueprint, Response, g, jsonify, request

from app.config import PURPOSE_PRESETS
from app.models import AccessAuditLog, Document, EncryptionKey, ShareLink, User, utcnow
from app.services.crypto_vault import (
    crypto_shred_document,
    encrypt_and_store_blob,
    hash_secret,
    tokenize_pii,
)
from app.services.masking_watermark import (
    apply_masking_and_watermark,
    generate_share_qr_b64,
    png_to_protected_pdf,
)
from app.services.ocr_discovery import analyze_id_document
from app.services.sanitizer import (
    InvalidUploadError,
    generate_synthetic_id_image,
    generate_synthetic_id_pdf,
    validate_and_sanitize_document,
)
from app.services.mini_siem import record_siem_event

bp_documents = Blueprint("documents", __name__, url_prefix="/api/v1")

# Ephemeral RAM staging for analyzed images prior to protection (auto-cleaned after 15 mins)
STAGED_UPLOADS: Dict[str, dict] = {}


def _get_or_create_default_citizen(db) -> User:
    user = db.query(User).filter(User.email == "citizen@docshield.local").first()
    if not user:
        user = User(
            email="citizen@docshield.local",
            password_hash=hash_secret("demo-citizen-pass"),
            role="CITIZEN",
            organization="Citizen Portal",
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return user


def _cleanup_stale_stages() -> None:
    cutoff = utcnow() - timedelta(minutes=15)
    stale_keys = [k for k, v in STAGED_UPLOADS.items() if v["created_at"] < cutoff]
    for k in stale_keys:
        STAGED_UPLOADS.pop(k, None)


@bp_documents.get("/presets")
def get_presets():
    return jsonify({"presets": PURPOSE_PRESETS})


@bp_documents.get("/demo/sample-id")
def get_sample_id():
    doc_type = request.args.get("doc_type", "AADHAAR").upper()
    png_bytes = generate_synthetic_id_image(doc_type)
    return Response(png_bytes, mimetype="image/png")


@bp_documents.get("/demo/sample-pdf")
def get_sample_pdf():
    doc_type = request.args.get("doc_type", "AADHAAR").upper()
    pdf_bytes = generate_synthetic_id_pdf(doc_type)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=demo_{doc_type.lower()}.pdf"},
    )


@bp_documents.post("/documents/analyze")
def analyze_document():
    _cleanup_stale_stages()
    db = g.db
    actor_ip = request.remote_addr or "127.0.0.1"
    hint_doc_type = request.form.get("doc_type") or (request.json.get("doc_type") if request.is_json else None)
    use_sample = request.form.get("use_sample") or (request.json.get("use_sample") if request.is_json else None)
    use_sample_pdf = request.form.get("use_sample_pdf") or (request.json.get("use_sample_pdf") if request.is_json else None)
    pdf_password = request.form.get("pdf_password") or (request.json.get("pdf_password") if request.is_json else None)

    uploaded_filename = None
    try:
        if use_sample_pdf:
            raw_bytes = generate_synthetic_id_pdf(use_sample_pdf, pdf_password=pdf_password)
            hint_doc_type = hint_doc_type or use_sample_pdf
        elif use_sample:
            raw_bytes = generate_synthetic_id_image(use_sample)
            hint_doc_type = hint_doc_type or use_sample
        elif "file" in request.files:
            uploaded_file = request.files["file"]
            uploaded_filename = uploaded_file.filename
            raw_bytes = uploaded_file.read()
        else:
            return jsonify({"error": "No file uploaded and use_sample not specified."}), 400

        clean_png, width, height, src_fmt, extracted_pdf_text = validate_and_sanitize_document(
            raw_bytes, pdf_password=pdf_password
        )
    except InvalidUploadError as exc:
        record_siem_event(
            db=db,
            source_module="WEB_APP",
            actor_ip=actor_ip,
            event_type="INVALID_FILE_UPLOAD_BLOCKED",
            severity="MEDIUM",
            detail={"message": str(exc)},
        )
        return jsonify({"error": str(exc)}), 400

    analysis = analyze_id_document(
        clean_png,
        width,
        height,
        hint_doc_type=hint_doc_type,
        extra_text=extracted_pdf_text,
        filename_hint=uploaded_filename,
    )
    stage_id = f"stg_{uuid.uuid4().hex}"
    STAGED_UPLOADS[stage_id] = {
        "png_bytes": clean_png,
        "width": width,
        "height": height,
        "analysis": analysis,
        "created_at": utcnow(),
    }

    record_siem_event(
        db=db,
        source_module="OCR_ENGINE",
        actor_ip=actor_ip,
        event_type="PII_DISCOVERY_COMPLETED",
        severity="INFO",
        detail={
            "message": f"Sanitized ({src_fmt}->PNG, EXIF stripped) & analyzed {analysis['doc_type']} via {analysis['ocr_mode']}.",
            "doc_type": analysis["doc_type"],
            "ocr_mode": analysis["ocr_mode"],
        },
        run_correlation=False,
    )

    return jsonify({
        "stage_id": stage_id,
        "width": width,
        "height": height,
        "source_format": src_fmt,
        "doc_type": analysis["doc_type"],
        "pii_classification": analysis["pii_classification"],
        "ocr_mode": analysis["ocr_mode"],
        "detected_fields": analysis["detected_fields"],
        "extracted_id_preview": analysis["extracted_id_preview"],
        "regions": analysis["regions"],
        "sanitized_preview_b64": base64.b64encode(clean_png).decode("utf-8"),
    })


@bp_documents.post("/documents/protect")
def protect_document():
    data = request.get_json(silent=True) or {}
    stage_id = data.get("stage_id")
    staged = STAGED_UPLOADS.pop(stage_id, None) if stage_id else None
    if not staged:
        return jsonify({"error": "Invalid or expired upload stage_id. Please analyze the ID again."}), 400

    db = g.db
    actor_ip = request.remote_addr or "127.0.0.1"
    citizen = _get_or_create_default_citizen(db)

    purpose = str(data.get("purpose") or "SIM_VERIFICATION").upper()
    preset = PURPOSE_PRESETS.get(purpose, PURPOSE_PRESETS["CUSTOM"])

    try:
        burn_after_view = bool(data.get("burn_after_view", False))
        device_lock = bool(data.get("device_lock", False))
        lock_pdf_with_pin = bool(data.get("lock_pdf_with_pin", False))
        ttl_minutes = max(1, min(43200, int(data.get("ttl_minutes") or preset["default_ttl_minutes"])))
        max_views = 1 if burn_after_view else max(1, min(100, int(data.get("max_views") or 5)))
    except (TypeError, ValueError):
        return jsonify({"error": "ttl_minutes and max_views must be valid integers."}), 400

    mask_fields = data.get("mask_fields")
    if not isinstance(mask_fields, list):
        mask_fields = preset["mask_fields"]

    pin = str(data.get("pin") or "").strip()
    custom_wm = str(data.get("custom_watermark") or "").strip()

    now = utcnow()
    expires_at = now + timedelta(minutes=ttl_minutes)
    wm_prefix = custom_wm or preset["watermark_prefix"]
    watermark_text = f"{wm_prefix} | EXPIRES {expires_at.strftime('%d-%b-%Y %H:%M UTC')}"

    analysis = staged["analysis"]
    regions_to_use = dict(analysis["regions"])
    custom_regions = data.get("custom_regions")
    if isinstance(custom_regions, dict):
        for k, box in custom_regions.items():
            if isinstance(box, list) and len(box) == 4:
                try:
                    regions_to_use[str(k)] = [int(round(float(v))) for v in box]
                except (TypeError, ValueError):
                    pass

    extra_boxes = []
    if isinstance(data.get("extra_boxes"), list):
        for box in data["extra_boxes"]:
            if isinstance(box, list) and len(box) == 4:
                try:
                    extra_boxes.append([int(round(float(v))) for v in box])
                except (TypeError, ValueError):
                    pass

    protected_png = apply_masking_and_watermark(
        png_bytes=staged["png_bytes"],
        regions=regions_to_use,
        mask_fields=mask_fields,
        watermark_text=watermark_text,
        extra_boxes=extra_boxes,
    )
    pdf_pwd = pin if (lock_pdf_with_pin and pin) else None
    protected_pdf_bytes = png_to_protected_pdf(protected_png, pdf_password=pdf_pwd)

    doc_token = f"doc_{secrets.token_hex(12)}"
    raw_id = analysis.get("raw_extracted_id")
    id_hmac = tokenize_pii(raw_id, prefix=f"tok_{analysis['doc_type'].lower()}") if raw_id else None

    blob_path, wrapped_dek, wrap_nonce = encrypt_and_store_blob(doc_token, protected_png)

    doc = Document(
        doc_token=doc_token,
        owner_id=citizen.id,
        doc_type=analysis["doc_type"],
        pii_classification=analysis["pii_classification"],
        id_hmac_token=id_hmac,
        detected_fields=json.dumps(analysis["detected_fields"]),
        masked_fields=json.dumps(mask_fields),
        purpose=purpose,
        watermark_text=watermark_text,
        blob_path=blob_path,
        status="ACTIVE",
        expires_at=expires_at,
    )
    db.add(doc)
    db.flush()

    enc_key = EncryptionKey(
        doc_id=doc.id,
        wrapped_dek=wrapped_dek,
        nonce=wrap_nonce,
        key_status="ACTIVE",
    )
    share_slug = secrets.token_urlsafe(24)
    share_link = ShareLink(
        doc_id=doc.id,
        share_slug=share_slug,
        pin_hash=hash_secret(pin) if pin else None,
        max_views=max_views,
        current_views=0,
        is_revoked=False,
        device_lock_enabled=device_lock,
        expires_at=expires_at,
    )
    db.add_all([enc_key, share_link])
    db.commit()

    share_url_path = f"/share/{share_slug}"
    full_share_url = f"{request.host_url.rstrip('/')}{share_url_path}"
    share_qr_b64 = generate_share_qr_b64(full_share_url)

    record_siem_event(
        db=db,
        source_module="VAULT_KMS",
        actor_ip=actor_ip,
        actor_user_id=citizen.id,
        doc_token=doc_token,
        event_type="DOC_MASKED_AND_ENCRYPTED",
        severity="INFO",
        detail={
            "message": f"Document {doc_token} protected ({purpose}), AES-256-GCM wrapped, TTL={ttl_minutes}m.",
            "masked_fields": mask_fields,
            "has_pin": bool(pin),
            "device_lock": device_lock,
        },
        run_correlation=False,
    )

    return jsonify({
        "doc_token": doc_token,
        "share_slug": share_slug,
        "share_url": share_url_path,
        "full_share_url": full_share_url,
        "share_qr_b64": share_qr_b64,
        "purpose": purpose,
        "watermark_text": watermark_text,
        "masked_fields": mask_fields,
        "id_hmac_token": id_hmac,
        "expires_at": expires_at.isoformat() + "Z",
        "max_views": max_views,
        "burn_after_view": burn_after_view,
        "device_lock_enabled": device_lock,
        "pin_protected": bool(pin),
        "pdf_pin_encrypted": bool(pdf_pwd),
        "protected_preview_b64": base64.b64encode(protected_png).decode("utf-8"),
        "protected_pdf_b64": base64.b64encode(protected_pdf_bytes).decode("utf-8"),
    }), 201


@bp_documents.get("/documents")
def list_documents():
    db = g.db
    docs = db.query(Document).order_by(Document.created_at.desc()).limit(50).all()
    items = []
    for d in docs:
        link = d.share_links[0] if d.share_links else None
        items.append({
            "doc_token": d.doc_token,
            "doc_type": d.doc_type,
            "purpose": d.purpose,
            "status": d.status,
            "key_status": d.encryption_key.key_status if d.encryption_key else "UNKNOWN",
            "masked_fields": json.loads(d.masked_fields),
            "share_slug": link.share_slug if link else None,
            "share_url": f"/share/{link.share_slug}" if link else None,
            "current_views": link.current_views if link else 0,
            "max_views": link.max_views if link else 0,
            "device_lock_enabled": bool(link.device_lock_enabled) if link else False,
            "device_bound": bool(link and link.locked_device_hash),
            "expires_at": d.expires_at.isoformat() + "Z",
            "created_at": d.created_at.isoformat() + "Z",
            "shredded_at": d.shredded_at.isoformat() + "Z" if d.shredded_at else None,
        })
    return jsonify({"documents": items})


@bp_documents.get("/documents/<doc_token>/audit")
def get_document_audit(doc_token: str):
    db = g.db
    doc = db.query(Document).filter(Document.doc_token == doc_token).first()
    if not doc:
        return jsonify({"error": "Document not found."}), 404
    logs = (
        db.query(AccessAuditLog)
        .filter(AccessAuditLog.doc_id == doc.id)
        .order_by(AccessAuditLog.accessed_at.desc())
        .all()
    )
    return jsonify({
        "doc_token": doc.doc_token,
        "status": doc.status,
        "audit_logs": [
            {
                "viewer_ip": log.viewer_ip,
                "user_agent": log.user_agent,
                "action": log.action,
                "accessed_at": log.accessed_at.isoformat() + "Z",
            }
            for log in logs
        ],
    })


@bp_documents.post("/documents/<doc_token>/revoke")
def revoke_and_shred(doc_token: str):
    db = g.db
    actor_ip = request.remote_addr or "127.0.0.1"
    doc = db.query(Document).filter(Document.doc_token == doc_token).first()
    if not doc:
        return jsonify({"error": "Document not found."}), 404

    shredded = crypto_shred_document(db, doc)
    if shredded:
        db.add(
            AccessAuditLog(
                doc_id=doc.id,
                share_link_id=doc.share_links[0].id if doc.share_links else None,
                viewer_ip=actor_ip,
                user_agent=request.headers.get("User-Agent", "")[:200],
                action="SHREDDED",
            )
        )
        db.commit()
        record_siem_event(
            db=db,
            source_module="VAULT_KMS",
            actor_ip=actor_ip,
            doc_token=doc_token,
            event_type="DOC_CRYPTO_SHREDDED",
            severity="INFO",
            detail={"message": f"Owner revoked & crypto-shredded {doc_token} (DEK + blob destroyed)."},
            run_correlation=False,
        )

    return jsonify({"doc_token": doc.doc_token, "status": doc.status, "crypto_shredded": True})
