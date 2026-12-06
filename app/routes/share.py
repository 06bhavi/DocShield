"""Verifier view-only share link routes with live IP watermarking and audit logging."""

import hashlib
import hmac
import secrets
from flask import Blueprint, Response, g, jsonify, make_response, render_template, request

from app.models import AccessAuditLog, ShareLink, utcnow
from app.services.crypto_vault import crypto_shred_document, decrypt_document_blob, verify_secret
from app.services.masking_watermark import stamp_live_viewer_watermark
from app.services.mini_siem import record_siem_event

bp_share = Blueprint("share", __name__)


@bp_share.get("/share/<share_slug>")
def share_viewer_page(share_slug: str):
    db = g.db
    link = db.query(ShareLink).filter(ShareLink.share_slug == share_slug).first()
    pin_required = bool(link and link.pin_hash)
    resp = make_response(
        render_template(
            "share_view.html",
            share_slug=share_slug,
            pin_required=pin_required,
            device_lock_enabled=bool(link and link.device_lock_enabled),
            link_exists=bool(link),
        )
    )
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    return resp


@bp_share.post("/api/v1/share/<share_slug>/render")
def render_shared_document(share_slug: str):
    db = g.db
    actor_ip = request.remote_addr or "127.0.0.1"
    user_agent = (request.headers.get("User-Agent") or "Unknown")[:250]

    link = db.query(ShareLink).filter(ShareLink.share_slug == share_slug).first()
    if not link:
        record_siem_event(
            db=db,
            source_module="WEB_APP",
            actor_ip=actor_ip,
            event_type="INVALID_SHARE_SLUG",
            severity="MEDIUM",
            detail={"message": f"Attempted access to non-existent share link {share_slug[:12]}..."},
        )
        return jsonify({"error": "Share link not found or already purged."}), 404

    doc = link.document
    now = utcnow()

    if link.is_revoked or doc.status in ("REVOKED", "SHREDDED"):
        db.add(AccessAuditLog(doc_id=doc.id, share_link_id=link.id, viewer_ip=actor_ip, user_agent=user_agent, action="DENIED_REVOKED"))
        db.commit()
        record_siem_event(
            db=db,
            source_module="VAULT_KMS",
            actor_ip=actor_ip,
            doc_token=doc.doc_token,
            event_type="DENIED_REVOKED",
            severity="MEDIUM",
            detail={"message": f"Access denied to revoked/shredded document {doc.doc_token}."},
        )
        return jsonify({"error": "This document link was revoked and crypto-shredded by the owner."}), 410

    if link.expires_at <= now or doc.expires_at <= now:
        crypto_shred_document(db, doc)
        db.add(AccessAuditLog(doc_id=doc.id, share_link_id=link.id, viewer_ip=actor_ip, user_agent=user_agent, action="DENIED_EXPIRED"))
        db.commit()
        record_siem_event(
            db=db,
            source_module="VAULT_KMS",
            actor_ip=actor_ip,
            doc_token=doc.doc_token,
            event_type="DENIED_EXPIRED",
            severity="MEDIUM",
            detail={"message": f"Expired link access attempt for {doc.doc_token}; document crypto-shredded."},
        )
        return jsonify({"error": "Share link expired. Document has been automatically crypto-shredded."}), 410

    if link.current_views >= link.max_views:
        link.is_revoked = True
        db.commit()
        db.add(AccessAuditLog(doc_id=doc.id, share_link_id=link.id, viewer_ip=actor_ip, user_agent=user_agent, action="DENIED_REVOKED"))
        db.commit()
        record_siem_event(
            db=db,
            source_module="VAULT_KMS",
            actor_ip=actor_ip,
            doc_token=doc.doc_token,
            event_type="DENIED_REVOKED",
            severity="MEDIUM",
            detail={"message": f"Max view limit ({link.max_views}) reached for {doc.doc_token}."},
        )
        return jsonify({"error": "Maximum view limit reached for this secure link."}), 410

    if link.pin_hash:
        payload = request.get_json(silent=True) or {}
        pin = str(payload.get("pin") or "").strip()
        if not verify_secret(pin, link.pin_hash):
            db.add(AccessAuditLog(doc_id=doc.id, share_link_id=link.id, viewer_ip=actor_ip, user_agent=user_agent, action="DENIED_PIN"))
            db.commit()
            record_siem_event(
                db=db,
                source_module="WEB_APP",
                actor_ip=actor_ip,
                doc_token=doc.doc_token,
                event_type="DENIED_PIN",
                severity="HIGH",
                detail={"message": f"Incorrect PIN entered for shared document {doc.doc_token}."},
            )
            return jsonify({"error": "Invalid verification PIN."}), 403

    newly_bound_device_token = None
    if link.device_lock_enabled:
        cookie_name = f"ds_dev_{share_slug}"
        dev_token = request.cookies.get(cookie_name) or request.headers.get("X-Device-Token") or ""
        if not link.locked_device_hash:
            newly_bound_device_token = dev_token or secrets.token_urlsafe(24)
            link.locked_device_hash = hashlib.sha256(
                f"{newly_bound_device_token}|{user_agent}".encode("utf-8")
            ).hexdigest()
            db.commit()
        else:
            candidate = (
                hashlib.sha256(f"{dev_token}|{user_agent}".encode("utf-8")).hexdigest()
                if dev_token
                else ""
            )
            if not dev_token or not hmac.compare_digest(candidate, link.locked_device_hash):
                db.add(
                    AccessAuditLog(
                        doc_id=doc.id,
                        share_link_id=link.id,
                        viewer_ip=actor_ip,
                        user_agent=user_agent,
                        action="DENIED_DEVICE_LOCK",
                    )
                )
                db.commit()
                record_siem_event(
                    db=db,
                    source_module="WEB_APP",
                    actor_ip=actor_ip,
                    doc_token=doc.doc_token,
                    event_type="DENIED_DEVICE_LOCK",
                    severity="HIGH",
                    detail={"message": f"Forwarded/secondary device blocked on device-locked link {doc.doc_token}."},
                )
                return jsonify({
                    "error": "Access denied: This link is device-locked to the first verifier browser/device."
                }), 403

    try:
        plaintext_png = decrypt_document_blob(doc, doc.encryption_key)
    except (PermissionError, FileNotFoundError) as exc:
        return jsonify({"error": str(exc)}), 410

    live_png = stamp_live_viewer_watermark(
        png_bytes=plaintext_png,
        viewer_ip=actor_ip,
        viewed_at_utc=now.strftime("%Y-%m-%d %H:%M:%S"),
    )

    link.current_views += 1
    remaining_views = max(0, link.max_views - link.current_views)
    burn_now = link.max_views == 1 and link.current_views >= 1

    db.add(
        AccessAuditLog(
            doc_id=doc.id,
            share_link_id=link.id,
            viewer_ip=actor_ip,
            user_agent=user_agent,
            action="VIEW_GRANTED",
        )
    )
    db.commit()

    record_siem_event(
        db=db,
        source_module="VAULT_KMS",
        actor_ip=actor_ip,
        doc_token=doc.doc_token,
        event_type="VIEW_GRANTED",
        severity="INFO",
        detail={
            "message": f"View-only access granted ({link.current_views}/{link.max_views}) for {doc.doc_token}.",
            "purpose": doc.purpose,
        },
    )

    if burn_now:
        doc_token_val = doc.doc_token
        crypto_shred_document(db, doc)
        db.add(
            AccessAuditLog(
                doc_id=doc.id,
                share_link_id=link.id,
                viewer_ip=actor_ip,
                user_agent=user_agent,
                action="SHREDDED",
            )
        )
        db.commit()
        record_siem_event(
            db=db,
            source_module="VAULT_KMS",
            actor_ip=actor_ip,
            doc_token=doc_token_val,
            event_type="BURN_AFTER_VIEW_SHREDDED",
            severity="INFO",
            detail={"message": f"Single-use document {doc_token_val} burned & crypto-shredded after 1st view."},
            run_correlation=False,
        )

    resp = Response(live_png, mimetype="image/png")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["X-DocShield-Views-Remaining"] = str(remaining_views)
    resp.headers["X-DocShield-Burned"] = "true" if burn_now else "false"
    if newly_bound_device_token:
        resp.set_cookie(
            f"ds_dev_{share_slug}",
            newly_bound_device_token,
            httponly=True,
            samesite="Lax",
            max_age=60 * 60 * 24 * 30,
        )
    return resp
