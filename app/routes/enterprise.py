"""Enterprise Big Data KYC batch discovery, k-anonymity repair & CSV download routes."""

import json
from typing import Dict

from flask import Blueprint, Response, g, jsonify, request

from app.models import EnterpriseKycBatch, User
from app.services.bigdata_scanner import scan_and_protect_kyc_csv
from app.services.crypto_vault import hash_secret
from app.services.mini_siem import record_siem_event

bp_enterprise = Blueprint("enterprise", __name__, url_prefix="/api/v1")

# Ephemeral cache of full protected CSV outputs keyed by batch ID
PROTECTED_CSV_CACHE: Dict[int, tuple] = {}

SAMPLE_KYC_CSV = """customer_name,age,city,aadhaar_number,pan_number,phone,email,medical_diagnosis
Aarav Sharma,27,Bengaluru,499118665246,ABCDE1234F,9876543210,aarav.sharma@example.com,Hypertension
Priya Nair,24,Kochi,234567890126,FGHIJ5678K,9123456780,priya.nair@example.org,None
Rohan Verma,34,Pune,345678901234,LMNOP9012Q,9988776655,rohan.verma@mail.in,Type-2 Diabetes
Meera Iyer,29,Chennai,999941057058,QRSTU3456V,9811223344,meera.iyer@example.net,Asthma
Vikram Patel,38,Ahmedabad,567890123456,VWXYZ7890A,9765432109,vikram.p@example.com,None
Ananya Rao,22,Hyderabad,499118665246,BCDEF2345G,9845012345,ananya.rao@example.in,None
Kabir Mehta,31,Mumbai,234567890126,CDEFG3456H,9820012345,kabir.m@example.com,Diabetes
Neha Kapoor,26,Delhi,345678901234,DEFGH4567J,9810012345,neha.k@example.org,Asthma
"""


def _get_or_create_enterprise_user(db) -> User:
    user = db.query(User).filter(User.email == "kyc-admin@enterprise.local").first()
    if not user:
        user = User(
            email="kyc-admin@enterprise.local",
            password_hash=hash_secret("demo-enterprise-pass"),
            role="ADMIN",
            organization="Telecom KYC Data Lake",
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return user


@bp_enterprise.get("/enterprise/sample-csv")
def get_sample_kyc_csv():
    return jsonify({"batch_name": "Telecom_Healthcare_KYC_Batch_2026.csv", "csv_text": SAMPLE_KYC_CSV})


@bp_enterprise.post("/enterprise/batch-scan")
def run_enterprise_batch_scan():
    db = g.db
    actor_ip = request.remote_addr or "127.0.0.1"
    user = _get_or_create_enterprise_user(db)

    if "file" in request.files:
        batch_name = request.files["file"].filename or "uploaded_kyc_batch.csv"
        csv_text = request.files["file"].read().decode("utf-8", errors="replace")
        apply_k = str(request.form.get("apply_k_anonymity", "false")).lower() in ("true", "1", "yes")
    else:
        data = request.get_json(silent=True) or {}
        batch_name = str(data.get("batch_name") or "Inline_KYC_Batch.csv")
        csv_text = str(data.get("csv_text") or "")
        apply_k = bool(data.get("apply_k_anonymity", False))

    if not csv_text.strip():
        return jsonify({"error": "CSV content is empty."}), 400

    try:
        result = scan_and_protect_kyc_csv(csv_text, apply_k_anonymity=apply_k)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    batch = EnterpriseKycBatch(
        batch_name=batch_name,
        uploaded_by=user.id,
        total_records=result["total_records"],
        pii_summary_json=json.dumps(result["pii_summary"]),
        risk_score=result["risk_score"],
        protection_applied=result["protection_applied"],
    )
    db.add(batch)
    db.commit()
    db.refresh(batch)

    PROTECTED_CSV_CACHE[batch.id] = (f"protected_{batch_name}", result["protected_csv"])

    record_siem_event(
        db=db,
        source_module="KYC_BATCH",
        actor_ip=actor_ip,
        actor_user_id=user.id,
        event_type="BIGDATA_PII_BATCH_PROTECTED",
        severity="INFO" if result["risk_score"] < 70 else "MEDIUM",
        detail={
            "message": f"Scanned {result['total_records']} records in {batch_name}; Risk={result['risk_score']}/100.",
            "pii_summary": result["pii_summary"],
            "k_anonymity": result["k_anonymity"],
        },
        run_correlation=False,
    )

    return jsonify({
        "batch_id": batch.id,
        "batch_name": batch_name,
        "download_url": f"/api/v1/enterprise/batches/{batch.id}/download",
        **result,
    }), 201


@bp_enterprise.get("/enterprise/batches/<int:batch_id>/download")
def download_protected_batch_csv(batch_id: int):
    cached = PROTECTED_CSV_CACHE.get(batch_id)
    if not cached:
        return jsonify({"error": "Protected CSV cache expired; please re-scan the batch."}), 404
    filename, csv_content = cached
    safe_name = filename.replace('"', "").replace("\n", "")
    return Response(
        csv_content,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@bp_enterprise.get("/enterprise/batches")
def list_enterprise_batches():
    db = g.db
    batches = db.query(EnterpriseKycBatch).order_by(EnterpriseKycBatch.created_at.desc()).limit(20).all()
    return jsonify({
        "batches": [
            {
                "id": b.id,
                "batch_name": b.batch_name,
                "total_records": b.total_records,
                "pii_summary": json.loads(b.pii_summary_json),
                "risk_score": b.risk_score,
                "protection_applied": b.protection_applied,
                "download_available": b.id in PROTECTED_CSV_CACHE,
                "download_url": f"/api/v1/enterprise/batches/{b.id}/download" if b.id in PROTECTED_CSV_CACHE else None,
                "created_at": b.created_at.isoformat() + "Z",
            }
            for b in batches
        ]
    })
