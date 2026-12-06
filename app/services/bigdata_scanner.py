"""Enterprise Big Data KYC scanner: PII/PHI discovery, k-anonymity risk repair, and CSV export."""

import csv
import io
import json
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

from app.services.crypto_vault import tokenize_pii
from app.services.ocr_discovery import AADHAAR_REGEX, PAN_REGEX, verify_verhoeff

EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_REGEX = re.compile(r"\b(?:\+91[\s-]?)?[6-9]\d{9}\b")
PHI_KEYWORDS = {"diabetes", "hiv", "cancer", "hypertension", "asthma", "diagnosis", "patient", "blood_group"}

CITY_TO_REGION = {
    "bengaluru": "South India",
    "bangalore": "South India",
    "chennai": "South India",
    "kochi": "South India",
    "hyderabad": "South India",
    "pune": "West India",
    "mumbai": "West India",
    "ahmedabad": "West India",
    "surat": "West India",
    "delhi": "North India",
    "new delhi": "North India",
    "noida": "North India",
    "jaipur": "North India",
    "chandigarh": "North India",
    "kolkata": "East India",
    "bhubaneswar": "East India",
}


def _mask_email(val: str) -> str:
    local, _, domain = val.partition("@")
    if len(local) <= 2:
        return f"***@{domain}"
    return f"{local[:2]}***@{domain}"


def _mask_phone(val: str) -> str:
    digits = re.sub(r"\D", "", val)
    return f"XXXXXX{digits[-4:]}" if len(digits) >= 4 else "XXXXXX"


def _generalize_quasi_value(col_lower: str, val: str) -> str:
    """Generalize quasi-identifiers (city, age, dob, pincode, diagnosis) to increase k-anonymity."""
    clean = val.strip()
    if not clean:
        return "*"
    if any(k in col_lower for k in ("city", "location", "town")):
        return CITY_TO_REGION.get(clean.lower(), "India-Region")
    if "age" in col_lower:
        digits = re.sub(r"\D", "", clean)
        if digits:
            age = int(digits)
            low = (age // 10) * 10
            return f"{low}-{low + 9}"
    if "dob" in col_lower or "birth" in col_lower:
        year_m = re.search(r"(19|20)\d{2}", clean)
        if year_m:
            decade = (int(year_m.group(0)) // 10) * 10
            return f"{decade}s"
    if any(k in col_lower for k in ("pin", "zip", "postal")):
        digits = re.sub(r"\D", "", clean)
        if len(digits) >= 3:
            return f"{digits[:3]}***"
    if any(k in col_lower for k in ("diagnosis", "condition", "medical", "phi")):
        return "No-Condition" if clean.lower() in ("none", "healthy", "nil", "na", "n/a") else "Clinical-Condition"
    return clean


def _compute_k_anonymity(rows: List[Dict[str, str]], quasi_cols: List[str]) -> Tuple[int, int, float]:
    """Return (min_k, unique_at_risk_rows, reidentification_risk_pct) over quasi-identifier columns."""
    if not rows or not quasi_cols:
        return (len(rows), 0, 0.0)
    groups = Counter(tuple(r.get(c, "") for c in quasi_cols) for r in rows)
    min_k = min(groups.values())
    unique_rows = sum(1 for count in groups.values() if count == 1)
    reid_pct = round((unique_rows / len(rows)) * 100.0, 2)
    return min_k, unique_rows, reid_pct


def scan_and_protect_kyc_csv(csv_text: str, apply_k_anonymity: bool = False) -> Dict[str, Any]:
    """Scan bulk CSV KYC/patient records for PII & PHI, analyze k-anonymity, and tokenize/generalize."""
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    if not reader.fieldnames:
        raise ValueError("CSV contains no header row.")

    pii_counts: Dict[str, int] = {
        "AADHAAR": 0,
        "PAN": 0,
        "EMAIL": 0,
        "PHONE": 0,
        "PHI_MEDICAL": 0,
    }
    raw_rows: List[Dict[str, str]] = []
    protected_rows: List[Dict[str, str]] = []
    quasi_cols: List[str] = []

    for col in reader.fieldnames:
        cl = col.lower()
        if any(k in cl for k in ("city", "location", "age", "dob", "birth", "pin", "zip", "gender", "diagnosis", "condition", "medical")):
            quasi_cols.append(col)

    for row in reader:
        raw_clean = {k: (v or "").strip() for k, v in row.items()}
        raw_rows.append(raw_clean)
        safe_row: Dict[str, str] = {}
        for col, raw in raw_clean.items():
            col_lower = col.lower()

            if AADHAAR_REGEX.search(raw) or ("aadhaar" in col_lower and len(re.sub(r"\D", "", raw)) == 12):
                digits = re.sub(r"\D", "", raw)
                pii_counts["AADHAAR"] += 1
                is_valid = verify_verhoeff(digits)
                safe_row[col] = f"XXXX-XXXX-{digits[-4:]}" if len(digits) >= 4 else "XXXX"
                safe_row[f"{col}_token"] = tokenize_pii(digits, prefix="tok_aadhaar")
                safe_row[f"{col}_verhoeff_ok"] = str(is_valid)
            elif PAN_REGEX.search(raw.upper()):
                pii_counts["PAN"] += 1
                safe_row[col] = f"XXXXX{raw.upper()[-5:]}"
                safe_row[f"{col}_token"] = tokenize_pii(raw, prefix="tok_pan")
            elif EMAIL_REGEX.search(raw):
                pii_counts["EMAIL"] += 1
                safe_row[col] = _mask_email(raw)
            elif PHONE_REGEX.search(raw):
                pii_counts["PHONE"] += 1
                safe_row[col] = _mask_phone(raw)
            elif any(kw in col_lower for kw in ("diagnosis", "condition", "medical", "phi")) or any(
                kw in raw.lower() for kw in PHI_KEYWORDS
            ):
                pii_counts["PHI_MEDICAL"] += 1
                safe_row[col] = _generalize_quasi_value(col_lower, raw) if apply_k_anonymity else "PSEUDONYMIZED_PHI"
            elif "name" in col_lower and apply_k_anonymity:
                safe_row[col] = tokenize_pii(raw, prefix="subj")[:14]
            elif apply_k_anonymity and col in quasi_cols:
                safe_row[col] = _generalize_quasi_value(col_lower, raw)
            else:
                safe_row[col] = raw
        protected_rows.append(safe_row)

    total_records = len(raw_rows)
    if total_records == 0:
        raise ValueError("CSV contains headers but zero data rows.")

    min_k_before, unique_before, reid_before = _compute_k_anonymity(raw_rows, quasi_cols)
    min_k_after, unique_after, reid_after = _compute_k_anonymity(protected_rows, quasi_cols)

    weighted_hits = (
        pii_counts["AADHAAR"] * 4.0
        + pii_counts["PHI_MEDICAL"] * 4.0
        + pii_counts["PAN"] * 3.0
        + pii_counts["PHONE"] * 1.5
        + pii_counts["EMAIL"] * 1.0
    )
    risk_score = min(100.0, round((weighted_hits / max(1, total_records)) * 12.5, 2))
    sensitivity_class = (
        "CRITICAL_PII_PHI" if pii_counts["PHI_MEDICAL"] > 0 or pii_counts["AADHAAR"] > 0 else "CONFIDENTIAL_PII"
    )

    out_buf = io.StringIO()
    out_fields = list(protected_rows[0].keys())
    writer = csv.DictWriter(out_buf, fieldnames=out_fields)
    writer.writeheader()
    writer.writerows(protected_rows)

    protection_label = (
        "HMAC Tokenization + Masking + k-Anonymity Generalization"
        if apply_k_anonymity
        else "HMAC-SHA256 Tokenization + Field Masking + PHI Pseudonymization"
    )

    return {
        "total_records": total_records,
        "sensitivity_classification": sensitivity_class,
        "pii_summary": pii_counts,
        "risk_score": risk_score,
        "protection_applied": protection_label,
        "k_anonymity": {
            "applied": apply_k_anonymity,
            "quasi_identifiers": quasi_cols,
            "before": {"min_k": min_k_before, "unique_at_risk_rows": unique_before, "reid_risk_pct": reid_before},
            "after": {"min_k": min_k_after, "unique_at_risk_rows": unique_after, "reid_risk_pct": reid_after},
        },
        "sample_protected_rows": protected_rows[:12],
        "protected_csv": out_buf.getvalue(),
        "protected_rows_json": json.dumps(protected_rows[:25]),
    }
