"""Application configuration, key management, and purpose presets."""

import base64
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
VAULT_DIR = Path(os.getenv("DOCSHIELD_VAULT_DIR", str(BASE_DIR / "vault_blobs")))
VAULT_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("DOCSHIELD_DB_PATH", str(BASE_DIR / "document_shield.db")))
DATABASE_URL = os.getenv("DOCSHIELD_DATABASE_URL", f"sqlite:///{DB_PATH.as_posix()}")

KEK_FILE = BASE_DIR / ".master_kek.key"
HMAC_FILE = BASE_DIR / ".hmac_secret.key"


def _load_or_create_secret(env_var: str, file_path: Path, num_bytes: int = 32) -> bytes:
    """Load a cryptographic secret from env or a local persisted key file."""
    env_val = os.getenv(env_var)
    if env_val:
        return base64.urlsafe_b64decode(env_val.encode("utf-8"))
    if file_path.exists():
        return base64.urlsafe_b64decode(file_path.read_text(encoding="utf-8").strip().encode("utf-8"))
    raw = secrets.token_bytes(num_bytes)
    file_path.write_text(base64.urlsafe_b64encode(raw).decode("utf-8"), encoding="utf-8")
    return raw


MASTER_KEK: bytes = _load_or_create_secret("DOCSHIELD_MASTER_KEK", KEK_FILE, 32)
HMAC_SECRET: bytes = _load_or_create_secret("DOCSHIELD_HMAC_SECRET", HMAC_FILE, 32)

MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB limit
SHRED_CHECK_INTERVAL_SECONDS = 30

# Purpose presets define default Data Minimization policies (Unit I & III)
PURPOSE_PRESETS: dict[str, dict] = {
    "SIM_VERIFICATION": {
        "label": "SIM Verification (Telecom KYC)",
        "default_ttl_minutes": 1440,
        "mask_fields": ["id_number_prefix", "qr_code"],
        "watermark_prefix": "FOR SIM VERIFICATION ONLY",
    },
    "HOTEL_CHECKIN": {
        "label": "Hotel Check-in",
        "default_ttl_minutes": 30,
        "mask_fields": ["id_number_prefix", "dob", "qr_code"],
        "watermark_prefix": "FOR HOTEL CHECK-IN ONLY",
    },
    "LANDLORD_KYC": {
        "label": "Landlord / Rental Agreement",
        "default_ttl_minutes": 4320,
        "mask_fields": ["id_number_prefix", "dob"],
        "watermark_prefix": "FOR RENTAL KYC ONLY",
    },
    "GYM_MEMBERSHIP": {
        "label": "Gym / Club Membership",
        "default_ttl_minutes": 15,
        "mask_fields": ["id_number_prefix", "dob", "address", "qr_code"],
        "watermark_prefix": "FOR GYM ID CHECK ONLY",
    },
    "CUSTOM": {
        "label": "Custom Purpose",
        "default_ttl_minutes": 60,
        "mask_fields": ["id_number_prefix"],
        "watermark_prefix": "RESTRICTED VERIFICATION",
    },
}
