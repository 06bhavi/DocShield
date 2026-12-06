"""AES-256-GCM envelope encryption, HMAC tokenization, Argon2/PBKDF2 hashing, and crypto-shredding."""

import base64
import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

from app.config import HMAC_SECRET, MASTER_KEK, VAULT_DIR
from app.models import Document, EncryptionKey, ShareLink, utcnow


def hash_secret(secret_text: str) -> str:
    """Hash a password or PIN using salted PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt, 120_000)
    return f"{base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(dk).decode()}"


def verify_secret(secret_text: str, stored_hash: str) -> bool:
    """Constant-time verification of a password or PIN against its stored hash."""
    try:
        salt_b64, dk_b64 = stored_hash.split("$", 1)
        salt = base64.urlsafe_b64decode(salt_b64.encode())
        expected = base64.urlsafe_b64decode(dk_b64.encode())
        actual = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def tokenize_pii(raw_identifier: str, prefix: str = "tok_id") -> str:
    """Generate a deterministic, non-reversible HMAC-SHA256 token for raw PII."""
    normalized = raw_identifier.strip().upper().replace(" ", "")
    digest = hmac.new(HMAC_SECRET, normalized.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:24]}"


def encrypt_and_store_blob(doc_token: str, plaintext_bytes: bytes) -> Tuple[str, str, str]:
    """Encrypt document bytes with a fresh DEK, wrap DEK with Master KEK, and write ciphertext."""
    dek = AESGCM.generate_key(bit_length=256)
    blob_nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(dek).encrypt(blob_nonce, plaintext_bytes, doc_token.encode("utf-8"))

    blob_path = VAULT_DIR / f"{doc_token}.enc"
    blob_path.write_bytes(blob_nonce + ciphertext)

    wrap_nonce = secrets.token_bytes(12)
    wrapped_dek = AESGCM(MASTER_KEK).encrypt(wrap_nonce, dek, doc_token.encode("utf-8"))

    return (
        str(blob_path),
        base64.urlsafe_b64encode(wrapped_dek).decode("utf-8"),
        base64.urlsafe_b64encode(wrap_nonce).decode("utf-8"),
    )


def decrypt_document_blob(doc: Document, enc_key: EncryptionKey) -> bytes:
    """Unwrap per-document DEK using Master KEK and decrypt ciphertext in memory."""
    if enc_key.key_status != "ACTIVE" or doc.status == "SHREDDED":
        raise PermissionError("Document key has been crypto-shredded.")

    blob_path = Path(doc.blob_path)
    if not blob_path.exists():
        raise FileNotFoundError("Encrypted vault blob no longer exists.")

    raw_blob = blob_path.read_bytes()
    blob_nonce, ciphertext = raw_blob[:12], raw_blob[12:]

    wrap_nonce = base64.urlsafe_b64decode(enc_key.nonce.encode("utf-8"))
    wrapped_dek = base64.urlsafe_b64decode(enc_key.wrapped_dek.encode("utf-8"))

    dek = AESGCM(MASTER_KEK).decrypt(wrap_nonce, wrapped_dek, doc.doc_token.encode("utf-8"))
    return AESGCM(dek).decrypt(blob_nonce, ciphertext, doc.doc_token.encode("utf-8"))


def crypto_shred_document(db: Session, doc: Document, reason_status: str = "SHREDDED") -> bool:
    """Securely wipe the encrypted blob and destroy the wrapped DEK (crypto-shredding)."""
    if doc.status == "SHREDDED":
        return False

    blob_path = Path(doc.blob_path)
    if blob_path.exists():
        size = blob_path.stat().st_size
        if size > 0:
            blob_path.write_bytes(b"\x00" * size)
        blob_path.unlink(missing_ok=True)

    now = utcnow()
    if doc.encryption_key:
        doc.encryption_key.wrapped_dek = "SHREDDED_KEY_DESTROYED"
        doc.encryption_key.nonce = "SHREDDED"
        doc.encryption_key.key_status = "SHREDDED"
        doc.encryption_key.destroyed_at = now

    for link in doc.share_links:
        link.is_revoked = True

    doc.status = reason_status if reason_status == "SHREDDED" else "SHREDDED"
    doc.shredded_at = now
    db.commit()
    return True


def purge_expired_documents(db: Session) -> int:
    """Background sweeper: crypto-shred all documents past their retention TTL."""
    now = utcnow()
    expired_docs = (
        db.query(Document)
        .filter(Document.status == "ACTIVE", Document.expires_at <= now)
        .all()
    )
    count = 0
    for doc in expired_docs:
        if crypto_shred_document(db, doc):
            count += 1

    # Also mark expired share links as revoked if still open
    db.query(ShareLink).filter(
        ShareLink.is_revoked == False,  # noqa: E712
        ShareLink.expires_at <= now,
    ).update({"is_revoked": True})
    db.commit()
    return count
