"""Document Shield Flask application factory, OWASP security headers, and TTL shredder worker."""

import threading
import time

from flask import Flask, g, jsonify, render_template, request
from sqlalchemy import text

from app.config import SHRED_CHECK_INTERVAL_SECONDS
from app.database import Base, SessionLocal, engine
from app.routes.documents import bp_documents
from app.routes.enterprise import bp_enterprise
from app.routes.share import bp_share
from app.services.crypto_vault import purge_expired_documents
from app.services.mini_siem import is_ip_blocked, seed_default_policies


def _start_ttl_shredder_daemon() -> threading.Thread:
    """Background daemon that periodically crypto-shreds expired documents."""
    def _loop():
        while True:
            try:
                db = SessionLocal()
                try:
                    purge_expired_documents(db)
                finally:
                    db.close()
            except Exception:
                pass
            time.sleep(SHRED_CHECK_INTERVAL_SECONDS)

    t = threading.Thread(target=_loop, daemon=True, name="docshield-ttl-shredder")
    t.start()
    return t


def _ensure_schema_columns() -> None:
    """Safely add new columns to existing SQLite tables without losing stored data."""
    with engine.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(share_links)")).fetchall()}
        if "device_lock_enabled" not in cols:
            conn.execute(text("ALTER TABLE share_links ADD COLUMN device_lock_enabled BOOLEAN NOT NULL DEFAULT 0"))
        if "locked_device_hash" not in cols:
            conn.execute(text("ALTER TABLE share_links ADD COLUMN locked_device_hash VARCHAR(128)"))


def create_app(start_background_worker: bool = True) -> Flask:
    """Create and configure the OWASP-hardened Document Shield Flask app."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    Base.metadata.create_all(bind=engine)
    _ensure_schema_columns()
    db = SessionLocal()
    try:
        seed_default_policies(db)
    finally:
        db.close()

    if start_background_worker:
        _start_ttl_shredder_daemon()

    @app.before_request
    def _open_db_and_enforce_quarantine():
        g.db = SessionLocal()
        actor_ip = request.remote_addr or "127.0.0.1"
        if request.path.startswith("/api/v1/share/") and is_ip_blocked(actor_ip):
            return jsonify({
                "error": "Access temporarily blocked by Mini-SIEM Brute-Force Quarantine Policy."
            }), 429

    @app.teardown_request
    def _close_db(_exc):
        db_sess = g.pop("db", None)
        if db_sess is not None:
            db_sess.close()

    @app.after_request
    def _apply_owasp_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none';"
        )
        return response

    @app.get("/")
    def home():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "Document Shield Big Data Security"})

    app.register_blueprint(bp_documents)
    app.register_blueprint(bp_share)
    app.register_blueprint(bp_enterprise)

    return app


app = create_app(start_background_worker=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
