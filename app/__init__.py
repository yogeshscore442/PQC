"""
Flask Application Factory for QUANT Post-Quantum Secure Communication Platform.
Security controls:
- `ProxyFix` with explicit `TRUSTED_PROXY_COUNT` so rate limiting keys off real client IP
- Strict CORS allow-lists shared across HTTP & Socket.IO (`cors_allowed_origins=allowed_origins`)
- Per-request cryptographic CSP nonce (`script-src 'self' 'nonce-...'` — no `'unsafe-inline'`, no CDN)
- COOP / CORP / XFO / nosniff / Referrer-Policy / Permissions-Policy / HSTS headers
- Non-destructive SQLite auto-migrations for versioned custody, soft-delete, and replay state
"""

from __future__ import annotations

import secrets
from flask import Flask, g, jsonify, render_template, request, session
from flask_socketio import SocketIO
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

# Suppress Werkzeug / Python server version banner in HTTP responses
try:
    import werkzeug.serving

    def _safe_send_response(self, code, message=None):
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    werkzeug.serving.WSGIRequestHandler.send_response = _safe_send_response
except (ImportError, AttributeError):
    pass

from app.config import Config
from app.models import db

# Initialize and integrity-verify OQS library paths BEFORE importing cryptographic modules
Config.init_oqs_path()

socketio = SocketIO(async_mode="threading")


def _auto_migrate_sqlite(app: Flask) -> None:
    """Safely adds new schema columns to existing SQLite tables without data loss."""
    col_text = "TEXT"
    migrations = {
        "users": {
            "display_name": "VARCHAR(80)",
            "role": "VARCHAR(20) DEFAULT 'user'",
            "mlkem_private_b64": col_text,
            "mlkem_public_b64": col_text,
            "ecdsa_private_pem": col_text,
            "ecdsa_public_pem": col_text,
            "active_key_version": "INTEGER DEFAULT 1",
            "key_salt_b64": "VARCHAR(64)",
            "e2ee_public_bundle_json": col_text,
            "mfa_enabled": "BOOLEAN DEFAULT 0",
            "mfa_secret_wrapped": col_text,
            "failed_logins": "INTEGER DEFAULT 0",
            "locked_until": "DATETIME",
            "bio": "VARCHAR(220)",
            "avatar_data": col_text,
            "avatar_updated_at": "BIGINT",
            "profile_version": "INTEGER DEFAULT 1",
            "profile_sig_b64": col_text,
        },
        "messages": {
            "kem_ciphertext_b64": col_text,
            "client_timestamp": "VARCHAR(64)",
            "expires_at": "DATETIME",
            "ratchet_epoch": "INTEGER DEFAULT 0",
            "ratchet_step": "INTEGER DEFAULT 0",
            "is_e2ee": "BOOLEAN DEFAULT 0",
            "is_sealed_sender": "BOOLEAN DEFAULT 0",
            "routing_token": "VARCHAR(64)",
            "sealed_envelope_b64": col_text,
            "eph_x25519_pub_b64": "VARCHAR(80)",
            "padded_size": "INTEGER DEFAULT 0",
            "is_delivered": "BOOLEAN DEFAULT 1",
            "is_read": "BOOLEAN DEFAULT 0",
            "read_at": "DATETIME",
            "deleted_by_sender": "BOOLEAN DEFAULT 0",
            "deleted_by_receiver": "BOOLEAN DEFAULT 0",
        },
        "emails": {
            "encrypted_subject": "TEXT",
            "envelope_version": "VARCHAR(20) DEFAULT 'v1'",
            "sender_key_version": "INTEGER DEFAULT 1",
            "recipient_key_version": "INTEGER DEFAULT 1",
            "sender_archived": "BOOLEAN DEFAULT 0",
            "receiver_archived": "BOOLEAN DEFAULT 0",
            "sender_trashed": "BOOLEAN DEFAULT 0",
            "receiver_trashed": "BOOLEAN DEFAULT 0",
            "sender_purged": "BOOLEAN DEFAULT 0",
            "receiver_purged": "BOOLEAN DEFAULT 0",
            "attachment_ids_json": "TEXT",
        },
        "attachments": {
            "owner_id": "INTEGER",
            "key_version": "INTEGER DEFAULT 1",
            "is_client_e2ee": "BOOLEAN DEFAULT 0",
            "cipher_suite": "VARCHAR(80)",
            "encrypted_size": "INTEGER",
            "aad_filename": "VARCHAR(255)",
        },
        "vault_share_grants": {
            "email_id": "INTEGER",
        },
        "user_reports": {
            "report_uid": "VARCHAR(32)",
            "category": "VARCHAR(80) DEFAULT 'Suspicious Activity / Abuse'",
            "subject": "VARCHAR(200)",
        },
        "group_chats": {
            "group_key_wrapped": "TEXT",
            "avatar_data": "TEXT",
            "avatar_updated_at": "BIGINT DEFAULT 0",
        },
        "group_members": {
            "last_read_msg_id": "INTEGER DEFAULT 0",
        },
        "audit_logs": {
            "prev_hash": "VARCHAR(64)",
            "entry_hash": "VARCHAR(64)",
            "entry_sig": "VARCHAR(128)",
        },
        "user_chat_preferences": {
            "disappearing_days": "FLOAT DEFAULT 0",
        },
        "persisted_chat_sessions": {
            "session_created_at": "DATETIME",
            "expires_at": "DATETIME",
        },
    }

    try:
        with db.engine.connect() as conn:
            for table, cols in migrations.items():
                res = conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
                existing = {r[1] for r in res}
                if not existing:
                    continue
                for col_name, col_def in cols.items():
                    if col_name not in existing:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}"))
                        conn.commit()
            # Ensure user_reports.reported_user_id allows NULL on upgraded SQLite DBs
            ur_cols = conn.execute(text("PRAGMA table_info(user_reports)")).fetchall()
            if any(r[1] == "reported_user_id" and r[3] == 1 for r in ur_cols):
                conn.execute(text("""
                    CREATE TABLE user_reports_v2 (
                        id INTEGER PRIMARY KEY,
                        report_uid VARCHAR(32),
                        reporter_id INTEGER NOT NULL REFERENCES users(id),
                        reported_user_id INTEGER REFERENCES users(id),
                        message_id INTEGER REFERENCES messages(id),
                        category VARCHAR(80) NOT NULL DEFAULT 'Suspicious Activity / Abuse',
                        subject VARCHAR(200),
                        reason VARCHAR(100) NOT NULL,
                        details TEXT,
                        status VARCHAR(30) DEFAULT 'PENDING',
                        created_at DATETIME
                    )
                """))
                conn.execute(text("""
                    INSERT INTO user_reports_v2 (id, report_uid, reporter_id, reported_user_id, message_id, category, subject, reason, details, status, created_at)
                    SELECT id, report_uid, reporter_id, reported_user_id, message_id, COALESCE(category, 'Suspicious Activity / Abuse'), subject, reason, details, status, created_at
                    FROM user_reports
                """))
                conn.execute(text("DROP TABLE user_reports"))
                conn.execute(text("ALTER TABLE user_reports_v2 RENAME TO user_reports"))
                conn.commit()
    except Exception as exc:
        app.logger.warning(f"Database schema auto-migration check: {exc}")


def is_allowed_origin(origin: str | None, allowed_origins: list[str], host_origin: str | None = None) -> bool:
    if not origin:
        return False
    if origin in allowed_origins:
        return True
    if host_origin and origin == host_origin:
        return True
    try:
        dyn_host = request.host_url.rstrip("/")
        return origin == dyn_host
    except Exception:
        return False


def create_app(test_config: dict | None = None) -> Flask:
    import os as _os
    if Config.RESOURCE_DIR != Config.RUNTIME_DIR:
        app = Flask(
            __name__,
            template_folder=_os.path.join(str(Config.RESOURCE_DIR), "app", "templates"),
            static_folder=_os.path.join(str(Config.RESOURCE_DIR), "app", "static"),
            instance_path=str(Config.INSTANCE_DIR),
        )
    else:
        app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    app.config["PROPAGATE_EXCEPTIONS"] = False
    is_testing = bool(app.config.get("TESTING") or _os.environ.get("TESTING") == "1")
    if is_testing and not app.config.get("TEST_FORCE_HTTPS"):
        app.config["SESSION_COOKIE_SECURE"] = False
        app.config["FORCE_HTTPS_REDIRECT"] = False

    proxy_count = int(app.config.get("TRUSTED_PROXY_COUNT", 0) or 0)
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
            x_port=proxy_count,
        )

    db.init_app(app)

    allowed_origins = list(app.config.get("ALLOWED_ORIGINS", ["http://127.0.0.1:5000", "http://localhost:5000"]))
    redis_url = app.config.get("REDIS_URL") or None
    socketio.init_app(
        app,
        cors_allowed_origins=allowed_origins,
        message_queue=redis_url if redis_url and not app.config.get("TESTING") else None,
    )

    @app.context_processor
    def inject_csp_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    @app.route("/")
    def index():
        import json as _json
        import os
        api_base = app.config.get("VITE_API_BASE_URL") or app.config.get("NEXT_PUBLIC_API_URL") or ""
        force_mock = os.environ.get("FORCE_LOCAL_MOCK_ADAPTER", "").lower() == "true"
        use_obf = bool(app.config.get("OBFUSCATED_ASSETS", False))
        sri_manifest = {}
        manifest_path = os.path.join(app.static_folder, "dist", "sri-manifest.json")
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    sri_manifest = _json.load(mf)
            except Exception:
                sri_manifest = {}
        return render_template(
            "index.html",
            obfuscated_assets=use_obf and bool(sri_manifest),
            sri_manifest=sri_manifest,
            repo_config={
                "USE_REMOTE_SERVER": False if force_mock else True,
                "VITE_API_BASE_URL": api_base,
                "NEXT_PUBLIC_API_URL": app.config.get("NEXT_PUBLIC_API_URL") or api_base,
                "SERVED_BY_FLASK": True,
                "EXPECTED_SPKI_PIN": app.config.get("EXPECTED_SPKI_PIN", ""),
                "OBFUSCATED_ASSETS": use_obf and bool(sri_manifest),
                "ENFORCE_TLS": bool(app.config.get("SSL_ENABLED") or app.config.get("SESSION_COOKIE_SECURE")),
            },
        )

    @app.route("/health", methods=["GET"])
    def health_check():
        return jsonify({"status": "ok", "service": "QUANT PQC Platform"}), 200

    @app.route("/api/security/tls_pin", methods=["GET"])
    def get_tls_pin_attestation():
        tls_info = app.config.get("TLS_CERT_INFO") or {}
        return jsonify({
            "tls_enabled": bool(app.config.get("SSL_ENABLED") or request.is_secure),
            "min_tls_version": "TLSv1.3",
            "spki_sha256_pin": tls_info.get("spki_sha256_pin") or app.config.get("EXPECTED_SPKI_PIN", ""),
            "cert_fingerprint_sha256": tls_info.get("cert_fingerprint_sha256", ""),
            "hsts_max_age": 63072000,
        }), 200

    @app.before_request
    def enforce_csp_csrf_and_origin():
        from flask import redirect
        from app.security import is_ip_quarantined, record_security_anomaly
        from app.waf import inspect_incoming_request
        g.csp_nonce = secrets.token_urlsafe(16)

        is_https_req = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
        if (
            app.config.get("FORCE_HTTPS_REDIRECT")
            and not is_https_req
            and (not app.config.get("TESTING") or app.config.get("TEST_FORCE_HTTPS"))
        ):
            https_url = request.url.replace("http://", "https://", 1)
            return redirect(https_url, code=301)

        if is_ip_quarantined(request.remote_addr):
            return jsonify({"error": "Access temporarily blocked by active intrusion defense."}), 403

        trusted_hosts = app.config.get("TRUSTED_HOSTS")
        if trusted_hosts:
            req_host = (request.host or "").split(":")[0].lower()
            if req_host not in {h.lower() for h in trusted_hosts}:
                return jsonify({"error": "Untrusted Host header rejected."}), 400

        waf_ok, waf_reason, waf_weight = inspect_incoming_request(request)
        if not waf_ok:
            record_security_anomaly(request.remote_addr, f"waf_{waf_reason}", weight=waf_weight)
            return jsonify({"error": f"Request blocked at security perimeter ({waf_reason})."}), 403

        # Enforce server-side device session revocation / Panic Wipe across authenticated endpoints
        uid_sess = session.get("user_id")
        dev_tok = session.get("device_session_id")
        _auth_entry_paths = {"/", "/auth/login", "/auth/register", "/auth/logout", "/auth/csrf", "/health", "/api/security/tls_pin"}
        if uid_sess and dev_tok and not request.path.startswith("/static/"):
            from datetime import datetime, timedelta
            from app.models import DeviceSession
            from app.security import clear_unlocked_user_keys
            dev_rec = DeviceSession.query.filter_by(session_token=dev_tok, user_id=uid_sess).first()
            if not dev_rec or dev_rec.is_revoked:
                clear_unlocked_user_keys(int(uid_sess))
                session.clear()
                if request.path in _auth_entry_paths:
                    pass
                else:
                    return jsonify({"error": "Session has been revoked.", "session_revoked": True}), 401
            else:
                now_dt = datetime.utcnow()
                if not dev_rec.last_active_at or (now_dt - dev_rec.last_active_at) > timedelta(seconds=30):
                    dev_rec.last_active_at = now_dt
                    db.session.commit()

        if app.config.get("WTF_CSRF_ENABLED", True) is False:
            return None
        if app.config.get("TESTING") and not app.config.get("TEST_CSRF_ENABLED", False):
            return None

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("Origin")
            if origin and not is_allowed_origin(origin, allowed_origins):
                return jsonify({"error": "Cross-origin state-changing request blocked."}), 403

            if request.path in ("/auth/login", "/auth/register"):
                return None

            token = request.headers.get("X-CSRF-Token")
            expected = session.get("csrf_token")
            if expected and (not token or not secrets.compare_digest(str(token), str(expected))):
                return jsonify({"error": "CSRF validation failed."}), 403
            if session.get("user_id") and not expected:
                return jsonify({"error": "CSRF token missing from session."}), 403
        return None

    @app.after_request
    def apply_security_headers(response):
        from app.security import record_security_anomaly
        if response.status_code in (401, 403, 429) and request.path != "/auth/me":
            record_security_anomaly(request.remote_addr, f"http_{response.status_code}", weight=2 if response.status_code == 429 else 1)

        origin = request.headers.get("Origin")
        if is_allowed_origin(origin, allowed_origins):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type,X-CSRF-Token,X-Requested-With"
            response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"

        nonce = getattr(g, "csp_nonce", "")
        nonce_token = f" 'nonce-{nonce}'" if nonce else ""
        # Strict CSP: zero 'unsafe-inline' scripts, zero third-party script CDNs
        if "Content-Security-Policy" not in response.headers:
            upgrade_dir = "upgrade-insecure-requests; " if (request.is_secure or app.config.get("SSL_ENABLED")) else ""
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                f"script-src 'self'{nonce_token}; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' data: https://fonts.gstatic.com; "
                "img-src 'self' data: blob:; "
                "connect-src 'self' ws: wss:; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'; "
                f"{upgrade_dir}"
                "object-src 'none';"
            )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        try:
            req_host = (request.host or "").split(":")[0].lower()
        except Exception:
            req_host = ""
        if request.is_secure or req_host in ("127.0.0.1", "localhost"):
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers.pop("X-Powered-By", None)
        response.headers["Server"] = "QUANT-PQC"
        if request.path.startswith("/api/") or request.path.startswith("/auth/"):
            response.headers["Cache-Control"] = "no-store"
        if app.config.get("ENABLE_HSTS") and (
            request.is_secure or app.config.get("SSL_ENABLED") or app.config.get("SESSION_COOKIE_SECURE") or app.config.get("ENV") == "production"
        ):
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        return response

    # Global JSON Error Handlers for API/Auth routes (prevent HTML/stack-trace leaks)
    @app.errorhandler(400)
    def handle_400(err):
        return jsonify({"error": getattr(err, "description", "Bad request.")}), 400

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/") or request.path.startswith("/auth/"):
            return jsonify({"error": "Endpoint or resource not found."}), 404
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def handle_405(err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(413)
    def handle_413(err):
        return jsonify({"error": "Request payload exceeds maximum allowed size."}), 413

    @app.errorhandler(500)
    def handle_500(err):
        return jsonify({"error": "Internal server error."}), 500

    with app.app_context():
        from app import models  # noqa: F401
        db.create_all()
        _auto_migrate_sqlite(app)

    from app.auth.routes import auth_bp
    from app.api.routes import api_bp
    from app.mail.mail_routes import mail_bp
    from app.files.file_routes import files_bp
    from app.keys.key_routes import key_bp
    from app.audit.audit_routes import audit_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(mail_bp, url_prefix="/api/mail")
    app.register_blueprint(files_bp, url_prefix="/api/files")
    app.register_blueprint(key_bp, url_prefix="/api/keys")
    app.register_blueprint(audit_bp, url_prefix="/api/audit")

    from app.chat import events  # noqa: F401
    return app
