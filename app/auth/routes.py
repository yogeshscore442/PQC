"""
Authentication & Cryptographic Identity Lifecycle Routes:
- Strict username/password validation & sliding-window rate limiting / account lockout
- Generates Category 5 PQC + Hybrid identity suite:
  ML-KEM-1024, ML-DSA-87, SLH-DSA, X25519, ECDSA-P384, and legacy RSA-2048
- Strictly wraps ALL private keys as `ENC:v2:dual:` (KMS KEK + per-user Argon2id KEK)
- Records version 1 in `UserKeyVersion` archive
- Enforces POST-only CSRF-protected `/auth/logout` and issues single-use WS auth tickets (`/auth/ws_ticket`)
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from datetime import datetime, timedelta
import bcrypt
import pyotp
from flask import Blueprint, current_app, jsonify, request, session
from sqlalchemy import text

from app.crypto.classical import generate_ecdsa_p384_keys, generate_rsa_keys
from app.crypto.entropy import secure_random_bytes
from app.crypto.key_derivation import (
    derive_argon2id_key,
    hash_password_hybrid,
    verify_password_hybrid,
)
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    generate_pqc_sig_keypair,
    generate_slh_dsa_keypair,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import DeviceSession, PersistedChatSession, User, UserKeyVersion, UserSessionKey, db
from app.security import (
    cache_unlocked_user_keys,
    check_rate_limit,
    clear_unlocked_user_keys,
    get_custody_provider,
    record_audit_event,
    record_security_anomaly,
    user_keys_ready,
    validate_password,
    validate_username,
    wrap_user_secrets_dual,
)
from app.state_store import issue_ws_ticket

auth_bp = Blueprint("auth", __name__)

# Pre-computed dummy hashes eliminate user-enumeration timing side channels during login
_DUMMY_ARGON2_HASH = hash_password_hybrid("quant-timing-dummy-2026!", b"quant-dummy-pepper-32bytes-min!!")


def _parse_device_info(ua_str: str) -> tuple[str, str, str]:
    """Parses User-Agent into human-readable device label, OS, and browser."""
    ua = (ua_str or "").lower()
    if "windows nt 10" in ua or "windows nt 11" in ua:
        os_name = "Windows 11/10"
    elif "windows" in ua:
        os_name = "Windows"
    elif "android" in ua:
        os_name = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua:
        os_name = "iOS"
    elif "mac os" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Desktop"

    if "edg/" in ua:
        browser = "Edge"
    elif "chrome/" in ua or "chromium" in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    else:
        browser = "Browser"

    form_factor = "Mobile Browser" if any(m in ua for m in ("mobile", "android", "iphone", "ipad")) else "Desktop"
    return f"{os_name} • {browser} {form_factor}", os_name, browser


def _password_pepper() -> bytes:
    sec = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    return hashlib.sha3_512(b"quant-auth-pepper-v2|" + sec).digest()


def _derive_user_kek(password: str, salt_b64: str) -> bytes:
    """Derives per-user 256-bit KEK using Argon2id (16 MiB balanced interactive profile)."""
    salt = base64.b64decode(salt_b64)
    return derive_argon2id_key(password, salt, length=32, iterations=2, memory_cost=16384, lanes=2)


@auth_bp.route("/csrf", methods=["GET"])
def get_csrf_token():
    """Returns or mints a per-session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"csrf_token": session["csrf_token"]}), 200


@auth_bp.route("/ws_ticket", methods=["GET"])
def get_ws_ticket():
    """Issues a short-lived (60s), single-use HMAC-signed WebSocket authentication ticket."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ticket = issue_ws_ticket(int(session["user_id"]), origin=origin)
    return jsonify({"ws_ticket": ticket, "expires_in": 60}), 200


@auth_bp.route("/register", methods=["POST"])
def register():
    if not check_rate_limit("auth_register", "15/minute"):
        return jsonify({"error": "Too many registration attempts. Please slow down."}), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Valid JSON object payload is required."}), 400

    # Privilege escalation defense (Nestack hardening)
    if any(k in data for k in ("role", "is_admin", "admin", "permissions")):
        record_security_anomaly(request.remote_addr, "priv_escalation_attempt", weight=4)
        return jsonify({"error": "Privilege escalation detected: client-supplied role/admin fields are strictly forbidden."}), 403

    allowed_reg_fields = {"username", "password", "display_name", "e2ee_public_bundle"}
    extra_fields = set(data.keys()) - allowed_reg_fields
    if extra_fields:
        return jsonify({"error": f"Unexpected fields in payload: {', '.join(sorted(extra_fields))}"}), 400

    raw_username = data.get("username")
    raw_password = data.get("password")
    raw_display_name = data.get("display_name")
    if not isinstance(raw_username, str) or not isinstance(raw_password, str):
        return jsonify({"error": "Username and password must be strings."}), 400
    if "\x00" in raw_username or "\x00" in raw_password:
        return jsonify({"error": "Null bytes are not permitted in credentials."}), 400

    username = raw_username.strip().lower()
    display_name = str(raw_display_name).strip()[:80] if isinstance(raw_display_name, str) and raw_display_name.strip() else username
    password = raw_password
    e2ee_bundle = data.get("e2ee_public_bundle")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400
    if not validate_username(username):
        return jsonify({"error": "Username must be 2-32 chars using lowercase letters, digits, '.', '_', or '-'."}), 400

    pw_err = validate_password(password)
    if pw_err:
        return jsonify({"error": pw_err}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username is already taken."}), 400

    email = f"{username}@pqc.local"
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered."}), 400

    password_hash = hash_password_hybrid(password, _password_pepper())
    salt_b64 = base64.b64encode(secure_random_bytes(16, context=b"user-argon2-salt")).decode("ascii")
    user_kek = _derive_user_kek(password, salt_b64)

    try:
        rsa_priv, rsa_pub = generate_rsa_keys()
        ecdsa_priv, ecdsa_pub = generate_ecdsa_p384_keys()
        mldsa_pub, mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
        mlkem_pub, mlkem_priv = generate_pqc_kem_keypair(alg="ML-KEM-1024")
        slhdsa_pub, slhdsa_priv = generate_slh_dsa_keypair()
        x25519_priv, x25519_pub = generate_x25519_keypair()
    except Exception as exc:
        return jsonify({"error": f"Failed to generate cryptographic identity key suite: {exc}"}), 500

    e2ee_bundle_json_str = None
    if e2ee_bundle is not None:
        from app.keys.key_routes import validate_e2ee_public_bundle
        parsed_bundle = e2ee_bundle
        if isinstance(e2ee_bundle, str):
            try:
                parsed_bundle = json.loads(e2ee_bundle)
            except Exception:
                return jsonify({"error": "Invalid e2ee_public_bundle JSON."}), 400
        ok_bundle, bundle_err = validate_e2ee_public_bundle(parsed_bundle)
        if not ok_bundle:
            return jsonify({"error": bundle_err}), 400
        e2ee_bundle_json_str = json.dumps(parsed_bundle)

    new_user = User(
        username=username,
        email=email,
        display_name=display_name,
        role="user",
        password_hash=password_hash,
        rsa_private_pem="PENDING",
        rsa_public_pem=rsa_pub.decode("utf-8"),
        mldsa_private_b64="PENDING",
        mldsa_public_b64=base64.b64encode(mldsa_pub).decode("utf-8"),
        slhdsa_private_b64="PENDING",
        slhdsa_public_b64=base64.b64encode(slhdsa_pub).decode("utf-8"),
        x25519_private_b64="PENDING",
        x25519_public_b64=base64.b64encode(x25519_pub).decode("utf-8"),
        mlkem_private_b64="PENDING",
        mlkem_public_b64=base64.b64encode(mlkem_pub).decode("utf-8"),
        ecdsa_private_pem="PENDING",
        ecdsa_public_pem=ecdsa_pub.decode("utf-8"),
        active_key_version=1,
        key_salt_b64=salt_b64,
        e2ee_public_bundle_json=e2ee_bundle_json_str,
    )
    db.session.add(new_user)
    db.session.flush()

    # Strictly dual-wrap ALL private keys (`ENC:v2:dual:` KMS + Argon2id user_kek)
    wrapped = wrap_user_secrets_dual(
        {
            "rsa": rsa_priv,
            "ecdsa": ecdsa_priv,
            "mldsa": mldsa_priv,
            "mlkem": mlkem_priv,
            "slhdsa": slhdsa_priv,
            "x25519": x25519_priv,
        },
        new_user.id,
        user_kek=user_kek,
    )
    new_user.rsa_private_pem = wrapped["rsa"]
    new_user.ecdsa_private_pem = wrapped["ecdsa"]
    new_user.mldsa_private_b64 = wrapped["mldsa"]
    new_user.mlkem_private_b64 = wrapped["mlkem"]
    new_user.slhdsa_private_b64 = wrapped["slhdsa"]
    new_user.x25519_private_b64 = wrapped["x25519"]

    kv1 = UserKeyVersion(
        user_id=new_user.id,
        key_version=1,
        key_id=f"kv1-{uuid.uuid4().hex[:12]}",
        rsa_private_pem=wrapped["rsa"],
        rsa_public_pem=new_user.rsa_public_pem,
        mldsa_private_b64=wrapped["mldsa"],
        mldsa_public_b64=new_user.mldsa_public_b64,
        x25519_private_b64=wrapped["x25519"],
        x25519_public_b64=new_user.x25519_public_b64,
        slhdsa_private_b64=wrapped["slhdsa"],
        slhdsa_public_b64=new_user.slhdsa_public_b64,
        mlkem_private_b64=wrapped["mlkem"],
        mlkem_public_b64=new_user.mlkem_public_b64,
        ecdsa_private_pem=wrapped["ecdsa"],
        ecdsa_public_pem=new_user.ecdsa_public_pem,
        custody_mode="dual",
        is_active=True,
    )
    db.session.add(kv1)

    try:
        record_audit_event(
            user_id=new_user.id,
            action="USER_REGISTRATION",
            algorithm="ML-KEM-1024 / ML-DSA-87 / SLH-DSA / ECDSA-P384 / X25519",
            mode="HYBRID-L5",
            result="SUCCESS",
            risk_level="LOW",
            details=f"User {username} registered with ENC:v2:dual Category 5 identity suite (v1).",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({"message": f"Registration successful! Your PQC email is {email}."}), 201
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Database error occurred during registration: {exc}"}), 500


@auth_bp.route("/login", methods=["POST"])
def login():
    if not check_rate_limit("auth_login", "25/minute"):
        return jsonify({"error": "Too many login attempts. Please try again shortly."}), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Valid JSON object payload is required."}), 400

    allowed_login_fields = {"username", "password", "mfa_code"}
    extra_login_fields = set(data.keys()) - allowed_login_fields
    if extra_login_fields:
        return jsonify({"error": f"Unexpected fields in payload: {', '.join(sorted(extra_login_fields))}"}), 400

    raw_username = data.get("username")
    raw_password = data.get("password")
    if not isinstance(raw_username, str) or not isinstance(raw_password, str):
        return jsonify({"error": "Username and password must be strings."}), 400
    if "\x00" in raw_username or "\x00" in raw_password:
        return jsonify({"error": "Null bytes are not permitted in credentials."}), 400

    username = raw_username.strip().lower()
    password = raw_password

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = User.query.filter_by(username=username).first()
    if user and user.locked_until and user.locked_until > datetime.utcnow():
        rem = max(1, int((user.locked_until - datetime.utcnow()).total_seconds()))
        resp = jsonify({
            "error": "Account temporarily locked due to repeated failed attempts.",
            "remaining_seconds": rem,
        })
        resp.headers["Retry-After"] = str(rem)
        return resp, 429

    # Constant-time password check (Argon2id+HMAC-SHA3-512 pepper, with legacy bcrypt migration)
    pepper = _password_pepper()
    if not user:
        _ = verify_password_hybrid(password, _DUMMY_ARGON2_HASH, pepper)
        password_ok = False
    elif user.password_hash.startswith("ARGON2P$"):
        password_ok = verify_password_hybrid(password, user.password_hash, pepper)
    else:
        password_ok = bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("utf-8"))
        if password_ok:
            user.password_hash = hash_password_hybrid(password, pepper)

    if not user or not password_ok:
        record_security_anomaly(request.remote_addr, "login_fail", weight=2)
        locked_now = False
        if user:
            # Atomic SQL counter increment prevents concurrent brute-force race conditions
            db.session.execute(
                text("UPDATE users SET failed_logins = COALESCE(failed_logins, 0) + 1 WHERE id = :uid"),
                {"uid": user.id},
            )
            db.session.flush()
            db.session.refresh(user)
            if (user.failed_logins or 0) >= 8:
                user.locked_until = datetime.utcnow() + timedelta(minutes=5)
                locked_now = True
        record_audit_event(
            user_id=user.id if user else None,
            action="USER_LOGIN_FAILED",
            algorithm="Argon2id + HMAC-SHA3-512",
            mode="SYSTEM",
            result="FAILED",
            risk_level="HIGH",
            details=f"Failed login attempt for username '{username}'.",
            ip_address=request.remote_addr,
        )
        if locked_now:
            resp = jsonify({
                "error": "Account temporarily locked due to repeated failed attempts.",
                "remaining_seconds": 300,
            })
            resp.headers["Retry-After"] = "300"
            return resp, 429
        return jsonify({"error": "Invalid username or password."}), 401

    if user.mfa_enabled and user.mfa_secret_wrapped:
        mfa_code = str(data.get("mfa_code", "")).strip()
        if not mfa_code:
            return jsonify({"error": "MFA verification code required.", "mfa_required": True}), 403
        totp_secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
        if not pyotp.TOTP(totp_secret).verify(mfa_code, valid_window=1):
            record_security_anomaly(request.remote_addr, "mfa_fail", weight=3)
            user.failed_logins = (user.failed_logins or 0) + 1
            record_audit_event(
                user_id=user.id,
                action="USER_LOGIN_MFA_FAILED",
                algorithm="TOTP-RFC6238",
                mode="SYSTEM",
                result="FAILED",
                risk_level="HIGH",
                details=f"Invalid MFA TOTP code for '{username}'.",
                ip_address=request.remote_addr,
            )
            return jsonify({"error": "Invalid MFA verification code."}), 401

    user.failed_logins = 0
    user.locked_until = None

    if not user.key_salt_b64:
        user.key_salt_b64 = base64.b64encode(secure_random_bytes(16, context=b"user-argon2-salt")).decode("ascii")
        db.session.commit()

    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["username"] = user.username
    session["email"] = user.email
    session["role"] = user.role or "user"
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["unlocked_chats"] = []

    dev_token = secrets.token_urlsafe(32)
    dev_label, os_name, browser_name = _parse_device_info(request.headers.get("User-Agent", ""))
    dev_rec = DeviceSession(
        session_token=dev_token,
        user_id=user.id,
        device_label=dev_label,
        os_name=os_name,
        browser_name=browser_name,
        ip_address=request.remote_addr or "127.0.0.1",
        encryption_status="ML-KEM-1024 + AES-256-GCM Active",
        is_revoked=False,
    )
    db.session.add(dev_rec)
    db.session.commit()
    session["device_session_id"] = dev_token

    user_kek = _derive_user_kek(password, user.key_salt_b64)
    unwrapped = cache_unlocked_user_keys(user, user_kek=user_kek)

    # Upgrade legacy single-KMS/unencrypted keys seamlessly to ENC:v2:dual on successful login
    needs_dual_upgrade = any(
        not (val or "").startswith("ENC:v2:dual:")
        for val in (
            user.rsa_private_pem,
            user.mldsa_private_b64,
            user.x25519_private_b64,
            user.slhdsa_private_b64,
            user.mlkem_private_b64,
            user.ecdsa_private_pem,
        )
        if val
    )
    if needs_dual_upgrade:
        upgrade_map = {}
        for field_key, priv_key in (
            ("rsa", "rsa_priv"),
            ("ecdsa", "ecdsa_priv"),
            ("mldsa", "mldsa_priv"),
            ("mlkem", "mlkem_priv"),
            ("slhdsa", "slhdsa_priv"),
            ("x25519", "x25519_priv"),
        ):
            if priv_key in unwrapped:
                upgrade_map[field_key] = unwrapped[priv_key]
        if upgrade_map:
            dual = wrap_user_secrets_dual(upgrade_map, user.id, user_kek=user_kek)
            if "rsa" in dual:
                user.rsa_private_pem = dual["rsa"]
            if "ecdsa" in dual:
                user.ecdsa_private_pem = dual["ecdsa"]
            if "mldsa" in dual:
                user.mldsa_private_b64 = dual["mldsa"]
            if "mlkem" in dual:
                user.mlkem_private_b64 = dual["mlkem"]
            if "slhdsa" in dual:
                user.slhdsa_private_b64 = dual["slhdsa"]
            if "x25519" in dual:
                user.x25519_private_b64 = dual["x25519"]
            db.session.commit()

    record_audit_event(
        user_id=user.id,
        action="USER_LOGIN_SUCCESS",
        algorithm="Bcrypt + Argon2id",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="LOW",
        details=f"User {user.username} authenticated.",
        ip_address=request.remote_addr,
    )

    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ws_ticket = issue_ws_ticket(user.id, origin=origin)
    try:
        from app import socketio
        from app.chat.events import online_users
        was_offline = user.id not in online_users
        online_users.add(user.id)
        if was_offline:
            now_iso = datetime.utcnow().isoformat()
            socketio.emit("user_online", {"user_id": user.id, "is_online": True, "timestamp": now_iso})
            socketio.emit("user_status_changed", {"user_id": user.id, "is_online": True, "timestamp": now_iso})
    except Exception:
        pass

    return jsonify({
        "message": "Login successful.",
        "csrf_token": session["csrf_token"],
        "ws_ticket": ws_ticket,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "email": user.email,
            "bio": user.bio or "Quantum Secured | ML-KEM-768 Active",
            "avatar_data": user.avatar_data or "",
            "avatar_url": user.get_avatar_url(),
            "avatar_updated_at": user.get_avatar_version(),
            "profile_version": int(user.profile_version or 1),
            "profile_sig_b64": user.profile_sig_b64 or "",
            "role": user.role or "user",
            "active_key_version": user.active_key_version or 1,
        },
    }), 200


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """POST-only CSRF-protected logout handler."""
    user_id = session.get("user_id")
    dev_token = session.get("device_session_id")
    if user_id:
        clear_unlocked_user_keys(int(user_id))
        if dev_token:
            dev = DeviceSession.query.filter_by(session_token=dev_token, user_id=int(user_id)).first()
            if dev:
                dev.is_revoked = True
        record_audit_event(
            user_id=user_id,
            action="USER_LOGOUT",
            algorithm="N/A",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="LOW",
            details=f"User {session.get('username')} logged out.",
            ip_address=request.remote_addr,
        )
        try:
            from app.chat.events import force_disconnect_user_presences
            force_disconnect_user_presences(int(user_id))
        except Exception:
            pass
    session.clear()
    resp = jsonify({"message": "Logged out successfully."})
    resp.delete_cookie(
        current_app.config.get("SESSION_COOKIE_NAME", "session"),
        path="/",
        secure=bool(current_app.config.get("SESSION_COOKIE_SECURE", False)),
        httponly=True,
        samesite=current_app.config.get("SESSION_COOKIE_SAMESITE", "Strict"),
    )
    return resp, 200


@auth_bp.route("/panic_wipe", methods=["POST"])
def panic_wipe():
    """
    Emergency Cryptographic Panic Button:
    Atomically revokes all active device sessions, ML-KEM/ML-DSA session keys,
    public prekey directory bundle, and volatile server key caches.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Unauthorized."}), 401

    uid = int(user_id)
    user = db.session.get(User, uid)
    clear_unlocked_user_keys(uid)

    # 1. Revoke all DeviceSession records across all devices
    DeviceSession.query.filter_by(user_id=uid, is_revoked=False).update({"is_revoked": True})

    # 2. Revoke all recorded ML-KEM / hybrid session keys
    UserSessionKey.query.filter(
        db.or_(UserSessionKey.user_id == uid, UserSessionKey.session_peer_id == uid)
    ).update({"status": "REVOKED"}, synchronize_session=False)

    # 3. Clear in-memory chat session keys & persisted ratchet sessions involving user
    from app import socketio
    from app.chat.events import active_session_keys, active_session_meta, force_disconnect_user_presences, pending_handshakes, session_key_history
    for k in [k for k in list(active_session_keys.keys()) if uid in k]:
        active_session_keys.pop(k, None)
    for k in [k for k in list(active_session_meta.keys()) if uid in k]:
        active_session_meta.pop(k, None)
    for k in [k for k in list(session_key_history.keys()) if uid in k]:
        session_key_history.pop(k, None)
    for k in [k for k in list(pending_handshakes.keys()) if uid in k]:
        pending_handshakes.pop(k, None)

    for pcs in PersistedChatSession.query.all():
        parts = (pcs.pair_key or "").split(":")
        if str(uid) in parts:
            db.session.delete(pcs)

    # 4. Revoke active client-side E2EE public bundle in directory
    if user:
        user.e2ee_public_bundle_json = None

    record_audit_event(
        user_id=uid,
        action="PANIC_WIPE_EXECUTED",
        algorithm="ML-KEM-1024 / ML-DSA-87 / AES-256-GCM",
        mode="EMERGENCY-LOCKDOWN",
        result="SUCCESS",
        risk_level="CRITICAL",
        details=f"Emergency Panic Wipe executed by {session.get('username')}: all sessions and keys revoked.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()

    try:
        socketio.emit("force_logout", {
            "reason": "Emergency Lockdown Complete. All active sessions and keys have been revoked."
        }, to=f"user_{uid}")
        force_disconnect_user_presences(uid)
    except Exception:
        pass

    session.clear()
    return jsonify({
        "wiped": True,
        "message": "Emergency Lockdown Complete. All active sessions and keys have been revoked.",
    }), 200


@auth_bp.route("/me", methods=["GET"])
def get_me():
    if "user_id" not in session:
        return jsonify({"authenticated": False}), 401

    user = db.session.get(User, session["user_id"])
    if not user:
        session.clear()
        return jsonify({"authenticated": False}), 401

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    mldsa_pub_preview = (user.mldsa_public_b64[:32] + "...") if user.mldsa_public_b64 else "ML-DSA-87-READY"
    x25519_pub_preview = (user.x25519_public_b64[:32] + "...") if user.x25519_public_b64 else "X25519-READY"

    origin = request.headers.get("Origin") or request.host_url.rstrip("/")
    ws_ticket = issue_ws_ticket(user.id, origin=origin)
    try:
        from app import socketio
        from app.chat.events import online_users
        was_offline = user.id not in online_users
        online_users.add(user.id)
        if was_offline:
            now_iso = datetime.utcnow().isoformat()
            socketio.emit("user_online", {"user_id": user.id, "is_online": True, "timestamp": now_iso})
            socketio.emit("user_status_changed", {"user_id": user.id, "is_online": True, "timestamp": now_iso})
    except Exception:
        pass

    return jsonify({
        "authenticated": True,
        "keys_unlocked": bool(user_keys_ready(user)),
        "csrf_token": session["csrf_token"],
        "ws_ticket": ws_ticket,
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "email": user.email,
            "bio": user.bio or "Quantum Secured | ML-KEM-768 Active",
            "avatar_data": user.avatar_data or "",
            "avatar_url": user.get_avatar_url(),
            "avatar_updated_at": user.get_avatar_version(),
            "profile_version": int(user.profile_version or 1),
            "profile_sig_b64": user.profile_sig_b64 or "",
            "role": user.role or "user",
            "active_key_version": user.active_key_version or 1,
            "created_at": user.created_at.strftime("%B %Y") if user.created_at else "Active",
            "mldsa_public_b64": user.mldsa_public_b64,
            "mldsa_fingerprint": mldsa_pub_preview,
            "mlkem_public_b64": user.mlkem_public_b64,
            "x25519_public_b64": user.x25519_public_b64,
            "x25519_fingerprint": x25519_pub_preview,
            "slhdsa_public_b64": user.slhdsa_public_b64,
            "ecdsa_public_pem": user.ecdsa_public_pem,
        },
    }), 200


@auth_bp.route("/profile", methods=["POST"])
def update_profile():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json(silent=True) or {}
    new_display = str(data.get("display_name", "")).strip()
    new_email = str(data.get("email", "")).strip().lower()
    has_bio = "bio" in data
    has_avatar = "avatar_data" in data
    profile_sig_b64 = str(data.get("profile_sig_b64") or "").strip()[:8192]

    if new_display:
        if len(new_display) > 80:
            return jsonify({"error": "Display name too long (max 80 chars)."}), 400
        user.display_name = new_display

    if has_bio:
        new_bio = str(data.get("bio") or "").strip()[:220]
        user.bio = new_bio

    if has_avatar:
        raw_avatar = data.get("avatar_data")
        if raw_avatar is None or raw_avatar == "":
            user.avatar_data = None
            user.avatar_updated_at = int(time.time() * 1000)
        else:
            av_str = str(raw_avatar).strip()
            if not (av_str.startswith("data:image/webp;base64,") or av_str.startswith("data:image/jpeg;base64,") or av_str.startswith("data:image/png;base64,")):
                return jsonify({"error": "Avatar must be a WebP, JPEG, or PNG data URL thumbnail."}), 400
            if len(av_str) > 360_000:
                return jsonify({"error": "Avatar thumbnail too large (max 350 KB)."}), 400
            user.avatar_data = av_str
            user.avatar_updated_at = int(time.time() * 1000)

    if new_email and "@" in new_email:
        existing = User.query.filter(User.email == new_email, User.id != user.id).first()
        if existing:
            return jsonify({"error": "Email address is already in use."}), 409
        user.email = new_email
        session["email"] = user.email

    user.profile_version = int(user.profile_version or 1) + 1
    if profile_sig_b64:
        user.profile_sig_b64 = profile_sig_b64

    db.session.commit()

    profile_payload = {
        "id": user.id,
        "user_id": user.id,
        "username": user.username,
        "display_name": user.display_name or user.username,
        "email": user.email,
        "bio": user.bio or "Quantum Secured | ML-KEM-768 Active",
        "avatar_data": user.avatar_data or "",
        "avatar_url": user.get_avatar_url(),
        "avatar_updated_at": user.get_avatar_version(),
        "profile_version": int(user.profile_version or 1),
        "profile_sig_b64": user.profile_sig_b64 or "",
    }
    try:
        from app import socketio
        socketio.emit("PROFILE_UPDATED", profile_payload)
    except Exception:
        pass

    return jsonify({
        "message": "Profile synchronized successfully.",
        "user": profile_payload,
    }), 200


@auth_bp.route("/mfa/setup", methods=["POST"])
def mfa_setup():
    """Generates a KMS-wrapped TOTP (RFC 6238) MFA secret and provisioning URI."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found."}), 404

    secret = pyotp.random_base32()
    user.mfa_secret_wrapped = get_custody_provider().wrap_secret(secret.encode("utf-8"), user.id)
    user.mfa_enabled = False
    db.session.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="QUANT PQC Platform")
    return jsonify({"secret": secret, "provisioning_uri": uri}), 200


@auth_bp.route("/mfa/enable", methods=["POST"])
def mfa_enable():
    """Verifies initial TOTP code and activates MFA enforcement for the account."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user or not user.mfa_secret_wrapped:
        return jsonify({"error": "Run /auth/mfa/setup first."}), 400
    data = request.get_json(silent=True) or {}
    code = str(data.get("mfa_code", "")).strip()
    secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
    if not pyotp.TOTP(secret).verify(code, valid_window=1):
        return jsonify({"error": "Invalid TOTP verification code."}), 400
    user.mfa_enabled = True
    record_audit_event(
        user_id=user.id,
        action="MFA_ENABLED",
        algorithm="TOTP-RFC6238",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="LOW",
        details=f"MFA TOTP enabled for {user.username}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"mfa_enabled": True, "message": "Multi-Factor Authentication enabled."}), 200


@auth_bp.route("/mfa/disable", methods=["POST"])
def mfa_disable():
    """Disables MFA after verifying current password and TOTP code."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found."}), 404
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))
    code = str(data.get("mfa_code", "")).strip()

    pepper = _password_pepper()
    pw_ok = verify_password_hybrid(password, user.password_hash, pepper) if user.password_hash.startswith("ARGON2P$") else bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("utf-8"))
    if not pw_ok:
        return jsonify({"error": "Invalid password."}), 401
    if user.mfa_enabled and user.mfa_secret_wrapped:
        secret = get_custody_provider().unwrap_secret(user.mfa_secret_wrapped, user.id).decode("utf-8")
        if not pyotp.TOTP(secret).verify(code, valid_window=1):
            return jsonify({"error": "Invalid MFA code."}), 401

    user.mfa_enabled = False
    user.mfa_secret_wrapped = None
    record_audit_event(
        user_id=user.id,
        action="MFA_DISABLED",
        algorithm="TOTP-RFC6238",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="MEDIUM",
        details=f"MFA TOTP disabled for {user.username}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"mfa_enabled": False, "message": "MFA disabled."}), 200


@auth_bp.route("/check_username", methods=["GET"])
def check_username_availability():
    """Real-time Quantum Handle availability and format validator."""
    if not check_rate_limit("auth_check_username", "60/minute"):
        return jsonify({"error": "Too many checks. Please wait."}), 429
    handle = str(request.args.get("username", "")).strip().lower().lstrip("@")
    valid = bool(handle and 6 <= len(handle) <= 24 and validate_username(handle))
    exists = bool(User.query.filter_by(username=handle).first()) if handle else False
    return jsonify({
        "username": handle,
        "valid": valid,
        "available": bool(valid and not exists),
    }), 200


@auth_bp.route("/change_password", methods=["POST"])
def change_master_password():
    """Updates user's master password under strict quantum-hardened policy."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user:
        return jsonify({"error": "User not found."}), 404

    data = request.get_json(silent=True) or {}
    current_pw = str(data.get("current_password", ""))
    new_pw = str(data.get("new_password", ""))
    if not current_pw or not new_pw:
        return jsonify({"error": "Current and new password are required."}), 400

    pepper = _password_pepper()
    pw_ok = verify_password_hybrid(current_pw, user.password_hash, pepper) if user.password_hash.startswith("ARGON2P$") else bcrypt.checkpw(current_pw.encode("utf-8"), user.password_hash.encode("utf-8"))
    if not pw_ok:
        return jsonify({"error": "Current password is incorrect."}), 401

    if len(new_pw) < 14:
        return jsonify({"error": "New master password must be at least 14 characters."}), 400
    import re as _re
    if not (_re.search(r"[A-Z]", new_pw) and _re.search(r"[a-z]", new_pw) and _re.search(r"[0-9]", new_pw) and _re.search(r"[^A-Za-z0-9]", new_pw)):
        return jsonify({"error": "Password must include uppercase, lowercase, number, and special character."}), 400
    low = new_pw.lower()
    if user.username.lower() in low or any(seq in low for seq in ("password", "123456", "qwerty", "admin")):
        return jsonify({"error": "Password must not contain your handle or common sequences."}), 400

    user.password_hash = hash_password_hybrid(new_pw, pepper)
    record_audit_event(
        user_id=user.id,
        action="MASTER_PASSWORD_CHANGED",
        algorithm="ARGON2ID-PEPPER",
        mode="ACCOUNT-SECURITY",
        result="SUCCESS",
        risk_level="MEDIUM",
        details=f"Master password updated by @{user.username}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"success": True, "message": "Master password updated successfully."}), 200
