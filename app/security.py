"""
Security Enforcement Utilities:
- Strict input validation (`validate_username`, `validate_password`, `safe_int`)
- Sliding-window rate limiter (`limits`) supporting Redis TLS (`REDIS_URL`) or in-memory storage
- Strict Dual-Custody (`ENC:v2:dual:` = KMS + Argon2id) key wrapping with versioned archive lookup
- Short-TTL volatile unlocked key & KEK cache with best-effort zeroization on expiry/logout
- Row-locked, SHA3-256 hash-chained & HMAC-SHA3-512 signed AuditLog with Merkle root anchoring
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import threading
import time
from datetime import datetime
from flask import current_app, request, session
from limits import parse as parse_limit
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter

from app.crypto.advanced import KeyCustodyProvider
from app.crypto.entropy import best_effort_zeroize
from app.models import AuditLog, User, UserKeyVersion, db

USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{2,32}$")

_MEM_RATE_STORAGE = MemoryStorage()
_RATE_STORAGE_OBJ = None
_RATE_LIMITER_OBJ = None

# Thread-safe short-TTL volatile key vault in server RAM (cleared on logout or TTL expiry)
_UNLOCKED_KEYS_LOCK = threading.Lock()
_UNLOCKED_USER_KEYS: dict[int, tuple[float, dict[str, bytes]]] = {}
_UNLOCKED_USER_KEKS: dict[int, tuple[float, bytearray]] = {}

# Serializes AuditLog writes so concurrent requests cannot fork prev_hash
_AUDIT_WRITE_LOCK = threading.Lock()


def get_custody_provider() -> KeyCustodyProvider:
    secret = current_app.config["SECRET_KEY"]
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    return KeyCustodyProvider(secret_bytes)


def _audit_hmac_key() -> bytes:
    secret = current_app.config["SECRET_KEY"]
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hashlib.sha3_512(b"quant-audit-hmac-signing-v2|" + secret_bytes).digest()


def _get_rate_limiter() -> MovingWindowRateLimiter:
    global _RATE_STORAGE_OBJ, _RATE_LIMITER_OBJ
    redis_url = current_app.config.get("REDIS_URL", "") if current_app else ""
    if redis_url and _RATE_STORAGE_OBJ is None:
        try:
            from limits.storage import RedisStorage
            _RATE_STORAGE_OBJ = RedisStorage(redis_url)
            _RATE_LIMITER_OBJ = MovingWindowRateLimiter(_RATE_STORAGE_OBJ)
            return _RATE_LIMITER_OBJ
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning("Redis limiter initialization skipped: %s", exc)
    if _RATE_LIMITER_OBJ is None:
        _RATE_STORAGE_OBJ = _MEM_RATE_STORAGE
        _RATE_LIMITER_OBJ = MovingWindowRateLimiter(_MEM_RATE_STORAGE)
    return _RATE_LIMITER_OBJ


def check_rate_limit(bucket: str, limit_str: str = "30/minute", key_suffix: str | None = None) -> bool:
    """Returns True if request is allowed, False if rate limit exceeded."""
    if current_app.config.get("RATE_LIMITING_ENABLED", True) is False:
        return True
    if current_app.config.get("TESTING") and not current_app.config.get("TEST_RATE_LIMITING", False):
        return True
    ip = (request.remote_addr or "127.0.0.1") if request else "127.0.0.1"
    ident = f"{bucket}:{ip}:{key_suffix or ''}"
    rule = parse_limit(limit_str)
    return _get_rate_limiter().hit(rule, ident)


def validate_username(username: str) -> bool:
    return bool(USERNAME_PATTERN.fullmatch(username or ""))


_WEAK_PASSWORDS = {
    "password", "12345678", "123456789", "1234567890", "qwertyui",
    "qwerty123", "admin123", "letmein1", "welcome1", "iloveyou",
}


def validate_password(password: str) -> str | None:
    """Rejects short, overly repetitive, and commonly breached weak passwords."""
    if not password or len(password) < 8:
        return "Password must be at least 8 characters."
    if len(password) > 128:
        return "Password must be 128 characters or fewer."
    lowered = password.strip().lower()
    if lowered in _WEAK_PASSWORDS or len(set(password)) < 3:
        return "Password is too weak or predictable. Choose a stronger passphrase."
    return None


def safe_int(val, default: int | None = None) -> int | None:
    try:
        if val is None or isinstance(val, bool):
            return default
        return int(val)
    except (ValueError, TypeError):
        return default


def wrap_user_secrets_dual(secrets_map: dict[str, bytes], user_id: int, user_kek: bytes) -> dict[str, str]:
    """
    Strictly dual-wraps private keys using KMS KEK + user Argon2id KEK (`ENC:v2:dual:`).
    Fails closed if `user_kek` is missing so single-layer KMS-only custody is never created.
    """
    if not user_kek or len(user_kek) < 16:
        raise ValueError("Argon2id user_kek is required for ENC:v2:dual wrapping.")
    provider = get_custody_provider()
    return {
        name: provider.wrap_secret(raw_bytes, user_id, user_kek=user_kek)
        for name, raw_bytes in secrets_map.items()
    }


def _zeroize_user_cache_entry_locked(uid: int) -> None:
    entry = _UNLOCKED_USER_KEYS.pop(uid, None)
    if entry:
        _, keys_dict = entry
        for k in list(keys_dict.keys()):
            buf = bytearray(keys_dict[k])
            best_effort_zeroize(buf)
            keys_dict[k] = b""
    kek_entry = _UNLOCKED_USER_KEKS.pop(uid, None)
    if kek_entry:
        _, kek_buf = kek_entry
        best_effort_zeroize(kek_buf)


def get_cached_user_kek(user_id: int) -> bytes | None:
    """Retrieves ephemeral Argon2id user KEK for active session if within TTL."""
    now = time.time()
    with _UNLOCKED_KEYS_LOCK:
        entry = _UNLOCKED_USER_KEKS.get(int(user_id))
        if not entry:
            return None
        exp, buf = entry
        if exp < now:
            _zeroize_user_cache_entry_locked(int(user_id))
            return None
        return bytes(buf)


def _unwrap_bundle_fields(fields: dict[str, str | None], user_id: int, user_kek: bytes | None) -> dict[str, bytes]:
    provider = get_custody_provider()
    unwrapped: dict[str, bytes] = {}
    for k, raw in fields.items():
        if not raw:
            continue
        if raw.startswith("ENC:v2:dual:"):
            unwrapped[k] = provider.unwrap_secret(raw, user_id, user_kek=user_kek)
        elif raw.startswith("ENC:v2:kms:"):
            unwrapped[k] = provider.unwrap_secret(raw, user_id)
        else:
            unwrapped[k] = raw.encode("utf-8") if k in ("rsa_priv", "ecdsa_priv") else base64.b64decode(raw)
    return unwrapped


def cache_unlocked_user_keys(user: User, user_kek: bytes | None = None) -> dict[str, bytes]:
    """Unwraps a user's encrypted DB private keys into short-TTL volatile session memory."""
    ttl = int(current_app.config.get("KEY_CACHE_TTL_SECONDS", 1800)) if current_app else 1800
    exp = time.time() + max(60, ttl)
    eff_kek = user_kek or get_cached_user_kek(user.id)

    fields = {
        "rsa_priv": user.rsa_private_pem,
        "mldsa_priv": user.mldsa_private_b64,
        "x25519_priv": user.x25519_private_b64,
        "slhdsa_priv": user.slhdsa_private_b64,
        "mlkem_priv": user.mlkem_private_b64,
        "ecdsa_priv": user.ecdsa_private_pem,
    }
    unwrapped = _unwrap_bundle_fields(fields, user.id, eff_kek)

    with _UNLOCKED_KEYS_LOCK:
        _zeroize_user_cache_entry_locked(user.id)
        _UNLOCKED_USER_KEYS[user.id] = (exp, unwrapped)
        if eff_kek:
            _UNLOCKED_USER_KEKS[user.id] = (exp, bytearray(eff_kek))
    return unwrapped


def get_user_private_keys(user: User, key_version: int | None = None) -> dict[str, bytes]:
    """
    Retrieves unwrapped private keys for `user` (either active bundle or a specific
    historical `UserKeyVersion` for decrypting pre-rotation emails/attachments).
    Raises PermissionError if dual-wrapped keys haven't been unlocked via login or TTL expired.
    """
    now = time.time()
    cached_kek = get_cached_user_kek(user.id)

    if key_version is not None and int(key_version) != int(user.active_key_version or 1):
        kv = UserKeyVersion.query.filter_by(user_id=user.id, key_version=int(key_version)).first()
        if kv:
            return _unwrap_bundle_fields({
                "rsa_priv": kv.rsa_private_pem,
                "mldsa_priv": kv.mldsa_private_b64,
                "x25519_priv": kv.x25519_private_b64,
                "slhdsa_priv": kv.slhdsa_private_b64,
                "mlkem_priv": kv.mlkem_private_b64,
                "ecdsa_priv": kv.ecdsa_private_pem,
            }, user.id, cached_kek)

    with _UNLOCKED_KEYS_LOCK:
        entry = _UNLOCKED_USER_KEYS.get(user.id)
        if entry:
            exp, keys_dict = entry
            if exp >= now:
                return keys_dict
            _zeroize_user_cache_entry_locked(user.id)

    # Attempt fallback only if KMS-only/legacy unencrypted keys exist (dual raises PermissionError)
    fields = {
        "rsa_priv": user.rsa_private_pem,
        "mldsa_priv": user.mldsa_private_b64,
        "x25519_priv": user.x25519_private_b64,
        "slhdsa_priv": user.slhdsa_private_b64,
        "mlkem_priv": user.mlkem_private_b64,
        "ecdsa_priv": user.ecdsa_private_pem,
    }
    if any((v or "").startswith("ENC:v2:dual:") for v in fields.values()) and not cached_kek:
        raise PermissionError("User private keys are locked; user must authenticate first.")
    return _unwrap_bundle_fields(fields, user.id, cached_kek)


def clear_unlocked_user_keys(user_id: int) -> None:
    """Clears and zeroizes volatile user key & KEK caches on logout."""
    with _UNLOCKED_KEYS_LOCK:
        _zeroize_user_cache_entry_locked(int(user_id))


def has_unlocked_user_keys(user_id: int) -> bool:
    """Returns True if volatile private key cache exists for user_id within TTL."""
    now = time.time()
    uid = int(user_id)
    with _UNLOCKED_KEYS_LOCK:
        entry = _UNLOCKED_USER_KEYS.get(uid)
        if not entry:
            return False
        exp, _ = entry
        if exp < now:
            _zeroize_user_cache_entry_locked(uid)
            return False
        return True


def user_keys_ready(user: User | None) -> bool:
    """
    Returns True if the user can immediately unwrap/use server-hosted signing keys
    for handshakes (either unlocked in volatile RAM or legacy non-dual custody).
    """
    if not user:
        return False
    if has_unlocked_user_keys(user.id):
        return True
    if get_cached_user_kek(user.id):
        return True
    dual_fields = (
        user.rsa_private_pem,
        user.mldsa_private_b64,
        user.x25519_private_b64,
        user.slhdsa_private_b64,
        user.mlkem_private_b64,
        user.ecdsa_private_pem,
    )
    return not any((val or "").startswith("ENC:v2:dual:") for val in dual_fields if val)


def compute_audit_entry_hash(
    prev_hash: str,
    user_id: int | None,
    action: str,
    algorithm: str,
    mode: str,
    result: str,
    details: str | None,
    ts_iso: str,
) -> str:
    payload = f"{prev_hash}|{user_id}|{action}|{algorithm}|{mode}|{result}|{details or ''}|{ts_iso}".encode("utf-8")
    return hashlib.sha3_256(payload).hexdigest()


def compute_audit_entry_sig(entry_hash: str) -> str:
    return hmac.new(_audit_hmac_key(), b"quant-audit-sig:" + entry_hash.encode("utf-8"), hashlib.sha3_512).hexdigest()


def record_audit_event(
    *,
    user_id: int | None = None,
    action: str,
    algorithm: str,
    mode: str,
    result: str,
    risk_level: str,
    details: str | None = None,
    ip_address: str | None = None,
    commit: bool = True,
) -> AuditLog:
    """
    Appends a row-locked, tamper-evident SHA3-256 hash-chained & HMAC-SHA3-512 signed AuditLog entry.
    Uses `_AUDIT_WRITE_LOCK` + `with_for_update()` (when supported) to prevent concurrent chain forks.
    """
    with _AUDIT_WRITE_LOCK:
        query = AuditLog.query.order_by(AuditLog.id.desc())
        if db.engine.dialect.name != "sqlite":
            query = query.with_for_update()
        last = query.first()
        prev_hash = last.entry_hash if last and last.entry_hash else ("0" * 64)
        ts = datetime.utcnow()
        entry_hash = compute_audit_entry_hash(
            prev_hash, user_id, action, algorithm, mode, result, details, ts.isoformat()
        )
        entry_sig = compute_audit_entry_sig(entry_hash)
        entry = AuditLog(
            user_id=user_id,
            action=action,
            algorithm=algorithm,
            mode=mode,
            result=result,
            risk_level=risk_level,
            details=details,
            ip_address=ip_address,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            entry_sig=entry_sig,
            timestamp=ts,
        )
        db.session.add(entry)
        if commit:
            db.session.commit()
        return entry


def verify_audit_chain() -> tuple[bool, int]:
    """
    Strictly verifies continuity, integrity, and HMAC signatures of the AuditLog chain.
    Enforces `log.prev_hash == prev` so deleted middle rows and orphan forks always fail.
    """
    logs = AuditLog.query.order_by(AuditLog.id.asc()).all()
    prev = "0" * 64
    checked = 0
    seen_started = False
    for log in logs:
        if not log.entry_hash:
            if seen_started:
                # An unhashed row appearing after hashed entries indicates tampering
                return False, checked
            prev = "0" * 64
            continue
        seen_started = True
        if (log.prev_hash or "") != prev:
            return False, checked
        expected = compute_audit_entry_hash(
            prev,
            log.user_id,
            log.action,
            log.algorithm,
            log.mode,
            log.result,
            log.details,
            log.timestamp.isoformat(),
        )
        if not hmac.compare_digest(expected, log.entry_hash):
            return False, checked
        if log.entry_sig:
            expected_sig = compute_audit_entry_sig(log.entry_hash)
            if not hmac.compare_digest(expected_sig, log.entry_sig):
                return False, checked
        prev = log.entry_hash
        checked += 1
    return True, checked


_ANON_SCORE_LOCK = threading.Lock()
# Maps IP -> list of recent high-risk security anomaly timestamps (epoch seconds)
_SECURITY_ANOMALIES: dict[str, list[float]] = {}
_QUARANTINED_IPS: dict[str, float] = {}


def record_security_anomaly(ip_address: str | None, category: str, weight: int = 1) -> int:
    """
    Records suspicious security events (401/403/429, tamper, replay, downgrade, traversal).
    Auto-quarantines abusive IPs if anomaly score hits threshold (>= 25 in 5 minutes).
    """
    ip = (ip_address or "unknown").strip() or "unknown"
    now = time.time()
    cutoff = now - 300.0
    with _ANON_SCORE_LOCK:
        events = [ts for ts in _SECURITY_ANOMALIES.get(ip, []) if ts >= cutoff]
        events.extend([now] * max(1, int(weight)))
        _SECURITY_ANOMALIES[ip] = events
        score = len(events)
        if score >= 25:
            _QUARANTINED_IPS[ip] = now + 600.0
        return score


def is_ip_quarantined(ip_address: str | None) -> bool:
    """Returns True if the IP is currently under temporary active-defense quarantine."""
    if not current_app:
        return False
    if current_app.config.get("TESTING") and not current_app.config.get("TEST_IDS_ENABLED", False):
        return False
    ip = (ip_address or "").strip()
    if not ip:
        return False
    if (
        ip in ("127.0.0.1", "::1", "localhost")
        and current_app.config.get("ENV") != "production"
        and not current_app.config.get("TEST_IDS_ENABLED", False)
    ):
        return False
    now = time.time()
    with _ANON_SCORE_LOCK:
        exp = _QUARANTINED_IPS.get(ip)
        if not exp:
            return False
        if exp < now:
            _QUARANTINED_IPS.pop(ip, None)
            return False
        return True


def get_threat_radar_snapshot() -> dict[str, object]:
    """Returns active intrusion defense metrics for the security monitor."""
    now = time.time()
    cutoff = now - 300.0
    with _ANON_SCORE_LOCK:
        active_quarantines = [ip for ip, exp in _QUARANTINED_IPS.items() if exp >= now]
        recent_scores = {
            ip: len([ts for ts in lst if ts >= cutoff])
            for ip, lst in _SECURITY_ANOMALIES.items()
            if any(ts >= cutoff for ts in lst)
        }
    return {
        "active_quarantined_count": len(active_quarantines),
        "monitored_sources": len(recent_scores),
        "peak_5m_anomaly_score": max(recent_scores.values()) if recent_scores else 0,
    }


def reset_intrusion_state() -> None:
    """Clears in-memory intrusion anomaly counters & quarantines (used in isolated tests)."""
    with _ANON_SCORE_LOCK:
        _SECURITY_ANOMALIES.clear()
        _QUARANTINED_IPS.clear()


def compute_audit_merkle_root() -> dict[str, str | int]:
    """
    Computes a binary SHA3-256 Merkle root over all chained audit hashes
    so operators can anchor daily chain heads to immutable WORM / transparency logs.
    """
    hashes_list = [
        bytes.fromhex(log.entry_hash)
        for log in AuditLog.query.order_by(AuditLog.id.asc()).all()
        if log.entry_hash
    ]
    if not hashes_list:
        return {"merkle_root": "0" * 64, "leaf_count": 0}

    level = hashes_list
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(hashlib.sha3_256(b"node|" + level[i] + level[i + 1]).digest())
        level = next_level
    return {"merkle_root": level[0].hex(), "leaf_count": len(hashes_list)}
