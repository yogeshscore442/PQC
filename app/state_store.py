"""
Distributed / Persistent Encrypted State Store, Sliding Replay Bitmap, and WS Auth Tickets.

Architecture:
- Supports optional Redis (`REDIS_URL`, TLS `rediss://`, auth, TTLs) for horizontal multi-worker scaling.
- Automatically persists KMS-wrapped session/ratchet keys and 1024-bit sliding replay windows to SQLite/SQL
  so server restarts NEVER lose active decrypt capability or wipe anti-replay state.
- Issues short-lived, single-use HMAC-SHA3-256 WebSocket auth tickets to bind Socket.IO connects.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from datetime import datetime, timedelta
from flask import current_app

from app.models import PersistedChatSession, ReplayWindowState, db

DEFAULT_SESSION_TTL_SECONDS = 900

SLIDING_WINDOW_BITS = 1024
_BITMAP_MASK = (1 << SLIDING_WINDOW_BITS) - 1

_STATE_LOCK = threading.Lock()
_USED_WS_TICKETS: dict[str, float] = {}
_REDIS_CLIENT = None


def _get_redis():
    """Returns configured Redis client when `redis` package and `REDIS_URL` are present."""
    global _REDIS_CLIENT
    url = current_app.config.get("REDIS_URL") if current_app else ""
    if not url:
        return None
    if _REDIS_CLIENT is not None:
        return _REDIS_CLIENT
    try:
        import redis  # type: ignore
        _REDIS_CLIENT = redis.from_url(url, decode_responses=False, socket_timeout=2.0)
        return _REDIS_CLIENT
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 1. Single-Use, Short-Lived WebSocket Authentication Tickets
# ---------------------------------------------------------------------------
def issue_ws_ticket(user_id: int, origin: str = "", ttl_seconds: int = 60) -> str:
    """Issues a short-lived, single-use HMAC-signed WebSocket auth ticket."""
    exp = int(time.time()) + ttl_seconds
    nonce = secrets.token_urlsafe(18)
    origin_hash = hashlib.sha256((origin or "").encode("utf-8")).hexdigest()[:16]
    body = f"{int(user_id)}:{exp}:{origin_hash}:{nonce}"
    secret = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    mac = hmac.new(secret, b"quant-ws-ticket:" + body.encode("utf-8"), hashlib.sha3_256).hexdigest()
    token = base64.urlsafe_b64encode(f"{body}:{mac}".encode("utf-8")).decode("ascii")
    return token


def consume_ws_ticket(token: str, expected_user_id: int, origin: str = "") -> bool:
    """Verifies signature, expiry, origin binding, and enforces single-use replay prevention."""
    if not token:
        return False
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        uid_s, exp_s, origin_hash, nonce, mac = raw.split(":", 4)
        uid = int(uid_s)
        exp = int(exp_s)
    except Exception:
        return False

    if uid != int(expected_user_id) or exp < int(time.time()):
        return False

    if origin:
        expected_oh = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:16]
        if not hmac.compare_digest(origin_hash, expected_oh):
            return False

    body = f"{uid_s}:{exp_s}:{origin_hash}:{nonce}"
    secret = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    expected_mac = hmac.new(secret, b"quant-ws-ticket:" + body.encode("utf-8"), hashlib.sha3_256).hexdigest()
    if not hmac.compare_digest(mac, expected_mac):
        return False

    ticket_id = hashlib.sha256(token.encode("utf-8")).hexdigest()
    r = _get_redis()
    if r is not None:
        # NX + EX atomic single-use reservation in Redis
        acquired = r.set(f"quant:ws_used:{ticket_id}", b"1", nx=True, ex=120)
        return bool(acquired)

    now = time.time()
    with _STATE_LOCK:
        stale = [k for k, ts in _USED_WS_TICKETS.items() if ts < now]
        for k in stale:
            _USED_WS_TICKETS.pop(k, None)
        if ticket_id in _USED_WS_TICKETS:
            return False
        _USED_WS_TICKETS[ticket_id] = float(exp + 60)
        return True


# ---------------------------------------------------------------------------
# 2. 1024-Bit Sliding-Window Anti-Replay Bitmap (Zero Reset on Restart/10k)
# ---------------------------------------------------------------------------
class SlidingReplayWindow:
    """
    Sliding-window anti-replay tracker (RFC 4303/6479 style, 1024-packet window).
    Call `check(seq)` BEFORE crypto verification and `commit(seq)` ONLY AFTER
    signature & AEAD GCM tag verification succeed so bad packets never poison state.
    """

    @staticmethod
    def _load(scope_key: str) -> tuple[int, int]:
        r = _get_redis()
        if r is not None:
            raw = r.get(f"quant:replay:{scope_key}")
            if raw:
                data = json.loads(raw.decode("utf-8"))
                return int(data["h"]), int(data["b"], 16)

        row = ReplayWindowState.query.filter_by(scope_key=scope_key).first()
        if row:
            return int(row.highest_seq), int(row.bitmap_hex or "0", 16)
        return 0, 0

    @staticmethod
    def _save(scope_key: str, highest: int, bitmap: int) -> None:
        r = _get_redis()
        if r is not None:
            payload = json.dumps({"h": highest, "b": hex(bitmap)}).encode("utf-8")
            r.set(f"quant:replay:{scope_key}", payload, ex=86400 * 30)

        row = ReplayWindowState.query.filter_by(scope_key=scope_key).first()
        if not row:
            row = ReplayWindowState(scope_key=scope_key, highest_seq=highest, bitmap_hex=hex(bitmap))
            db.session.add(row)
        else:
            row.highest_seq = highest
            row.bitmap_hex = hex(bitmap)
            row.updated_at = datetime.utcnow()
        db.session.commit()

    @classmethod
    def is_acceptable(cls, scope_key: str, seq: int) -> bool:
        """Read-only check: returns True iff `seq` is fresh within/above the 1024-bit window."""
        if seq <= 0:
            return False
        with _STATE_LOCK:
            highest, bitmap = cls._load(scope_key)
        if seq > highest:
            return True
        diff = highest - seq
        if diff >= SLIDING_WINDOW_BITS:
            return False
        return (bitmap & (1 << diff)) == 0

    @classmethod
    def record_valid(cls, scope_key: str, seq: int) -> None:
        """Commits verified `seq` into persistent sliding-window bitmap AFTER signature/AEAD checks pass."""
        if seq <= 0:
            return
        with _STATE_LOCK:
            highest, bitmap = cls._load(scope_key)
            if seq > highest:
                shift = seq - highest
                if shift >= SLIDING_WINDOW_BITS:
                    bitmap = 1
                else:
                    bitmap = ((bitmap << shift) | 1) & _BITMAP_MASK
                highest = seq
            else:
                diff = highest - seq
                if diff < SLIDING_WINDOW_BITS:
                    bitmap |= (1 << diff)
            cls._save(scope_key, highest, bitmap)


# ---------------------------------------------------------------------------
# 3. Encrypted Persistent Chat Session / Double-Ratchet State
# ---------------------------------------------------------------------------
def _pair_key(user_a: int, user_b: int) -> str:
    lo, hi = sorted((int(user_a), int(user_b)))
    return f"{lo}:{hi}"


def persist_session_key(
    user_a: int,
    user_b: int,
    root_key: bytes,
    mode: str,
    ratchet_epoch: int,
    history_keys: list[bytes] | None = None,
    session_created_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> None:
    """Persists KMS-wrapped session root key & bounded history across restarts/workers."""
    from app.security import get_custody_provider

    pk = _pair_key(user_a, user_b)
    provider = get_custody_provider()
    lo = min(int(user_a), int(user_b))
    wrapped_root = provider.wrap_secret(root_key, lo)

    now_dt = session_created_at or datetime.utcnow()
    ttl = int(current_app.config.get("SESSION_KEY_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS)) if current_app else DEFAULT_SESSION_TTL_SECONDS
    exp_dt = expires_at or (now_dt + timedelta(seconds=ttl))

    hist_wrapped = [
        provider.wrap_secret(hk, lo)
        for hk in (history_keys or [])[-12:]
    ]
    hist_json = json.dumps(hist_wrapped)

    r = _get_redis()
    if r is not None:
        blob = json.dumps({
            "root": wrapped_root,
            "hist": hist_wrapped,
            "epoch": int(ratchet_epoch),
            "mode": mode,
            "created_at": now_dt.isoformat(),
            "expires_at": exp_dt.isoformat(),
        }).encode("utf-8")
        r.set(f"quant:sess:{pk}", blob, ex=max(60, int((exp_dt - datetime.utcnow()).total_seconds())))

    row = PersistedChatSession.query.filter_by(pair_key=pk).first()
    if not row:
        row = PersistedChatSession(
            pair_key=pk,
            wrapped_root_key=wrapped_root,
            wrapped_history_json=hist_json,
            ratchet_epoch=int(ratchet_epoch),
            mode=mode,
            session_created_at=now_dt,
            expires_at=exp_dt,
        )
        db.session.add(row)
    else:
        row.wrapped_root_key = wrapped_root
        row.wrapped_history_json = hist_json
        row.ratchet_epoch = int(ratchet_epoch)
        row.mode = mode
        if session_created_at is not None:
            row.session_created_at = now_dt
        if expires_at is not None or not row.expires_at:
            row.expires_at = exp_dt
        row.updated_at = datetime.utcnow()
    db.session.commit()


def invalidate_persisted_session_key(user_a: int, user_b: int) -> None:
    """Deletes expired or invalidated persisted session keys from Redis & SQL DB."""
    pk = _pair_key(user_a, user_b)
    r = _get_redis()
    if r is not None:
        try:
            r.delete(f"quant:sess:{pk}")
        except Exception:
            pass
    row = PersistedChatSession.query.filter_by(pair_key=pk).first()
    if row:
        db.session.delete(row)
        db.session.commit()


def load_persisted_session_with_meta(
    user_a: int,
    user_b: int,
) -> tuple[bytes | None, list[bytes], int, str | None, datetime | None, datetime | None, bool]:
    """Loads persisted session key + lifecycle metadata and detects 15-min TTL expiration."""
    from app.security import get_custody_provider

    pk = _pair_key(user_a, user_b)
    lo = min(int(user_a), int(user_b))
    provider = get_custody_provider()
    now_dt = datetime.utcnow()

    r = _get_redis()
    if r is not None:
        raw = r.get(f"quant:sess:{pk}")
        if raw:
            obj = json.loads(raw.decode("utf-8"))
            created_dt = datetime.fromisoformat(obj["created_at"]) if obj.get("created_at") else None
            exp_dt = datetime.fromisoformat(obj["expires_at"]) if obj.get("expires_at") else None
            if exp_dt and now_dt >= exp_dt:
                invalidate_persisted_session_key(user_a, user_b)
                return None, [], 0, obj.get("mode"), created_dt, exp_dt, True
            root = provider.unwrap_secret(obj["root"], lo)
            hist = [provider.unwrap_secret(h, lo) for h in obj.get("hist", [])]
            return root, hist, int(obj.get("epoch", 1)), obj.get("mode"), created_dt, exp_dt, False

    row = PersistedChatSession.query.filter_by(pair_key=pk).first()
    if not row:
        return None, [], 0, None, None, None, False
    created_dt = row.session_created_at or row.updated_at or now_dt
    exp_dt = row.expires_at
    if exp_dt and now_dt >= exp_dt:
        invalidate_persisted_session_key(user_a, user_b)
        return None, [], 0, row.mode, created_dt, exp_dt, True
    try:
        root = provider.unwrap_secret(row.wrapped_root_key, lo)
        hist_list = json.loads(row.wrapped_history_json or "[]")
        hist = [provider.unwrap_secret(h, lo) for h in hist_list]
        return root, hist, int(row.ratchet_epoch or 1), row.mode, created_dt, exp_dt, False
    except Exception:
        return None, [], 0, None, None, None, False


def load_persisted_session_key(user_a: int, user_b: int) -> tuple[bytes | None, list[bytes], int, str | None]:
    """Loads and unwraps persisted session root key + history for `(user_a, user_b)`."""
    root, hist, epoch, mode, _, _, _ = load_persisted_session_with_meta(user_a, user_b)
    return root, hist, epoch, mode
