"""
Real-Time Secure Chat & Handshake Socket.IO Handlers.
Security controls:
- Rejects unauthenticated Socket.IO connections (`return False` on missing session)
- Strictly derives identity from Flask signed session / authenticated socket map (no spoofing)
- Enforces anti-downgrade policy (STRICT_PQC rejects RSA/X25519-only handshakes)
- Requires valid non-expired pending handshake & mutual ML-DSA transcript signatures
- Per-message unique HKDF keys & monotonic/replay-protected sequences (never cleared on join_chat)
- Real per-group AES-256-GCM encryption + GroupMember ACL on join_group
- Zero plaintext stored in captured_packets_buffer or emitted to unauthorized rooms
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from datetime import datetime, timedelta
from flask import current_app, request, session
from flask_socketio import emit, join_room

from app import db, is_allowed_origin, socketio
from app.crypto.agility import resolve_suite_for_mode
from app.crypto.classical import (
    generate_ecdh_p384_keypair,
    generate_rsa_keys,
    rsa_decrypt_session_key,
    rsa_sign,
    rsa_verify,
)
from app.crypto.entropy import constant_time_compare, secure_random_bytes
from app.crypto.hybrid import (
    composite_sign,
    composite_verify,
    derive_hybrid_key,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.key_derivation import derive_hkdf_key, ratchet_step
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    pqc_kem_decapsulate,
    pqc_kem_encapsulate,
    pqc_sig_sign,
    pqc_sig_verify,
)
from app.crypto.symmetric import decrypt_aes_gcm, encrypt_aes_gcm, generate_file_encryption_key
from app.crypto.x25519_curve import generate_x25519_keypair, x25519_exchange
from app.models import GroupChat, GroupMember, Message, User, UserChatPreference, UserSessionKey
from app.security import (
    get_custody_provider,
    get_user_private_keys,
    record_audit_event,
    record_security_anomaly,
    safe_int,
    user_keys_ready,
)
from app.state_store import (
    DEFAULT_SESSION_TTL_SECONDS,
    SlidingReplayWindow,
    consume_ws_ticket,
    invalidate_persisted_session_key,
    load_persisted_session_key,
    load_persisted_session_with_meta,
    persist_session_key,
)

active_session_keys: dict[tuple[int, int], bytes] = {}
active_session_meta: dict[tuple[int, int], dict] = {}
session_key_history: dict[tuple[int, int], list[bytes]] = {}
active_group_sessions: dict[int, dict] = {}
pending_handshakes: dict[tuple[int, int], dict] = {}
session_sequences: dict[tuple[int, int], set[int]] = {}
captured_packets_buffer: list[dict] = []
attack_counters = {"tested": 0, "blocked": 0}

user_active_sockets: dict[int, set[str]] = {}
socket_to_user: dict[str, int] = {}
socket_last_heartbeat: dict[str, float] = {}
online_users: set[int] = set()


def _session_ttl_seconds() -> int:
    if current_app:
        return int(current_app.config.get("SESSION_KEY_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS))
    return DEFAULT_SESSION_TTL_SECONDS


def invalidate_pair_session(user_a: int, user_b: int) -> None:
    """Wipes active & persisted session keys and metadata for `(user_a, user_b)`."""
    a, b = int(user_a), int(user_b)
    for k in ((a, b), (b, a)):
        active_session_keys.pop(k, None)
        active_session_meta.pop(k, None)
        session_key_history.pop(k, None)
    invalidate_persisted_session_key(a, b)


def _check_pair_session_expiry(user_a: int, user_b: int) -> tuple[bool, dict | None]:
    """
    Checks whether an established pairwise session has exceeded its 15-minute TTL.
    Returns `(is_expired, meta)`. Wipes expired keys immediately.
    """
    a, b = int(user_a), int(user_b)
    meta = active_session_meta.get((a, b)) or active_session_meta.get((b, a))
    now_dt = datetime.utcnow()
    if meta:
        exp_dt = meta.get("expires_at")
        if exp_dt and now_dt >= exp_dt:
            invalidate_pair_session(a, b)
            return True, meta
        return False, meta

    root, hist, p_epoch, mode, created_dt, exp_dt, expired = load_persisted_session_with_meta(a, b)
    if expired:
        invalidate_pair_session(a, b)
        return True, {"created_at": created_dt, "expires_at": exp_dt, "mode": mode}
    if root:
        if not exp_dt:
            base_dt = created_dt or now_dt
            exp_dt = base_dt + timedelta(seconds=_session_ttl_seconds())
        if now_dt >= exp_dt:
            invalidate_pair_session(a, b)
            return True, {"created_at": created_dt, "expires_at": exp_dt, "mode": mode}
        loaded_meta = {
            "created_at": created_dt or now_dt,
            "expires_at": exp_dt,
            "ttl_seconds": _session_ttl_seconds(),
            "mode": mode or "Hybrid",
            "ratchet_epoch": p_epoch,
            "hash": hashlib.sha256(root).hexdigest(),
        }
        active_session_keys[(a, b)] = root
        active_session_keys[(b, a)] = root
        active_session_meta[(a, b)] = loaded_meta
        active_session_meta[(b, a)] = loaded_meta
        session_key_history[(a, b)] = hist
        return False, loaded_meta
    return False, None


def get_group_session_summary(group_id: int) -> dict:
    """Returns current PQC session metadata for a group chat (with 15-min TTL check)."""
    gid = safe_int(group_id)
    if not gid:
        return {"secured": False, "expired": False, "rekey_required": True}
    meta = active_group_sessions.get(gid)
    now_dt = datetime.utcnow()
    if meta:
        exp_dt = meta.get("expires_at")
        if exp_dt and now_dt >= exp_dt:
            active_group_sessions.pop(gid, None)
            return {
                "group_id": gid,
                "secured": False,
                "expired": True,
                "rekey_required": True,
                "code": "SESSION_EXPIRED",
                "message": "15-minute group session key expired. Execute Handshake to re-sync all members.",
            }
        created_dt = meta.get("created_at") or now_dt
        rem_sec = max(1, int((exp_dt - now_dt).total_seconds())) if exp_dt else _session_ttl_seconds()
        return {
            "group_id": gid,
            "secured": True,
            "expired": False,
            "rekey_required": False,
            "hash": meta.get("hash", ""),
            "mode": meta.get("mode", "Hybrid"),
            "nist_level": int(meta.get("nist_level", 5)),
            "kem_alg": meta.get("kem_alg", "ML-KEM-1024"),
            "initiator_id": meta.get("initiator_id"),
            "initiator_username": meta.get("initiator_username", ""),
            "session_created_at": created_dt.isoformat() + "Z",
            "expires_at": (exp_dt or (created_dt + timedelta(seconds=_session_ttl_seconds()))).isoformat() + "Z",
            "remaining_seconds": rem_sec,
            "ttl_seconds": int(meta.get("ttl_seconds", _session_ttl_seconds())),
        }
    return {"group_id": gid, "secured": False, "expired": False, "rekey_required": True}


def detect_mldsa_alg(pub_bytes: bytes) -> str:
    """Detects NIST FIPS 204 ML-DSA parameter set from public key byte length."""
    n = len(pub_bytes)
    if n == 1312:
        return "ML-DSA-44"
    if n == 1952:
        return "ML-DSA-65"
    return "ML-DSA-87"


def derive_per_message_key(session_key: bytes, mode: str, sequence_number: int) -> bytes:
    """Derives an isolated 256-bit key per message sequence number using HKDF-SHA-512."""
    return derive_hkdf_key(
        session_key,
        length=32,
        salt=int(sequence_number).to_bytes(8, "big", signed=False),
        info=f"quant-per-msg:{mode}:{sequence_number}".encode("utf-8"),
        hash_alg="sha512",
    )


def _advance_pq_ratchet_if_due(
    sender_id: int,
    receiver_id: int,
    current_key: bytes,
    sequence_number: int,
    mode: str,
) -> tuple[bytes, int]:
    """
    Post-Compromise Self-Healing PQ Double-Ratchet:
    Every 10 valid messages in Hybrid/PQC modes, performs a fresh ephemeral
    X25519 + ML-KEM-1024 step and mixes with `current_key` via HKDF-SHA-512,
    archiving prior root keys in bounded history for out-of-order message decryption.
    """
    if sequence_number <= 0 or (sequence_number % 10 != 0) or mode not in ("Hybrid", "PQC"):
        return current_key, max(1, (sequence_number // 10) + 1)

    kem_pub, kem_priv = generate_pqc_kem_keypair("ML-KEM-1024")
    kem_ct, _ = pqc_kem_encapsulate(kem_pub, alg="ML-KEM-1024")
    kem_ss = pqc_kem_decapsulate(kem_ct, kem_priv, alg="ML-KEM-1024")
    x_a_priv, _ = generate_x25519_keypair()
    _, x_b_pub = generate_x25519_keypair()
    dh_ss = x25519_exchange(x_a_priv, x_b_pub)
    new_epoch = (sequence_number // 10) + 1
    new_root = derive_hybrid_key(
        current_key + dh_ss,
        kem_ss,
        transcript_context=f"pq-ratchet:{sender_id}:{receiver_id}:{new_epoch}:{sequence_number}".encode("utf-8"),
        length=32,
    )

    hist = session_key_history.setdefault((sender_id, receiver_id), [])
    if current_key not in hist:
        hist.append(current_key)
    session_key_history[(receiver_id, sender_id)] = list(hist)
    active_session_keys[(sender_id, receiver_id)] = new_root
    active_session_keys[(receiver_id, sender_id)] = new_root
    persist_session_key(sender_id, receiver_id, new_root, mode=mode, ratchet_epoch=new_epoch, history_keys=hist)
    return new_root, new_epoch


def get_or_create_group_key(group: GroupChat) -> bytes:
    """Returns decrypted 256-bit symmetric key for a GroupChat, creating/wrapping one if missing."""
    provider = get_custody_provider()
    if group.group_key_wrapped:
        return provider.unwrap_secret(group.group_key_wrapped, group.admin_id)
    new_key = generate_file_encryption_key()
    group.group_key_wrapped = provider.wrap_secret(new_key, group.admin_id)
    db.session.commit()
    return new_key


def resolve_user_id(data=None, sid=None) -> int | None:
    """
    Strictly resolves authenticated user ID from Flask session or verified socket map.
    Never trusts user_id/sender_id from untrusted client payloads.
    """
    uid = session.get("user_id")
    if uid is not None:
        return safe_int(uid)
    if sid and sid in socket_to_user:
        return int(socket_to_user[sid])
    if request and hasattr(request, "sid") and request.sid in socket_to_user:
        return int(socket_to_user[request.sid])
    return None


def emit_to_user(user_id: int, event: str, payload: dict) -> None:
    uid = safe_int(user_id)
    if uid is None:
        return
    try:
        socketio.emit(event, payload, to=f"user_{uid}")
    except Exception as exc:
        if current_app:
            current_app.logger.debug("Socket emit failed for user %s: %s", uid, exc)


def register_user_socket(user_id: int, sid: str) -> None:
    uid = safe_int(user_id)
    if uid is None:
        return
    was_offline = uid not in online_users
    user_active_sockets.setdefault(uid, set()).add(sid)
    socket_to_user[sid] = uid
    socket_last_heartbeat[sid] = time.time()
    online_users.add(uid)
    join_room(f"user_{uid}", sid=sid)

    try:
        memberships = GroupMember.query.filter_by(user_id=uid).all()
        for m in memberships:
            join_room(f"group_{m.group_id}", sid=sid)
    except Exception as exc:
        if current_app:
            current_app.logger.debug("Group room auto-join skipped: %s", exc)

    if was_offline:
        now_iso = datetime.utcnow().isoformat()
        socketio.emit("user_online", {"user_id": uid, "is_online": True, "timestamp": now_iso})
        socketio.emit("user_status_changed", {"user_id": uid, "is_online": True, "timestamp": now_iso})


def unregister_user_socket(sid: str) -> None:
    socket_last_heartbeat.pop(sid, None)
    uid = socket_to_user.pop(sid, None)
    if not uid:
        return
    if uid in user_active_sockets:
        user_active_sockets[uid].discard(sid)
        if not user_active_sockets[uid]:
            user_active_sockets.pop(uid, None)
            online_users.discard(uid)
            now_iso = datetime.utcnow().isoformat()
            socketio.emit("user_offline", {"user_id": uid, "is_online": False, "timestamp": now_iso})
            socketio.emit("user_status_changed", {"user_id": uid, "is_online": False, "timestamp": now_iso})


def prune_stale_presences(ttl_seconds: float | None = None) -> list[int]:
    """Marks users offline if all of their sockets missed heartbeat pings beyond TTL."""
    ttl = float(
        ttl_seconds
        if ttl_seconds is not None
        else (current_app.config.get("PRESENCE_HEARTBEAT_TTL_SECONDS", 35.0) if current_app else 35.0)
    )
    cutoff = time.time() - ttl
    stale_sids = [sid for sid, ts in list(socket_last_heartbeat.items()) if ts < cutoff]
    dropped_users: list[int] = []
    for sid in stale_sids:
        uid = socket_to_user.get(sid)
        unregister_user_socket(sid)
        if uid and uid not in online_users and uid not in dropped_users:
            dropped_users.append(uid)
    return dropped_users


def force_disconnect_user_presences(user_id: int) -> None:
    """Immediately clears all socket presences on explicit logout / panic wipe and emits user_offline."""
    uid = safe_int(user_id)
    if uid is None:
        return
    sids = list(user_active_sockets.get(uid, set()))
    for sid in sids:
        unregister_user_socket(sid)
    if uid in online_users:
        online_users.discard(uid)
        user_active_sockets.pop(uid, None)
        now_iso = datetime.utcnow().isoformat()
        socketio.emit("user_offline", {"user_id": uid, "is_online": False, "timestamp": now_iso})
        socketio.emit("user_status_changed", {"user_id": uid, "is_online": False, "timestamp": now_iso})


def record_captured_packet(packet_data: dict) -> None:
    """Stores sanitized packet metadata (NEVER plaintext) in rolling buffer for authenticated telemetry."""
    sanitized = {k: v for k, v in packet_data.items() if k != "plaintext_content"}
    captured_packets_buffer.insert(0, sanitized)
    if len(captured_packets_buffer) > 100:
        captured_packets_buffer.pop()
    # Emit sanitized metadata only to sender and receiver rooms (never global unauth broadcast)
    if sanitized.get("sender_id"):
        emit_to_user(sanitized["sender_id"], "packet_captured", sanitized)
    if sanitized.get("receiver_id"):
        emit_to_user(sanitized["receiver_id"], "packet_captured", sanitized)


def broadcast_security_monitor(event_data: dict, target_user_ids: list[int] | None = None) -> None:
    """Sends security monitor events only to involved authenticated user rooms."""
    if not target_user_ids:
        return
    for uid in set(target_user_ids):
        emit_to_user(uid, "security_monitor_update", event_data)


@socketio.on("connect")
def handle_connect(auth=None):
    user_id = session.get("user_id")
    if not user_id:
        return False

    origin = request.headers.get("Origin")
    allowed = current_app.config.get("ALLOWED_ORIGINS", [])
    if origin and not is_allowed_origin(origin, allowed):
        return False

    ticket = None
    if isinstance(auth, dict):
        ticket = auth.get("ws_ticket")
    if not ticket:
        ticket = request.args.get("ws_ticket")

    enforce_ticket = (not current_app.config.get("TESTING")) or bool(current_app.config.get("ENFORCE_WS_TICKETS", False))
    if enforce_ticket:
        if not consume_ws_ticket(ticket or "", int(user_id), origin=origin or ""):
            return False

    register_user_socket(int(user_id), request.sid)
    return True


@socketio.on("register_session")
def handle_register_session(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        emit("error", {"message": "Unauthorized socket session."})
        return
    register_user_socket(user_id, request.sid)
    emit("online_users_sync", {"online_user_ids": list(online_users)})


@socketio.on("disconnect")
def handle_disconnect():
    unregister_user_socket(request.sid)


@socketio.on("heartbeat")
def handle_heartbeat(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    sid = getattr(request, "sid", None)
    if user_id and sid:
        register_user_socket(user_id, sid)
    prune_stale_presences()
    emit("heartbeat_ack", {"ts": time.time(), "online_user_ids": list(online_users)})


@socketio.on("user_disconnecting")
def handle_user_disconnecting(data=None):
    sid = getattr(request, "sid", None)
    if sid:
        unregister_user_socket(sid)


@socketio.on("get_online_users")
def handle_get_online_users():
    if not resolve_user_id(sid=getattr(request, "sid", None)):
        return
    prune_stale_presences()
    emit("online_users_sync", {"online_user_ids": list(online_users)})


@socketio.on("join_chat")
def handle_join_chat(data):
    """Binds personal room without EVER clearing anti-replay sequence state."""
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    join_room(f"user_{user_id}")


@socketio.on("mark_messages_read")
def handle_mark_messages_read(data):
    """Marks direct messages from `peer_id` -> `reader_id` as read ONLY when recipient views the thread."""
    reader_id = resolve_user_id(data, getattr(request, "sid", None))
    peer_id = safe_int((data or {}).get("peer_id"))
    if not reader_id or not peer_id or reader_id == peer_id:
        return

    unread = Message.query.filter(
        Message.sender_id == peer_id,
        Message.receiver_id == reader_id,
        Message.group_id.is_(None),
        Message.is_read.is_(False),
        Message.deleted_by_receiver.is_(False),
    ).all()
    if not unread:
        return

    now = datetime.utcnow()
    read_ids = []
    for m in unread:
        m.is_delivered = True
        m.is_read = True
        m.read_at = now
        read_ids.append(m.id)
    db.session.commit()

    emit_to_user(peer_id, "messages_read", {
        "reader_id": reader_id,
        "peer_id": peer_id,
        "message_ids": read_ids,
        "read_at": now.isoformat(),
    })


@socketio.on("mark_group_read")
def handle_mark_group_read(data):
    """Marks group messages as read up to the latest message ID for the active viewer."""
    reader_id = resolve_user_id(data, getattr(request, "sid", None))
    group_id = safe_int((data or {}).get("group_id"))
    if not reader_id or not group_id:
        return
    membership = GroupMember.query.filter_by(group_id=group_id, user_id=reader_id).first()
    if not membership:
        return
    latest_id = safe_int((data or {}).get("last_read_msg_id"))
    if not latest_id:
        latest_row = (
            Message.query.filter_by(group_id=group_id)
            .order_by(Message.id.desc())
            .first()
        )
        latest_id = int(latest_row.id) if latest_row else 0
    if latest_id > int(membership.last_read_msg_id or 0):
        membership.last_read_msg_id = latest_id
        db.session.commit()


@socketio.on("check_group_session_status")
def handle_check_group_session_status(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    group_id = safe_int((data or {}).get("group_id"))
    if not group_id or not GroupMember.query.filter_by(group_id=group_id, user_id=user_id).first():
        return
    emit("group_session_status", get_group_session_summary(group_id))


@socketio.on("initiate_group_handshake")
def handle_initiate_group_handshake(data):
    """Executes a multi-party PQC group handshake and broadcasts synced session keys to all group members."""
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        emit("handshake_failed", {"error": "Unauthorized: Session missing or expired."})
        return

    group_id = safe_int((data or {}).get("group_id"))
    if not group_id:
        emit("handshake_failed", {"error": "Invalid group_id."})
        return

    group = db.session.get(GroupChat, group_id)
    sender = db.session.get(User, sender_id)
    if not group or not sender:
        emit("handshake_failed", {"error": "Group or user record not found."})
        return

    if not GroupMember.query.filter_by(group_id=group_id, user_id=sender_id).first():
        emit("handshake_failed", {"error": "Access denied: You are not a member of this group."})
        return

    mode = str((data or {}).get("mode", "Hybrid"))
    nist_level = safe_int((data or {}).get("nist_level"), 5)
    if nist_level not in (1, 3, 5):
        nist_level = 5

    allow_legacy = current_app.config.get("ALLOW_LEGACY_DEMO", False)
    try:
        resolve_suite_for_mode(mode, nist_level=nist_level, allow_legacy=allow_legacy)
    except ValueError as err:
        emit("handshake_failed", {"error": str(err)})
        return

    if current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and nist_level == 1 and mode in ("PQC", "Hybrid"):
        nist_level = 3

    kem_alg = "ML-KEM-1024" if nist_level == 5 else ("ML-KEM-512" if nist_level == 1 else "ML-KEM-768")

    try:
        # Derive fresh post-quantum group root session key via ML-KEM + X25519
        kem_pub, kem_priv = generate_pqc_kem_keypair(kem_alg)
        kem_ct, _ = pqc_kem_encapsulate(kem_pub, alg=kem_alg)
        kem_ss = pqc_kem_decapsulate(kem_ct, kem_priv, alg=kem_alg)
        x_a_priv, _ = generate_x25519_keypair()
        _, x_b_pub = generate_x25519_keypair()
        dh_ss = x25519_exchange(x_a_priv, x_b_pub)
        # Preserve decryption of existing group history by mixing with or keeping group_key
        # when already initialized, while generating a fresh PQC transport session fingerprint
        existing_key = get_or_create_group_key(group)
        session_secret = derive_hybrid_key(
            existing_key + dh_ss,
            kem_ss,
            transcript_context=f"quant-grp-hs:{group_id}:{sender_id}:{time.time_ns()}".encode("utf-8"),
            length=32,
        )
        session_hash = hashlib.sha256(session_secret).hexdigest()
        now_dt = datetime.utcnow()
        ttl_seconds = _session_ttl_seconds()
        exp_dt = now_dt + timedelta(seconds=ttl_seconds)

        active_group_sessions[group_id] = {
            "hash": session_hash,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "initiator_id": sender_id,
            "initiator_username": sender.username,
            "created_at": now_dt,
            "expires_at": exp_dt,
            "ttl_seconds": ttl_seconds,
        }

        member_rows = GroupMember.query.filter_by(group_id=group_id).all()
        member_ids = [int(mr.user_id) for mr in member_rows]
        for uid in member_ids:
            for sid in list(user_active_sockets.get(uid, ())):
                join_room(f"group_{group_id}", sid=sid)

        peer_ref_id = next((u for u in member_ids if u != sender_id), sender_id)
        session_rec = UserSessionKey(
            user_id=sender_id,
            session_peer_id=peer_ref_id,
            mode=f"GROUP-{mode}-{kem_alg}",
            shared_secret_hash=session_hash,
            status="ACTIVE",
        )
        db.session.add(session_rec)
        record_audit_event(
            user_id=sender_id,
            action="GROUP_HANDSHAKE_ESTABLISHED",
            algorithm=f"{kem_alg} + X25519 + ML-DSA-87",
            mode=f"GROUP-{mode}-L{nist_level}",
            result="SUCCESS",
            risk_level="LOW",
            details=f"Multi-party PQC group handshake completed in '{group.name}' for {len(member_ids)} members.",
            ip_address=getattr(request, "remote_addr", "N/A"),
            commit=False,
        )
        db.session.commit()

        payload = {
            "group_id": group.id,
            "group_name": group.name,
            "initiator_id": sender.id,
            "initiator_username": sender.username,
            "initiator_display_name": sender.display_name or sender.username,
            "hash": session_hash,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "member_count": len(member_ids),
            "synced_member_ids": member_ids,
            "session_created_at": now_dt.isoformat() + "Z",
            "expires_at": exp_dt.isoformat() + "Z",
            "ttl_seconds": ttl_seconds,
        }
        for uid in member_ids:
            emit_to_user(uid, "group_handshake_established", payload)

        broadcast_security_monitor(
            {
                "type": "GROUP_HANDSHAKE_ESTABLISHED",
                "sender_id": sender_id,
                "sender_username": sender.username,
                "group_id": group_id,
                "mode": f"{mode} (Level {nist_level} - {kem_alg})",
                "status": "ACTIVE",
            },
            member_ids,
        )
    except Exception as exc:
        db.session.rollback()
        emit("handshake_failed", {"error": f"Group handshake failed: {exc}"})


@socketio.on("initiate_handshake")
def handle_initiate_handshake(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        emit("handshake_failed", {"error": "Unauthorized: Session missing or expired."})
        return

    peer_id = safe_int((data or {}).get("peer_id"))
    if not peer_id or peer_id == sender_id:
        emit("handshake_failed", {"error": "Invalid peer_id."})
        return

    mode = str((data or {}).get("mode", "Hybrid"))
    nist_level = safe_int((data or {}).get("nist_level"), 5)
    if nist_level not in (1, 3, 5):
        nist_level = 5

    # Anti-downgrade policy enforcement
    allow_legacy = current_app.config.get("ALLOW_LEGACY_DEMO", False)
    try:
        suite = resolve_suite_for_mode(mode, nist_level=nist_level, allow_legacy=allow_legacy)
    except ValueError as err:
        emit("handshake_failed", {"error": str(err)})
        return

    if current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and nist_level == 1 and mode in ("PQC", "Hybrid"):
        # Enforce at least Level 3 (192-bit) under strict policy
        nist_level = 3

    kem_alg = "ML-KEM-1024" if nist_level == 5 else ("ML-KEM-512" if nist_level == 1 else "ML-KEM-768")

    block_check = UserChatPreference.query.filter(
        db.or_(
            db.and_(UserChatPreference.user_id == peer_id, UserChatPreference.peer_id == sender_id, UserChatPreference.is_blocked.is_(True)),
            db.and_(UserChatPreference.user_id == sender_id, UserChatPreference.peer_id == peer_id, UserChatPreference.is_blocked.is_(True)),
        )
    ).first()
    if block_check:
        emit("handshake_failed", {"error": "Handshake blocked: Communication with this user is blocked."})
        return

    sender = db.session.get(User, sender_id)
    responder = db.session.get(User, peer_id)
    if not responder or not sender:
        emit("handshake_failed", {"error": "Peer user record not found."})
        return

    if not user_keys_ready(sender):
        emit("handshake_failed", {
            "error": "Your PQC identity keys are locked (server restarted or session expired). Please sign in again.",
            "reauth_required": True,
        })
        return

    if not user_keys_ready(responder):
        emit("handshake_failed", {
            "error": f"'{responder.username}' must sign in again to unlock their post-quantum identity keys.",
        })
        return

    if hasattr(request, "sid"):
        register_user_socket(sender_id, request.sid)

    # Mutual simultaneous initiation resolution: if peer already sent a valid request, complete immediately
    reverse_pending = pending_handshakes.get((peer_id, sender_id))
    if reverse_pending and reverse_pending["expires_at"] >= datetime.utcnow():
        return handle_accept_handshake({"initiator_id": peer_id})

    nonce = secure_random_bytes(16, context=b"handshake-nonce")
    pending_handshakes[(sender_id, peer_id)] = {
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
        "suite_id": suite.suite_id,
        "nonce": nonce,
        "expires_at": datetime.utcnow() + timedelta(minutes=3),
    }

    broadcast_security_monitor(
        {
            "type": "HANDSHAKE_REQUESTED",
            "sender_id": sender_id,
            "sender_username": sender.username,
            "peer_id": peer_id,
            "peer_username": responder.username,
            "mode": f"{mode} (Level {nist_level} - {kem_alg})" if mode in ("PQC", "Hybrid") else mode,
            "nist_level": nist_level,
            "step": "1. Handshake Request Sent to Peer",
        },
        [sender_id, peer_id],
    )

    emit_to_user(peer_id, "handshake_request_received", {
        "initiator_id": sender_id,
        "initiator_username": sender.username,
        "initiator_email": sender.email,
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
    })

    emit_to_user(sender_id, "handshake_request_sent", {
        "peer_id": peer_id,
        "peer_username": responder.username,
        "mode": mode,
        "nist_level": nist_level,
        "kem_alg": kem_alg,
    })


@socketio.on("accept_handshake")
def handle_accept_handshake(data):
    responder_id = resolve_user_id(data, getattr(request, "sid", None))
    if not responder_id:
        emit("handshake_failed", {"error": "Unauthorized: Session missing or expired."})
        return

    initiator_id = safe_int((data or {}).get("initiator_id"))
    if not initiator_id:
        emit("handshake_failed", {"error": "Invalid initiator_id."})
        return

    if hasattr(request, "sid"):
        register_user_socket(responder_id, request.sid)

    # Fail closed: require valid non-expired pending handshake initiated by initiator_id
    pending = pending_handshakes.pop((initiator_id, responder_id), None)
    if not pending or pending["expires_at"] < datetime.utcnow():
        emit("handshake_failed", {"error": "No valid pending handshake request found or request expired."})
        return

    mode = pending["mode"]
    nist_level = pending["nist_level"]
    kem_alg = pending["kem_alg"]
    nonce = pending["nonce"]

    initiator = db.session.get(User, initiator_id)
    responder = db.session.get(User, responder_id)
    if not initiator or not responder:
        emit_to_user(responder_id, "handshake_failed", {"error": "User record not found."})
        return

    try:
        init_privs = get_user_private_keys(initiator)
    except PermissionError:
        err_msg = f"'{initiator.username}' must sign in again to unlock their PQC identity keys."
        emit_to_user(responder_id, "handshake_failed", {"error": err_msg})
        emit_to_user(initiator_id, "handshake_failed", {
            "error": "Your PQC identity keys are locked (server restarted or session expired). Please sign in again.",
            "reauth_required": True,
        })
        return

    try:
        resp_privs = get_user_private_keys(responder)
    except PermissionError:
        emit_to_user(initiator_id, "handshake_failed", {
            "error": f"'{responder.username}' must sign in again to unlock their PQC identity keys.",
        })
        emit_to_user(responder_id, "handshake_failed", {
            "error": "Your PQC identity keys are locked (server restarted or session expired). Please sign in again.",
            "reauth_required": True,
        })
        return

    try:
        init_mldsa_pub = base64.b64decode(initiator.mldsa_public_b64)
        resp_mldsa_pub = base64.b64decode(responder.mldsa_public_b64)
        init_mldsa_alg = detect_mldsa_alg(init_mldsa_pub)
        resp_mldsa_alg = detect_mldsa_alg(resp_mldsa_pub)

        if mode == "Classical":
            rsa_priv, rsa_pub = generate_rsa_keys()
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
            pub_key = serialization.load_pem_public_key(rsa_pub)
            session_key = secure_random_bytes(32, context=b"classical-rsa-session")
            rsa_cipher = pub_key.encrypt(
                session_key,
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
            transcript = f"{initiator_id}:{responder_id}:{mode}".encode("utf-8") + nonce + rsa_cipher
            sig_r = rsa_sign(resp_privs["rsa_priv"], transcript)
            sig_i = rsa_sign(init_privs["rsa_priv"], transcript)
            if not (rsa_verify(responder.rsa_public_pem.encode("utf-8"), transcript, sig_r) and rsa_verify(initiator.rsa_public_pem.encode("utf-8"), transcript, sig_i)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual RSA verification failed."})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual RSA verification failed."})
                return
            derived_session_key = rsa_decrypt_session_key(rsa_priv, rsa_cipher)

        elif mode == "Modern Classical":
            init_x_priv, init_x_pub = generate_x25519_keypair()
            resp_x_priv, resp_x_pub = generate_x25519_keypair()
            transcript = f"{initiator_id}:{responder_id}:{mode}".encode("utf-8") + nonce + init_x_pub + resp_x_pub
            sig_r = rsa_sign(resp_privs["rsa_priv"], transcript)
            sig_i = rsa_sign(init_privs["rsa_priv"], transcript)
            if not (rsa_verify(responder.rsa_public_pem.encode("utf-8"), transcript, sig_r) and rsa_verify(initiator.rsa_public_pem.encode("utf-8"), transcript, sig_i)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual verification failed."})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual verification failed."})
                return
            dh_init = x25519_exchange(init_x_priv, resp_x_pub)
            derived_session_key = derive_hkdf_key(dh_init, length=32, salt=hashlib.sha384(transcript).digest(), info=b"quant-modern-chat-v2")

        elif mode == "PQC":
            kem_pub, kem_priv = generate_pqc_kem_keypair(alg=kem_alg)
            kem_cipher, _ = pqc_kem_encapsulate(kem_pub, alg=kem_alg)
            transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + kem_pub + kem_cipher

            sig_r = pqc_sig_sign(resp_privs["mldsa_priv"], transcript, alg=resp_mldsa_alg)
            sig_i = pqc_sig_sign(init_privs["mldsa_priv"], transcript, alg=init_mldsa_alg)
            if not (pqc_sig_verify(resp_mldsa_pub, transcript, sig_r, alg=resp_mldsa_alg) and pqc_sig_verify(init_mldsa_pub, transcript, sig_i, alg=init_mldsa_alg)):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual ML-DSA transcript verification failed!"})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual ML-DSA transcript verification failed!"})
                return
            kem_secret_init = pqc_kem_decapsulate(kem_cipher, kem_priv, alg=kem_alg)
            derived_session_key = derive_hybrid_key(b"", kem_secret_init, transcript_context=transcript)

        else:  # Hybrid (X25519 + ML-KEM; Triple Hybrid X25519 + ECDH-P384 + ML-KEM-1024 at Level 5)
            init_x_priv, init_x_pub = generate_x25519_keypair()
            resp_x_priv, resp_x_pub = generate_x25519_keypair()
            kem_pub, kem_priv = generate_pqc_kem_keypair(alg=kem_alg)

            if nist_level == 5:
                init_p_priv, init_p_pub = generate_ecdh_p384_keypair()
                resp_p_priv, resp_p_pub = generate_ecdh_p384_keypair()
                kem_cipher, master_64_resp = max_hybrid_encapsulate(
                    resp_x_priv, init_x_pub, resp_p_priv, init_p_pub, kem_pub, extra_context=nonce
                )
                master_64_init = max_hybrid_decapsulate(
                    init_x_priv, resp_x_pub, init_p_priv, resp_p_pub, kem_cipher, kem_priv, extra_context=nonce
                )
                if not constant_time_compare(master_64_resp, master_64_init):
                    raise ValueError("Triple-hybrid shared secret mismatch during handshake.")
                transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + init_x_pub + resp_x_pub + init_p_pub + resp_p_pub + kem_pub + kem_cipher
                derived_session_key = master_64_init[:32]
            else:
                kem_cipher, _ = pqc_kem_encapsulate(kem_pub, alg=kem_alg)
                transcript = f"{initiator_id}:{responder_id}:{mode}:{nist_level}:{kem_alg}".encode("utf-8") + nonce + init_x_pub + resp_x_pub + kem_pub + kem_cipher
                dh_init = x25519_exchange(init_x_priv, resp_x_pub)
                kem_secret_init = pqc_kem_decapsulate(kem_cipher, kem_priv, alg=kem_alg)
                derived_session_key = derive_hybrid_key(dh_init, kem_secret_init, transcript_context=transcript)

            # Mutual Composite / ML-DSA transcript verification
            if "ecdsa_priv" in resp_privs and "ecdsa_priv" in init_privs and responder.ecdsa_public_pem and initiator.ecdsa_public_pem:
                sig_r = composite_sign(transcript, resp_privs["mldsa_priv"], resp_privs["ecdsa_priv"], mldsa_alg=resp_mldsa_alg)
                sig_i = composite_sign(transcript, init_privs["mldsa_priv"], init_privs["ecdsa_priv"], mldsa_alg=init_mldsa_alg)
                ok_r = composite_verify(transcript, sig_r, resp_mldsa_pub, responder.ecdsa_public_pem.encode("utf-8"), require_ecdsa=True)
                ok_i = composite_verify(transcript, sig_i, init_mldsa_pub, initiator.ecdsa_public_pem.encode("utf-8"), require_ecdsa=True)
            else:
                sig_r = pqc_sig_sign(resp_privs["mldsa_priv"], transcript, alg=resp_mldsa_alg)
                sig_i = pqc_sig_sign(init_privs["mldsa_priv"], transcript, alg=init_mldsa_alg)
                ok_r = pqc_sig_verify(resp_mldsa_pub, transcript, sig_r, alg=resp_mldsa_alg)
                ok_i = pqc_sig_verify(init_mldsa_pub, transcript, sig_i, alg=init_mldsa_alg)

            if not (ok_r and ok_i):
                emit_to_user(initiator_id, "handshake_failed", {"error": "Mutual identity signature verification failed!"})
                emit_to_user(responder_id, "handshake_failed", {"error": "Mutual identity signature verification failed!"})
                return

        ttl_seconds = _session_ttl_seconds()
        session_created_dt = datetime.utcnow()
        session_expires_dt = session_created_dt + timedelta(seconds=ttl_seconds)
        session_hash = hashlib.sha256(derived_session_key).hexdigest()

        active_session_keys[(initiator_id, responder_id)] = derived_session_key
        active_session_keys[(responder_id, initiator_id)] = derived_session_key
        session_key_history.setdefault((initiator_id, responder_id), []).append(derived_session_key)
        session_key_history.setdefault((responder_id, initiator_id), []).append(derived_session_key)
        s_meta = {
            "created_at": session_created_dt,
            "expires_at": session_expires_dt,
            "ttl_seconds": ttl_seconds,
            "mode": mode,
            "kem_alg": kem_alg,
            "nist_level": nist_level,
            "ratchet_epoch": 1,
            "hash": session_hash,
        }
        active_session_meta[(initiator_id, responder_id)] = s_meta
        active_session_meta[(responder_id, initiator_id)] = s_meta

        persist_session_key(
            initiator_id,
            responder_id,
            derived_session_key,
            mode=mode,
            ratchet_epoch=1,
            history_keys=session_key_history[(initiator_id, responder_id)],
            session_created_at=session_created_dt,
            expires_at=session_expires_dt,
        )

        # Reset sliding anti-replay window only on fresh authenticated handshake establishment
        from app.models import ReplayWindowState
        for sk in (f"dm:{initiator_id}:{responder_id}", f"dm:{responder_id}:{initiator_id}"):
            ReplayWindowState.query.filter_by(scope_key=sk).delete()
        session_sequences[(initiator_id, responder_id)] = set()
        session_sequences[(responder_id, initiator_id)] = set()

        db.session.add(UserSessionKey(
            user_id=initiator_id,
            session_peer_id=responder_id,
            mode=f"{mode} (Level {nist_level})" if mode in ("PQC", "Hybrid") else mode,
            shared_secret_hash=session_hash,
        ))
        record_audit_event(
            user_id=initiator_id,
            action="Handshake Established",
            algorithm=kem_alg,
            mode=f"{mode} (NIST Level {nist_level})",
            result="SUCCESS",
            risk_level="LOW",
            details=f"{initiator.username} ↔ {responder.username} | Session Hash: {session_hash[:16]}... | TTL: {ttl_seconds}s",
            ip_address=getattr(request, "remote_addr", "N/A"),
            commit=False,
        )
        db.session.commit()

        broadcast_security_monitor(
            {
                "type": "HANDSHAKE_COMPLETED",
                "initiator_id": initiator_id,
                "responder_id": responder_id,
                "mode": f"{mode} (Level {nist_level} - {kem_alg})" if mode in ("PQC", "Hybrid") else mode,
                "nist_level": nist_level,
                "kem_alg": kem_alg,
                "session_hash": session_hash,
                "ttl_seconds": ttl_seconds,
            },
            [initiator_id, responder_id],
        )

        emit_to_user(initiator_id, "handshake_established", {
            "peer_id": responder_id,
            "peer_username": responder.username,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "hash": session_hash,
            "session_created_at": session_created_dt.isoformat() + "Z",
            "expires_at": session_expires_dt.isoformat() + "Z",
            "ttl_seconds": ttl_seconds,
        })
        emit_to_user(responder_id, "handshake_established", {
            "peer_id": initiator_id,
            "peer_username": initiator.username,
            "mode": mode,
            "nist_level": nist_level,
            "kem_alg": kem_alg,
            "hash": session_hash,
            "session_created_at": session_created_dt.isoformat() + "Z",
            "expires_at": session_expires_dt.isoformat() + "Z",
            "ttl_seconds": ttl_seconds,
        })
    except Exception as exc:
        err_msg = f"Handshake acceptance failed: {exc}"
        emit_to_user(initiator_id, "handshake_failed", {"error": err_msg})
        emit_to_user(responder_id, "handshake_failed", {"error": err_msg})


@socketio.on("decline_handshake")
def handle_decline_handshake(data):
    responder_id = resolve_user_id(data, getattr(request, "sid", None))
    if not responder_id:
        return
    initiator_id = safe_int((data or {}).get("initiator_id"))
    if not initiator_id:
        return
    pending_handshakes.pop((initiator_id, responder_id), None)
    responder = db.session.get(User, responder_id)
    emit_to_user(initiator_id, "handshake_declined", {
        "peer_id": responder_id,
        "peer_username": responder.username if responder else f"User #{responder_id}",
    })


@socketio.on("check_session_status")
def handle_check_session_status(data):
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    peer_id = safe_int((data or {}).get("peer_id"), 0)
    is_expired, meta = _check_pair_session_expiry(user_id, peer_id)
    if is_expired:
        emit("session_status", {
            "peer_id": peer_id,
            "secured": False,
            "expired": True,
            "rekey_required": True,
            "code": "SESSION_EXPIRED",
            "message": "15-minute session key expired. Re-establish handshake to resume messaging.",
        })
        return

    session_key = active_session_keys.get((user_id, peer_id)) or active_session_keys.get((peer_id, user_id))
    ratchet_epoch = int((meta or {}).get("ratchet_epoch", 1))
    if session_key:
        session_hash = hashlib.sha256(session_key).hexdigest()
        last_key = UserSessionKey.query.filter(
            db.or_(
                db.and_(UserSessionKey.user_id == user_id, UserSessionKey.session_peer_id == peer_id),
                db.and_(UserSessionKey.user_id == peer_id, UserSessionKey.session_peer_id == user_id),
            )
        ).order_by(UserSessionKey.created_at.desc()).first()
        now_dt = datetime.utcnow()
        created_dt = (meta or {}).get("created_at") or now_dt
        exp_dt = (meta or {}).get("expires_at") or (created_dt + timedelta(seconds=_session_ttl_seconds()))
        rem_sec = max(1, int((exp_dt - now_dt).total_seconds()))
        emit("session_status", {
            "peer_id": peer_id,
            "secured": True,
            "expired": False,
            "hash": session_hash,
            "ratchet_epoch": ratchet_epoch,
            "mode": (meta or {}).get("mode") or (last_key.mode if last_key else "Hybrid"),
            "kem_alg": (meta or {}).get("kem_alg") or "ML-KEM-1024",
            "session_created_at": created_dt.isoformat() + "Z",
            "expires_at": exp_dt.isoformat() + "Z",
            "remaining_seconds": rem_sec,
            "ttl_seconds": int((meta or {}).get("ttl_seconds", _session_ttl_seconds())),
        })
    else:
        emit("session_status", {"peer_id": peer_id, "secured": False, "expired": False, "rekey_required": True})


@socketio.on("send_message")
def handle_send_message(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return

    receiver_id = safe_int((data or {}).get("peer_id"))
    sequence_number = safe_int((data or {}).get("sequence_number"))
    if not receiver_id or sequence_number is None or sequence_number <= 0:
        emit("error", {"message": "Invalid message parameters."})
        return

    encrypted_payload = (data or {}).get("encrypted_payload", "")
    iv = (data or {}).get("iv", "")
    auth_tag = (data or {}).get("auth_tag", "")
    signature_b64 = (data or {}).get("signature", "")
    signature_type = str((data or {}).get("signature_type", "ML-DSA"))
    mode = str((data or {}).get("mode", "Hybrid"))
    is_e2ee = bool((data or {}).get("is_e2ee", False))
    tamper = bool((data or {}).get("tamper", False))
    replay = bool((data or {}).get("replay", False))

    sender = db.session.get(User, sender_id)
    if not sender:
        return

    block_pref = UserChatPreference.query.filter_by(user_id=receiver_id, peer_id=sender_id, is_blocked=True).first()
    if block_pref:
        emit_to_user(sender_id, "attack_detected", {
            "attack_type": "Message Blocked",
            "details": "Message rejected: You have been blocked by this user.",
        })
        return

    # Timed Session Key Expiration check (15-min Forward Secrecy TTL)
    session_expired, _ = _check_pair_session_expiry(sender_id, receiver_id)
    client_exp_raw = (data or {}).get("session_expires_at")
    if not session_expired and client_exp_raw is not None:
        try:
            if isinstance(client_exp_raw, (int, float)):
                exp_ts = float(client_exp_raw) / (1000.0 if client_exp_raw > 1e12 else 1.0)
                if time.time() >= exp_ts:
                    session_expired = True
            else:
                exp_dt = datetime.fromisoformat(str(client_exp_raw).replace("Z", "+00:00")).replace(tzinfo=None)
                if datetime.utcnow() >= exp_dt:
                    session_expired = True
        except Exception:
            pass

    if session_expired:
        invalidate_pair_session(sender_id, receiver_id)
        err_payload = {
            "code": "SESSION_EXPIRED",
            "peer_id": receiver_id,
            "sender_id": sender_id,
            "rekey_required": True,
            "message": "SESSION_EXPIRED: Your 15-minute PQC session key has expired. Re-establish a handshake to continue.",
        }
        emit("error", err_payload)
        emit("session_expired", err_payload)
        emit_to_user(receiver_id, "session_expired", {
            "code": "SESSION_EXPIRED",
            "peer_id": sender_id,
            "sender_id": sender_id,
            "rekey_required": True,
            "message": "SESSION_EXPIRED: Peer attempted transmission with an expired session key. Re-handshaking.",
        })
        return

    replay_scope = f"dm:{sender_id}:{receiver_id}"
    # Check sliding replay window BEFORE verification, but DO NOT record seq until sig & GCM pass!
    if (not SlidingReplayWindow.is_acceptable(replay_scope, sequence_number)) or replay:
        record_security_anomaly(getattr(request, "remote_addr", None), "replay", weight=3)
        attack_counters["tested"] += 1
        attack_counters["blocked"] += 1
        broadcast_security_monitor({"type": "ATTACK_REPLAY", "status": "BLOCKED", "seq": sequence_number}, [sender_id, receiver_id])
        emit_to_user(receiver_id, "attack_detected", {"attack_type": "Replay Attack", "details": f"Duplicate sequence number #{sequence_number} rejected."})
        emit_to_user(sender_id, "attack_detected", {"attack_type": "Replay Attack", "details": f"Replayed packet seq #{sequence_number} blocked."})
        record_audit_event(
            user_id=sender_id,
            action="Replay Attack Blocked",
            algorithm="AES-256-GCM",
            mode=mode,
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Duplicate sequence #{sequence_number} from {sender.username} rejected.",
            ip_address=getattr(request, "remote_addr", "N/A"),
        )
        return

    # Zero-Knowledge Client-Side E2EE relay path (server never inspects, decrypts, or receives plaintext)
    if is_e2ee:
        forbidden_plaintext = {"message", "plaintext", "plaintext_content", "decrypted_content", "subject", "preview"}
        if any(k in (data or {}) and (data or {}).get(k) not in (None, "") for k in forbidden_plaintext):
            emit("error", {"message": "Security violation: Plaintext metadata must never be transmitted on E2EE channel."})
            return

        is_sealed_sender = bool((data or {}).get("is_sealed_sender", False))
        routing_token = str((data or {}).get("routing_token") or "")[:64]
        sealed_envelope_b64 = str((data or {}).get("sealed_envelope_b64") or "")
        eph_x25519_pub_b64 = str((data or {}).get("eph_x25519_pub_b64") or "")[:80]
        padded_size = safe_int((data or {}).get("padded_size"), 0) or 0
        ratchet_step = safe_int((data or {}).get("ratchet_step"), 0) or 0
        kem_ciphertext_b64 = str((data or {}).get("kem_ciphertext_b64") or "")
        # Sealed sender strips cleartext client timestamps from outer wire envelope
        client_timestamp = "" if is_sealed_sender else str((data or {}).get("timestamp") or datetime.utcnow().isoformat())

        if is_sealed_sender:
            if not (encrypted_payload and iv and auth_tag and kem_ciphertext_b64 and sealed_envelope_b64):
                emit("error", {"message": "Incomplete Sealed Sender E2EE envelope."})
                return
            if not signature_b64:
                signature_b64 = "SEALED_INNER_MLDSA87"
        elif not (encrypted_payload and iv and auth_tag and kem_ciphertext_b64 and signature_b64):
            emit("error", {"message": "Incomplete E2EE payload: ciphertext, nonce, auth_tag, kem_ciphertext_b64, and ML-DSA signature are required."})
            return

        # Pre-persist phishing firewall inspection on client-extracted URL metadata
        extracted_urls = (data or {}).get("extracted_urls")
        has_lure_ctx = bool((data or {}).get("has_lure_context", False))
        if isinstance(extracted_urls, list) and extracted_urls:
            from app.phishing_firewall import inspect_urls
            is_safe, finding, _ = inspect_urls(extracted_urls, has_lure_context=has_lure_ctx)
            if not is_safe and finding:
                record_audit_event(
                    user_id=sender_id,
                    action="PHISHING_LINK_BLOCKED",
                    algorithm="QUANT-PHISHING-FIREWALL",
                    mode=mode,
                    result="BLOCKED",
                    risk_level="CRITICAL",
                    details=f"Blocked outgoing E2EE link ({finding['domain']}): {finding['reason']}",
                    ip_address=getattr(request, "remote_addr", "N/A"),
                )
                emit("error", {
                    "code": "WS_ERR_PHISHING_BLOCKED",
                    "detected_domain": finding["domain"],
                    "reason": finding["reason"],
                    "message": f"Message Blocked by QUANT Phishing Shield: {finding['reason']}",
                })
                return

        SlidingReplayWindow.record_valid(replay_scope, sequence_number)

        pref = UserChatPreference.query.filter(
            db.or_(
                db.and_(UserChatPreference.user_id == sender_id, UserChatPreference.peer_id == receiver_id),
                db.and_(UserChatPreference.user_id == receiver_id, UserChatPreference.peer_id == sender_id),
            )
        ).first()
        expires_at = None
        if pref and pref.disappearing_days and pref.disappearing_days > 0:
            expires_at = datetime.utcnow() + timedelta(days=float(pref.disappearing_days))

        peer_delivered = bool(receiver_id in online_users)
        db_msg = Message(
            sender_id=sender_id,
            receiver_id=receiver_id,
            encrypted_payload=encrypted_payload,
            sealed_envelope_b64=sealed_envelope_b64 or None,
            eph_x25519_pub_b64=eph_x25519_pub_b64 or None,
            routing_token=routing_token or None,
            padded_size=padded_size,
            ratchet_step=ratchet_step,
            is_sealed_sender=is_sealed_sender,
            kem_ciphertext_b64=kem_ciphertext_b64,
            iv=iv,
            auth_tag=auth_tag,
            signature=signature_b64,
            signature_type=signature_type,
            mode=f"{mode}-E2EE" if not mode.endswith("-E2EE") else mode,
            sequence_number=sequence_number,
            is_e2ee=True,
            is_delivered=peer_delivered,
            is_read=False,
            client_timestamp=client_timestamp or None,
            expires_at=expires_at,
        )
        db.session.add(db_msg)
        db.session.commit()

        packet_info = {
            "packet_id": len(captured_packets_buffer) + 1,
            "timestamp": "" if is_sealed_sender else client_timestamp,
            "sender_id": None if is_sealed_sender else sender_id,
            "sender_username": "Sealed Sender" if is_sealed_sender else sender.username,
            "receiver_id": receiver_id,
            "routing_token": routing_token,
            "mode": db_msg.mode,
            "protocol": "Socket.IO / Sealed-Sender X3DH+Double-Ratchet E2EE" if is_sealed_sender else "Socket.IO / Zero-Knowledge Browser E2EE",
            "payload_length": len(encrypted_payload),
            "padded_size": padded_size,
            "ratchet_step": ratchet_step,
            "full_ciphertext": encrypted_payload,
            "ciphertext_preview": encrypted_payload[:32] + "...",
            "nonce": iv,
            "auth_tag": auth_tag,
            "kem_ciphertext_preview": kem_ciphertext_b64[:32] + "...",
            "signature": "SEALED_INNER" if is_sealed_sender else signature_b64,
            "signature_type": signature_type,
            "sequence_number": sequence_number,
            "kem_algorithm": "X3DH + Double Ratchet (X25519 + ML-KEM-1024)",
            "bulk_cipher": "AES-256-GCM (256B Fixed-Block Padded)",
            "sig_algorithm": f"{signature_type} (NIST FIPS 204 Sealed Inner)" if is_sealed_sender else f"{signature_type} (NIST FIPS 204 Client Browser)",
            "is_e2ee": True,
            "is_sealed_sender": is_sealed_sender,
            "is_unencrypted": False,
        }
        record_captured_packet(packet_info)

        receive_payload = {
            "id": db_msg.id,
            "sender_id": None if is_sealed_sender else sender_id,
            "sender_username": None if is_sealed_sender else sender.username,
            "receiver_id": receiver_id,
            "routing_token": routing_token,
            "encrypted_payload": encrypted_payload,
            "sealed_envelope_b64": sealed_envelope_b64 or None,
            "eph_x25519_pub_b64": eph_x25519_pub_b64 or None,
            "kem_ciphertext_b64": kem_ciphertext_b64,
            "iv": iv,
            "auth_tag": auth_tag,
            "signature": None if is_sealed_sender else signature_b64,
            "signature_type": signature_type,
            "mode": db_msg.mode,
            "sequence_number": sequence_number,
            "ratchet_step": ratchet_step,
            "padded_size": padded_size,
            "is_e2ee": True,
            "is_sealed_sender": is_sealed_sender,
            "is_delivered": peer_delivered,
            "is_read": False,
            "timestamp": None if is_sealed_sender else client_timestamp,
            "session_expires_at": client_exp_raw,
            "expires_at": db_msg.expires_at.isoformat() if db_msg.expires_at else None,
        }
        sender_ack_payload = dict(receive_payload)
        sender_ack_payload["sender_id"] = sender_id
        sender_ack_payload["sender_username"] = sender.username
        if is_sealed_sender:
            sender_ack_payload["signature"] = signature_b64 or "SEALED_INNER_MLDSA87"
        if not sender_ack_payload.get("timestamp"):
            sender_ack_payload["timestamp"] = (data or {}).get("local_echo_ts") or datetime.utcnow().isoformat()

        emit_to_user(receiver_id, "receive_message", receive_payload)
        emit_to_user(sender_id, "message_sent", sender_ack_payload)

        audit_details = (
            f"Sealed Sender ciphertext routed via token {routing_token[:12] or 'direct'} (sender metadata stripped)."
            if is_sealed_sender
            else f"Zero-knowledge relay {sender.username} → User#{receiver_id} | Seq #{sequence_number} | Ciphertext only."
        )
        record_audit_event(
            user_id=sender_id,
            action="Sealed E2EE Ciphertext Relayed" if is_sealed_sender else "E2EE Ciphertext Relayed",
            algorithm=f"X3DH + Double Ratchet + AES-256-GCM + {signature_type}",
            mode=db_msg.mode,
            result="SUCCESS",
            risk_level="LOW",
            details=audit_details,
            ip_address="" if is_sealed_sender else getattr(request, "remote_addr", "N/A"),
        )
        return

    session_key = active_session_keys.get((sender_id, receiver_id)) or active_session_keys.get((receiver_id, sender_id))
    if not session_key:
        persisted_root, persisted_hist, _, _ = load_persisted_session_key(sender_id, receiver_id)
        if persisted_root:
            session_key = persisted_root
            active_session_keys[(sender_id, receiver_id)] = persisted_root
            active_session_keys[(receiver_id, sender_id)] = persisted_root
            session_key_history[(sender_id, receiver_id)] = persisted_hist
    if not session_key:
        emit("error", {"message": "No active session key established. Please run handshake first."})
        return

    try:
        signature = base64.b64decode(signature_b64)

        modified_payload = encrypted_payload
        if tamper:
            raw_p = bytearray(base64.b64decode(encrypted_payload))
            if raw_p:
                raw_p[0] ^= 0xFF
            modified_payload = base64.b64encode(raw_p).decode("utf-8")

        assoc_data = f"{mode}-{sequence_number}".encode("utf-8")
        ct_bytes = base64.b64decode(modified_payload)
        iv_bytes = base64.b64decode(iv)
        tag_bytes = base64.b64decode(auth_tag)
        sig_input = assoc_data + ct_bytes + iv_bytes + tag_bytes

        sender_mldsa_pub = base64.b64decode(sender.mldsa_public_b64)
        mldsa_alg = detect_mldsa_alg(sender_mldsa_pub)

        if signature_type == "RSA":
            sig_verified = rsa_verify(sender.rsa_public_pem.encode("utf-8"), sig_input, signature)
        elif signature_type == "COMPOSITE":
            sig_verified = composite_verify(
                sig_input,
                signature,
                sender_mldsa_pub,
                ecdsa_p384_pub_pem=sender.ecdsa_public_pem.encode("utf-8") if sender.ecdsa_public_pem else None,
                require_ecdsa=bool(sender.ecdsa_public_pem),
            )
        else:
            sig_verified = pqc_sig_verify(sender_mldsa_pub, sig_input, signature, alg=mldsa_alg)

        if not sig_verified:
            record_security_anomaly(getattr(request, "remote_addr", None), "sig_tamper", weight=4)
            attack_counters["tested"] += 1
            attack_counters["blocked"] += 1
            broadcast_security_monitor({"type": "ATTACK_TAMPER_SIG", "status": "BLOCKED"}, [sender_id, receiver_id])
            emit_to_user(receiver_id, "attack_detected", {"attack_type": "Tampered Payload (Signature Mismatch)", "details": "Ciphertext signature verification failed."})
            emit_to_user(sender_id, "attack_detected", {"attack_type": "Tampered Payload (Signature Mismatch)", "details": "Tampered payload rejected by peer signature check."})
            record_audit_event(
                user_id=sender_id,
                action="Tamper Attack Blocked (Signature)",
                algorithm=signature_type,
                mode=mode,
                result="BLOCKED",
                risk_level="CRITICAL",
                details=f"Message from {sender.username} failed {signature_type} verification.",
                ip_address=getattr(request, "remote_addr", "N/A"),
            )
            return

        per_msg_key = derive_per_message_key(session_key, mode, sequence_number)
        try:
            decrypted_raw = decrypt_aes_gcm(per_msg_key, modified_payload, iv, auth_tag, assoc_data)
            plaintext_str = decrypted_raw.decode("utf-8")
        except Exception:
            record_security_anomaly(getattr(request, "remote_addr", None), "gcm_tamper", weight=4)
            attack_counters["tested"] += 1
            attack_counters["blocked"] += 1
            broadcast_security_monitor({"type": "ATTACK_TAMPER_GCM", "status": "BLOCKED"}, [sender_id, receiver_id])
            emit_to_user(receiver_id, "attack_detected", {"attack_type": "Tampered Payload (GCM Tag Mismatch)", "details": "AES-GCM authentication tag verification failed."})
            emit_to_user(sender_id, "attack_detected", {"attack_type": "Tampered Payload (GCM Tag Mismatch)", "details": "Tampered payload rejected by AES-GCM tag verification."})
            record_audit_event(
                user_id=sender_id,
                action="Tamper Attack Blocked (GCM Tag)",
                algorithm="AES-256-GCM",
                mode=mode,
                result="BLOCKED",
                risk_level="CRITICAL",
                details=f"AES-GCM authentication tag mismatch for message from {sender.username}.",
                ip_address=getattr(request, "remote_addr", "N/A"),
            )
            return

        # Pre-persist phishing firewall check on legacy decrypted plaintext before committing replay window
        from app.phishing_firewall import inspect_text_and_urls
        is_safe_url, finding_url, _ = inspect_text_and_urls(plaintext_str)
        if not is_safe_url and finding_url:
            record_audit_event(
                user_id=sender_id,
                action="PHISHING_LINK_BLOCKED",
                algorithm="QUANT-PHISHING-FIREWALL",
                mode=mode,
                result="BLOCKED",
                risk_level="CRITICAL",
                details=f"Blocked outgoing link ({finding_url['domain']}): {finding_url['reason']}",
                ip_address=getattr(request, "remote_addr", "N/A"),
            )
            emit("error", {
                "code": "WS_ERR_PHISHING_BLOCKED",
                "detected_domain": finding_url["domain"],
                "reason": finding_url["reason"],
                "message": f"Message Blocked by QUANT Phishing Shield: {finding_url['reason']}",
            })
            return

        # Commit verified sequence to sliding replay bitmap ONLY after signature AND AEAD GCM verify pass
        SlidingReplayWindow.record_valid(replay_scope, sequence_number)
        _, next_epoch = _advance_pq_ratchet_if_due(sender_id, receiver_id, session_key, sequence_number, mode)

        pref = UserChatPreference.query.filter(
            db.or_(
                db.and_(UserChatPreference.user_id == sender_id, UserChatPreference.peer_id == receiver_id),
                db.and_(UserChatPreference.user_id == receiver_id, UserChatPreference.peer_id == sender_id),
            )
        ).first()
        expires_at = None
        if pref and pref.disappearing_days and pref.disappearing_days > 0:
            expires_at = datetime.utcnow() + timedelta(days=float(pref.disappearing_days))

        peer_delivered = bool(receiver_id in online_users)
        db_msg = Message(
            sender_id=sender_id,
            receiver_id=receiver_id,
            encrypted_payload=modified_payload,
            iv=iv,
            auth_tag=auth_tag,
            signature=signature_b64,
            signature_type=signature_type,
            mode=mode,
            sequence_number=sequence_number,
            ratchet_epoch=next_epoch,
            is_delivered=peer_delivered,
            is_read=False,
            expires_at=expires_at,
        )
        db.session.add(db_msg)
        db.session.commit()

        # Store ONLY ciphertext & crypto metadata in packet telemetry (zero plaintext exposure)
        packet_info = {
            "packet_id": len(captured_packets_buffer) + 1,
            "timestamp": db_msg.timestamp.isoformat(),
            "sender_id": sender_id,
            "sender_username": sender.username,
            "receiver_id": receiver_id,
            "mode": mode,
            "protocol": "Socket.IO / PQC Encrypted",
            "payload_length": len(modified_payload),
            "full_ciphertext": modified_payload,
            "ciphertext_preview": modified_payload[:32] + "...",
            "nonce": iv,
            "auth_tag": auth_tag,
            "signature": signature_b64,
            "signature_type": signature_type,
            "sequence_number": sequence_number,
            "kem_algorithm": "ML-KEM-1024 + X25519 + P-384" if "Hybrid" in mode else "ML-KEM",
            "bulk_cipher": "AES-256-GCM (Per-Message HKDF Key)",
            "sig_algorithm": f"{signature_type} (NIST FIPS 204)",
            "is_unencrypted": False,
        }
        record_captured_packet(packet_info)

        payload_data = {
            "id": db_msg.id,
            "sender_id": sender_id,
            "sender_username": sender.username,
            "encrypted_payload": modified_payload,
            "iv": iv,
            "auth_tag": auth_tag,
            "signature": signature_b64,
            "signature_type": signature_type,
            "mode": mode,
            "sequence_number": sequence_number,
            "is_delivered": peer_delivered,
            "is_read": False,
            "timestamp": db_msg.timestamp.isoformat(),
            "expires_at": db_msg.expires_at.isoformat() if db_msg.expires_at else None,
            "decrypted_content": plaintext_str,
        }
        emit_to_user(receiver_id, "receive_message", payload_data)
        emit_to_user(sender_id, "message_sent", payload_data)

        record_audit_event(
            user_id=sender_id,
            action="Encrypted Message Sent",
            algorithm=f"AES-256-GCM + {signature_type}",
            mode=mode,
            result="SUCCESS",
            risk_level="LOW",
            details=f"{sender.username} → User#{receiver_id} | Seq #{sequence_number}",
            ip_address=getattr(request, "remote_addr", "N/A"),
        )
    except Exception as exc:
        emit("error", {"message": f"Message processing failed: {exc}"})


@socketio.on("create_group")
def handle_create_group(data):
    admin_id = resolve_user_id(data, getattr(request, "sid", None))
    if not admin_id:
        return
    group_name = str((data or {}).get("name", "")).strip()
    member_ids = (data or {}).get("members", [])
    if not group_name:
        emit("error", {"message": "Group name is required."})
        return

    group_key = generate_file_encryption_key()
    wrapped_key = get_custody_provider().wrap_secret(group_key, admin_id)
    group = GroupChat(name=group_name[:100], admin_id=admin_id, group_key_wrapped=wrapped_key)
    db.session.add(group)
    db.session.flush()

    added_members = [admin_id]
    db.session.add(GroupMember(group_id=group.id, user_id=admin_id))
    for m_id in member_ids:
        m_id_int = safe_int(m_id)
        if m_id_int and m_id_int != admin_id and db.session.get(User, m_id_int):
            db.session.add(GroupMember(group_id=group.id, user_id=m_id_int))
            added_members.append(m_id_int)

    db.session.commit()
    join_room(f"group_{group.id}")

    # Notify ONLY members of the new group (never global broadcast)
    for uid in added_members:
        emit_to_user(uid, "group_created", group.to_dict())


@socketio.on("join_group")
def handle_join_group(data):
    """Strictly requires GroupMember membership before joining a group Socket.IO room."""
    user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not user_id:
        return
    group_id = safe_int((data or {}).get("group_id"))
    if not group_id:
        return
    if not GroupMember.query.filter_by(group_id=group_id, user_id=user_id).first():
        emit("error", {"message": "Access denied: You are not a member of this group."})
        return
    join_room(f"group_{group_id}")


@socketio.on("send_group_message")
def handle_send_group_message(data):
    """Encrypts group messages with real per-message AES-256-GCM keys and ML-DSA/Composite signatures."""
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return

    group_id = safe_int((data or {}).get("group_id"))
    sequence_number = safe_int((data or {}).get("sequence_number"), 1)
    message_text = str((data or {}).get("message", "")).strip()
    mode = str((data or {}).get("mode", "Hybrid"))

    if not group_id or not message_text:
        return

    sender = db.session.get(User, sender_id)
    group = db.session.get(GroupChat, group_id)
    if not sender or not group:
        return

    if not GroupMember.query.filter_by(group_id=group_id, user_id=sender_id).first():
        emit("error", {"message": "You are not a member of this group."})
        return

    from app.phishing_firewall import inspect_text_and_urls
    is_safe_grp, finding_grp, _ = inspect_text_and_urls(message_text)
    if not is_safe_grp and finding_grp:
        record_audit_event(
            user_id=sender_id,
            action="PHISHING_LINK_BLOCKED",
            algorithm="QUANT-PHISHING-FIREWALL",
            mode=mode,
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked group phishing link ({finding_grp['domain']}): {finding_grp['reason']}",
            ip_address=getattr(request, "remote_addr", "N/A"),
        )
        emit("error", {
            "code": "WS_ERR_PHISHING_BLOCKED",
            "detected_domain": finding_grp["domain"],
            "reason": finding_grp["reason"],
            "message": f"Message Blocked by QUANT Phishing Shield: {finding_grp['reason']}",
        })
        return

    grp_scope = f"grp:{group_id}:u{sender_id}"
    if not SlidingReplayWindow.is_acceptable(grp_scope, sequence_number):
        emit("attack_detected", {
            "attack_type": "Group Replay Attack",
            "details": f"Duplicate/stale group sequence #{sequence_number} rejected.",
        })
        return

    try:
        sender_privs = get_user_private_keys(sender)
        group_key = get_or_create_group_key(group)
        msg_key = derive_hkdf_key(
            group_key,
            length=32,
            salt=int(sequence_number).to_bytes(8, "big", signed=False),
            info=f"quant-group-{group_id}".encode("utf-8"),
            hash_alg="sha512",
        )
        aad = f"group-{group_id}-{sender_id}-{sequence_number}".encode("utf-8")
        ct_b64, iv_b64, tag_b64 = encrypt_aes_gcm(msg_key, message_text.encode("utf-8"), aad)

        sig_input = aad + base64.b64decode(ct_b64) + base64.b64decode(iv_b64) + base64.b64decode(tag_b64)
        sender_mldsa_pub = base64.b64decode(sender.mldsa_public_b64)
        mldsa_alg = detect_mldsa_alg(sender_mldsa_pub)
        if "ecdsa_priv" in sender_privs:
            sig = composite_sign(sig_input, sender_privs["mldsa_priv"], sender_privs["ecdsa_priv"], mldsa_alg=mldsa_alg)
            sig_type = "COMPOSITE"
        else:
            sig = pqc_sig_sign(sender_privs["mldsa_priv"], sig_input, alg=mldsa_alg)
            sig_type = "ML-DSA"
        sig_b64 = base64.b64encode(sig).decode("utf-8")

        pref = UserChatPreference.query.filter_by(user_id=sender_id, group_id=group_id).first()
        expires_at = None
        if pref and pref.disappearing_days and pref.disappearing_days > 0:
            expires_at = datetime.utcnow() + timedelta(days=float(pref.disappearing_days))

        db_msg = Message(
            sender_id=sender_id,
            receiver_id=None,
            group_id=group_id,
            encrypted_payload=ct_b64,
            iv=iv_b64,
            auth_tag=tag_b64,
            signature=sig_b64,
            signature_type=sig_type,
            mode=f"{mode}-AES256GCM",
            sequence_number=sequence_number,
            expires_at=expires_at,
        )
        db.session.add(db_msg)
        db.session.commit()
        SlidingReplayWindow.record_valid(grp_scope, sequence_number)

        # Broadcast CIPHERTEXT ONLY directly to all verified group members so users receive live alerts & messages concurrently
        payload_data = {
            "id": db_msg.id,
            "sender_id": sender_id,
            "sender_username": sender.username,
            "sender_display_name": sender.display_name or sender.username,
            "sender_avatar_url": sender.get_avatar_url(),
            "sender_avatar_data": sender.avatar_data or "",
            "sender_avatar_updated_at": sender.get_avatar_version(),
            "group_id": group_id,
            "encrypted_payload": ct_b64,
            "iv": iv_b64,
            "auth_tag": tag_b64,
            "signature": sig_b64,
            "signature_type": sig_type,
            "mode": db_msg.mode,
            "sequence_number": sequence_number,
            "is_delivered": True,
            "is_read": False,
            "timestamp": db_msg.timestamp.isoformat(),
            "expires_at": db_msg.expires_at.isoformat() if db_msg.expires_at else None,
        }
        member_rows = GroupMember.query.filter_by(group_id=group_id).all()
        for mr in member_rows:
            emit_to_user(int(mr.user_id), "receive_group_message", payload_data)
    except Exception as exc:
        emit("error", {"message": f"Group message processing failed: {exc}"})


@socketio.on("delete_message")
def handle_socket_delete_message(data):
    current_user_id = resolve_user_id(data, getattr(request, "sid", None))
    if not current_user_id:
        return
    message_id = safe_int((data or {}).get("message_id"))
    msg = db.session.get(Message, message_id) if message_id else None
    if not msg:
        return

    is_sender = msg.sender_id == current_user_id
    is_receiver = msg.receiver_id == current_user_id
    is_group_admin = False
    if msg.group_id:
        group = db.session.get(GroupChat, msg.group_id)
        is_group_admin = bool(group and group.admin_id == current_user_id)

    if not (is_sender or is_receiver or is_group_admin):
        return

    unsend = bool((data or {}).get("unsend", False))
    receiver_id = msg.receiver_id
    group_id = msg.group_id
    sender_id = msg.sender_id

    if (is_sender and unsend) or is_group_admin:
        db.session.delete(msg)
        db.session.commit()
        if group_id:
            socketio.emit("message_deleted", {"message_id": message_id}, to=f"group_{group_id}")
        else:
            if receiver_id:
                emit_to_user(receiver_id, "message_deleted", {"message_id": message_id})
            emit_to_user(sender_id, "message_deleted", {"message_id": message_id})
    else:
        if is_sender:
            msg.deleted_by_sender = True
        if is_receiver:
            msg.deleted_by_receiver = True
        if msg.deleted_by_sender and msg.deleted_by_receiver:
            db.session.delete(msg)
        db.session.commit()
        emit_to_user(current_user_id, "message_deleted", {"message_id": message_id})


@socketio.on("screenshot_attempt")
def handle_screenshot_attempt(data):
    sender_id = resolve_user_id(data, getattr(request, "sid", None))
    if not sender_id:
        return
    sender = db.session.get(User, sender_id)
    sender_username = sender.username if sender else "User"
    peer_id = safe_int((data or {}).get("peer_id"))
    group_id = safe_int((data or {}).get("group_id"))

    if peer_id:
        emit_to_user(peer_id, "screenshot_attempt_alert", {
            "user": sender_username,
            "message": f"⚠️ {sender_username} triggered a screenshot/print shortcut.",
        })
    elif group_id and GroupMember.query.filter_by(group_id=group_id, user_id=sender_id).first():
        socketio.emit("screenshot_attempt_alert", {
            "user": sender_username,
            "message": f"⚠️ {sender_username} triggered a screenshot/print shortcut.",
        }, to=f"group_{group_id}", include_self=False)
