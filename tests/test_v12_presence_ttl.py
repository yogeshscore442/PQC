import base64
import os
import tempfile
import time
import uuid
from datetime import datetime, timedelta

import pytest

from app import create_app, db, socketio
from app.chat.events import (
    active_session_keys,
    active_session_meta,
    force_disconnect_user_presences,
    online_users,
    prune_stale_presences,
    socket_last_heartbeat,
)
from app.crypto.hybrid import composite_sign
from app.crypto.key_derivation import derive_hkdf_key
from app.crypto.symmetric import encrypt_aes_gcm
from app.models import PersistedChatSession, User
from app.security import get_user_private_keys
from app.state_store import DEFAULT_SESSION_TTL_SECONDS


@pytest.fixture
def app_ctx():
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_db.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{tmp_db.name}"
    os.environ["TESTING"] = "1"

    app = create_app()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    yield app

    with app.app_context():
        db.session.remove()
        db.engine.dispose()
    if os.path.exists(tmp_db.name):
        try:
            os.remove(tmp_db.name)
        except OSError:
            pass


def _reg_and_login(app_obj, username: str, remote_ip: str):
    c = app_obj.test_client()
    pw = "Quantum#Presence99!"
    env = {"REMOTE_ADDR": remote_ip}
    r = c.post("/auth/register", json={"username": username, "password": pw}, environ_base=env)
    assert r.status_code == 201, r.get_data(as_text=True)
    l = c.post("/auth/login", json={"username": username, "password": pw}, environ_base=env)
    assert l.status_code == 200, l.get_data(as_text=True)
    d = l.get_json()
    return c, d["user"]["id"], d["csrf_token"]


def _build_legacy_hybrid_msg(app_obj, sender_id: int, session_key: bytes, seq: int, text: str) -> dict:
    with app_obj.app_context():
        sender = db.session.get(User, sender_id)
        privs = get_user_private_keys(sender)
        per_key = derive_hkdf_key(
            session_key,
            length=32,
            salt=int(seq).to_bytes(8, "big", signed=False),
            info=f"quant-per-msg:Hybrid:{seq}".encode("utf-8"),
            hash_alg="sha512",
        )
        aad = f"Hybrid-{seq}".encode("utf-8")
        ct_b64, iv_b64, tag_b64 = encrypt_aes_gcm(per_key, text.encode("utf-8"), aad)
        sig_input = aad + base64.b64decode(ct_b64) + base64.b64decode(iv_b64) + base64.b64decode(tag_b64)
        sig = composite_sign(sig_input, privs["mldsa_priv"], privs["ecdsa_priv"], mldsa_alg="ML-DSA-87")
        return {
            "encrypted_payload": ct_b64,
            "iv": iv_b64,
            "auth_tag": tag_b64,
            "signature": base64.b64encode(sig).decode("utf-8"),
            "signature_type": "COMPOSITE",
        }


def test_realtime_presence_online_offline_logout_and_heartbeat_timeout(app_ctx):
    tag = uuid.uuid4().hex[:8]
    c_alice, alice_id, _ = _reg_and_login(app_ctx, f"pres_a_{tag}", "10.90.1.11")
    c_bob, bob_id, csrf_bob = _reg_and_login(app_ctx, f"pres_b_{tag}", "10.90.1.12")

    # Force clean initial offline presence for Bob before socket connects
    force_disconnect_user_presences(bob_id)
    assert bob_id not in online_users

    sock_alice = socketio.test_client(app_ctx, flask_test_client=c_alice)
    sock_alice.get_received()

    # 1. Bob connects WebSocket -> Alice receives real-time user_online
    sock_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    assert bob_id in online_users
    alice_evs = sock_alice.get_received()
    assert any(e["name"] == "user_online" and e["args"][0]["user_id"] == bob_id and e["args"][0]["is_online"] is True for e in alice_evs)

    # 2. Heartbeat returns ack
    sock_bob.emit("heartbeat", {})
    bob_evs = sock_bob.get_received()
    assert any(e["name"] == "heartbeat_ack" for e in bob_evs)

    # 3. Simulated stale heartbeat drop -> prune_stale_presences marks Bob offline and emits user_offline
    for sid in list(socket_last_heartbeat.keys()):
        socket_last_heartbeat[sid] = time.time() - 120.0
    prune_stale_presences(ttl_seconds=35.0)
    assert bob_id not in online_users
    alice_evs_drop = sock_alice.get_received()
    assert any(e["name"] == "user_offline" and e["args"][0]["user_id"] == bob_id and e["args"][0]["is_online"] is False for e in alice_evs_drop)

    # 4. Bob re-registers and then calls explicit POST /auth/logout -> Alice immediately receives user_offline
    sock_bob.emit("register_session", {})
    assert bob_id in online_users
    sock_alice.get_received()
    out = c_bob.post("/auth/logout", headers={"X-CSRF-Token": csrf_bob})
    assert out.status_code == 200
    assert bob_id not in online_users
    alice_evs_logout = sock_alice.get_received()
    assert any(e["name"] == "user_offline" and e["args"][0]["user_id"] == bob_id for e in alice_evs_logout)

    sock_bob.disconnect()
    sock_alice.disconnect()


def test_session_key_15min_ttl_expiration_blocks_and_rehandshakes(app_ctx):
    assert DEFAULT_SESSION_TTL_SECONDS == 900

    tag = uuid.uuid4().hex[:8]
    c_alice, alice_id, _ = _reg_and_login(app_ctx, f"ttl_a_{tag}", "10.90.2.11")
    c_bob, bob_id, _ = _reg_and_login(app_ctx, f"ttl_b_{tag}", "10.90.2.12")

    sock_a = socketio.test_client(app_ctx, flask_test_client=c_alice)
    sock_b = socketio.test_client(app_ctx, flask_test_client=c_bob)
    sock_a.get_received()
    sock_b.get_received()

    # 1. Handshake establishes 15-minute (900s) TTL session
    sock_a.emit("initiate_handshake", {"peer_id": bob_id, "mode": "Hybrid", "nist_level": 5})
    sock_b.emit("accept_handshake", {"initiator_id": alice_id})

    evs_a = sock_a.get_received()
    hs_ev = [e["args"][0] for e in evs_a if e["name"] == "handshake_established"][0]
    assert hs_ev["ttl_seconds"] == 900
    assert hs_ev["session_created_at"]
    assert hs_ev["expires_at"]

    sock_a.emit("check_session_status", {"peer_id": bob_id})
    st_ev = [e["args"][0] for e in sock_a.get_received() if e["name"] == "session_status"][0]
    assert st_ev["secured"] is True
    assert st_ev["ttl_seconds"] == 900
    assert 850 <= st_ev["remaining_seconds"] <= 900

    # 2. Fast-forward session expiry beyond 15 minutes
    expired_dt = datetime.utcnow() - timedelta(seconds=5)
    for k in ((alice_id, bob_id), (bob_id, alice_id)):
        if k in active_session_meta:
            active_session_meta[k]["expires_at"] = expired_dt

    skey = active_session_keys[(alice_id, bob_id)]
    pkt = _build_legacy_hybrid_msg(app_ctx, alice_id, skey, seq=1, text="After 15m TTL")

    # 3. Sending message with expired key is rejected with SESSION_EXPIRED & session key wiped
    sock_b.get_received()
    sock_a.emit("send_message", {"peer_id": bob_id, "sequence_number": 1, "mode": "Hybrid", **pkt})
    evs_a_after = sock_a.get_received()
    evs_b_after = sock_b.get_received()
    assert any(e["name"] == "error" and e["args"][0].get("code") == "SESSION_EXPIRED" for e in evs_a_after)
    assert any(e["name"] == "session_expired" and e["args"][0].get("code") == "SESSION_EXPIRED" for e in evs_a_after)
    assert any(e["name"] == "session_expired" and e["args"][0].get("code") == "SESSION_EXPIRED" for e in evs_b_after)
    assert (alice_id, bob_id) not in active_session_keys
    assert (bob_id, alice_id) not in active_session_keys

    # Check persisted session deleted and check_session_status reports expired
    sock_a.emit("check_session_status", {"peer_id": bob_id})
    st_exp = [e["args"][0] for e in sock_a.get_received() if e["name"] == "session_status"][0]
    assert st_exp["secured"] is False
    assert st_exp["rekey_required"] is True

    # 4. E2EE packet carrying expired client session_expires_at is also rejected with SESSION_EXPIRED
    sock_a.emit("send_message", {
        "peer_id": bob_id,
        "sequence_number": 2,
        "is_e2ee": True,
        "encrypted_payload": "dGVzdA==",
        "kem_ciphertext_b64": "dGVzdA==",
        "iv": "dGVzdDEyMzQ1Ng==",
        "auth_tag": "dGVzdA==",
        "signature": "dGVzdA==",
        "session_expires_at": (datetime.utcnow() - timedelta(minutes=1)).isoformat() + "Z",
    })
    assert any(e["name"] == "session_expired" for e in sock_a.get_received())

    # 5. Fresh Re-Handshake succeeds cleanly and unlocks messaging again
    sock_a.emit("initiate_handshake", {"peer_id": bob_id, "mode": "Hybrid", "nist_level": 5})
    sock_b.emit("accept_handshake", {"initiator_id": alice_id})
    assert any(e["name"] == "handshake_established" for e in sock_a.get_received())
    new_skey = active_session_keys[(alice_id, bob_id)]
    assert new_skey != skey

    pkt2 = _build_legacy_hybrid_msg(app_ctx, alice_id, new_skey, seq=2, text="Resumed after Re-Handshake")
    sock_b.get_received()
    sock_a.emit("send_message", {"peer_id": bob_id, "sequence_number": 2, "mode": "Hybrid", **pkt2})
    assert any(e["name"] == "receive_message" and e["args"][0]["decrypted_content"] == "Resumed after Re-Handshake" for e in sock_b.get_received())

    sock_a.disconnect()
    sock_b.disconnect()
