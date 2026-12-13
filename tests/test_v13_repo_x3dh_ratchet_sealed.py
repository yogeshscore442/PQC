import base64
import os
import tempfile
import uuid

import pytest

from app import create_app, db, socketio
from app.config import Config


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


def _register_and_login(app_obj, username: str, remote_ip: str):
    c = app_obj.test_client()
    pw = "Quantum#Architecture992!"
    env = {"REMOTE_ADDR": remote_ip}
    reg = c.post("/auth/register", json={"username": username, "password": pw}, environ_base=env)
    assert reg.status_code == 201, reg.get_data(as_text=True)
    log = c.post("/auth/login", json={"username": username, "password": pw}, environ_base=env)
    assert log.status_code == 200, log.get_data(as_text=True)
    data = log.get_json()
    return c, data["user"]["id"], data["csrf_token"]


def _b64_bytes(n: int) -> str:
    return base64.b64encode(bytes((i % 251) + 1 for i in range(n))).decode("ascii")


def test_x3dh_prekey_bundle_publish_and_atomic_otpk_consume(app_ctx):
    tag = uuid.uuid4().hex[:8]
    c_alice, uid_a, csrf_a = _register_and_login(app_ctx, f"alice_x_{tag}", "10.90.1.1")
    c_bob, uid_b, csrf_b = _register_and_login(app_ctx, f"bob_x_{tag}", "10.90.1.2")

    # 1. Server strictly rejects private key leakage inside Pre-Key Bundle uploads
    bad_res = c_bob.post(
        "/api/keys/prekey_bundle",
        json={
            "identity_x25519_pub_b64": _b64_bytes(32),
            "identity_mlkem_pub_b64": _b64_bytes(1568),
            "identity_mldsa_pub_b64": _b64_bytes(2592),
            "spk_x25519_pub_b64": _b64_bytes(32),
            "spk_mlkem_pub_b64": _b64_bytes(1568),
            "spk_signature_b64": _b64_bytes(4627),
            "private_key": "must-not-leave-client",
        },
        headers={"X-CSRF-Token": csrf_b},
    )
    assert bad_res.status_code == 400
    assert "private key" in bad_res.get_json()["error"].lower()

    # 2. Bob publishes valid public X3DH bundle + 2 OTPKs
    pub_res = c_bob.post(
        "/api/keys/prekey_bundle",
        json={
            "identity_x25519_pub_b64": _b64_bytes(32),
            "identity_mlkem_pub_b64": _b64_bytes(1568),
            "identity_mldsa_pub_b64": _b64_bytes(2592),
            "signed_prekey_id": 7,
            "spk_x25519_pub_b64": _b64_bytes(32),
            "spk_mlkem_pub_b64": _b64_bytes(1568),
            "spk_signature_b64": _b64_bytes(4627),
            "one_time_prekeys": [
                {"opk_id": "opk-1", "opk_x25519_pub_b64": _b64_bytes(32), "opk_mlkem_pub_b64": _b64_bytes(1568)},
                {"opk_id": "opk-2", "opk_x25519_pub_b64": _b64_bytes(32), "opk_mlkem_pub_b64": _b64_bytes(1568)},
            ],
        },
        headers={"X-CSRF-Token": csrf_b},
    )
    assert pub_res.status_code == 200, pub_res.get_data(as_text=True)
    pub_json = pub_res.get_json()
    assert pub_json["added_otpks"] == 2
    assert pub_json["unused_otpk_count"] == 2
    assert pub_json["routing_token"]

    # 3. Bob goes offline (logout); Alice fetches Bob's Pre-Key Bundle and consumes opk-1, then opk-2, then null
    c_bob.post("/auth/logout")
    b1 = c_alice.get(f"/api/keys/prekey_bundle/{uid_b}").get_json()
    assert b1["has_x3dh_bundle"] is True
    assert b1["signed_prekey_id"] == 7
    assert b1["one_time_prekey"]["opk_id"] == "opk-1"

    b2 = c_alice.get(f"/api/keys/prekey_bundle/{uid_b}").get_json()
    assert b2["one_time_prekey"]["opk_id"] == "opk-2"

    b3 = c_alice.get(f"/api/keys/prekey_bundle/{uid_b}").get_json()
    assert b3["one_time_prekey"] is None


def test_sealed_sender_relay_strips_sender_metadata_and_timestamps(app_ctx):
    tag = uuid.uuid4().hex[:8]
    c_alice, uid_a, csrf_a = _register_and_login(app_ctx, f"alice_s_{tag}", "10.90.2.1")
    c_bob, uid_b, _csrf_b = _register_and_login(app_ctx, f"bob_s_{tag}", "10.90.2.2")

    sock_a = socketio.test_client(app_ctx, flask_test_client=c_alice)
    sock_b = socketio.test_client(app_ctx, flask_test_client=c_bob)
    sock_a.get_received()
    sock_b.get_received()

    # Reject any cleartext metadata like subject/preview on E2EE channel
    sock_a.emit("send_message", {
        "peer_id": uid_b,
        "encrypted_payload": _b64_bytes(256),
        "sealed_envelope_b64": _b64_bytes(128),
        "kem_ciphertext_b64": _b64_bytes(1568),
        "eph_x25519_pub_b64": _b64_bytes(32),
        "iv": _b64_bytes(12),
        "auth_tag": _b64_bytes(16),
        "subject": "leaked-subject",
        "sequence_number": 1,
        "is_e2ee": True,
        "is_sealed_sender": True,
    })
    errs = [e for e in sock_a.get_received() if e["name"] == "error"]
    assert errs and "plaintext metadata" in errs[0]["args"][0]["message"].lower()

    # Valid Sealed Sender transmission
    sock_a.emit("send_message", {
        "peer_id": uid_b,
        "routing_token": "rt_bob_sealed",
        "encrypted_payload": _b64_bytes(256),
        "sealed_envelope_b64": _b64_bytes(192),
        "kem_ciphertext_b64": _b64_bytes(1568),
        "eph_x25519_pub_b64": _b64_bytes(32),
        "iv": _b64_bytes(12),
        "auth_tag": _b64_bytes(16),
        "padded_size": 256,
        "ratchet_step": 0,
        "sequence_number": 1,
        "mode": "X3DH+DoubleRatchet+SealedSender",
        "is_e2ee": True,
        "is_sealed_sender": True,
        "is_x3dh_init": True,
    })

    rx_events = [e["args"][0] for e in sock_b.get_received() if e["name"] == "receive_message"]
    assert len(rx_events) == 1
    rx = rx_events[0]
    assert rx["is_sealed_sender"] is True
    assert rx["sender_id"] is None
    assert rx["sender_username"] is None
    assert rx["signature"] is None
    assert rx["timestamp"] is None
    assert rx["padded_size"] == 256
    assert rx["routing_token"] == "rt_bob_sealed"

    # /api/chat/sealed_inbox also strictly omits sender identity & timestamps
    inbox = c_bob.get("/api/chat/sealed_inbox").get_json()
    assert len(inbox) == 1
    assert inbox[0]["is_sealed_sender"] is True
    assert "sender" not in inbox[0]
    assert "timestamp" not in inbox[0]
    assert inbox[0]["padded_size"] == 256

    # Config toggle default check
    assert hasattr(Config, "USE_REMOTE_SERVER")
    assert hasattr(Config, "VITE_API_BASE_URL")
    assert hasattr(Config, "NEXT_PUBLIC_API_URL")

    sock_a.disconnect()
    sock_b.disconnect()
