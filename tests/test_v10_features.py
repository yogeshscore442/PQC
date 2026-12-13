"""Tests for QUANT v10: deferred read receipts (unread until recipient views thread), unread counts, and /api/dashboard/summary."""

from __future__ import annotations

import os
import tempfile
import uuid

import pytest

from app import create_app, socketio
from app.models import db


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


def _reg_and_login(app, username: str, password: str = "Quantum#Strong9922!"):
    c = app.test_client()
    r = c.post("/auth/register", json={"username": username, "password": password})
    assert r.status_code in (200, 201), r.get_data(as_text=True)
    l = c.post("/auth/login", json={"username": username, "password": password})
    assert l.status_code == 200, l.get_data(as_text=True)
    return c, l.get_json()


def test_read_receipts_only_after_recipient_opens_thread(app_ctx):
    tag = uuid.uuid4().hex[:8]
    c_alice, alice_data = _reg_and_login(app_ctx, f"v10_alice_{tag}")
    c_bob, bob_data = _reg_and_login(app_ctx, f"v10_bob_{tag}")
    alice_id = alice_data["user"]["id"]
    bob_id = bob_data["user"]["id"]

    sock_alice = socketio.test_client(app_ctx, flask_test_client=c_alice)
    sock_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    sock_alice.emit("register_session", {"user_id": alice_id})
    sock_bob.emit("register_session", {"user_id": bob_id})
    sock_alice.get_received()
    sock_bob.get_received()

    # Alice sends an E2EE message to Bob while Bob is NOT viewing Alice's thread
    sock_alice.emit("send_message", {
        "peer_id": bob_id,
        "encrypted_payload": "dGVzdC1jaXBoZXJ0ZXh0",
        "kem_ciphertext_b64": "dGVzdC1rZW0=",
        "iv": "dGVzdC1pdi05NmJpdA==",
        "auth_tag": "dGVzdC10YWc=",
        "signature": "dGVzdC1zaWc=",
        "signature_type": "ML-DSA-87",
        "mode": "Hybrid",
        "sequence_number": 1,
        "is_e2ee": True,
        "timestamp": "2026-12-11T18:00:00Z",
    })

    alice_evs = sock_alice.get_received()
    sent_ev = next(e for e in alice_evs if e["name"] == "message_sent")
    assert sent_ev["args"][0]["is_read"] is False
    assert sent_ev["args"][0]["is_delivered"] is True

    # Before Bob opens Alice's thread, Bob sees unread_count == 1 in /api/users & summary
    peers_bob = c_bob.get("/api/users").get_json()
    alice_row = next(u for u in peers_bob if u["id"] == alice_id)
    assert alice_row["unread_count"] == 1
    assert c_bob.get("/api/dashboard/summary").get_json()["unread_messages"] >= 1

    # Bob opens Alice's specific thread and emits mark_messages_read
    sock_bob.emit("mark_messages_read", {"peer_id": alice_id})
    alice_after = sock_alice.get_received()
    read_ev = next(e for e in alice_after if e["name"] == "messages_read")
    assert read_ev["args"][0]["reader_id"] == bob_id
    assert len(read_ev["args"][0]["message_ids"]) == 1

    # Unread count resets to 0 and history persists is_read == True
    peers_bob_after = c_bob.get("/api/users").get_json()
    alice_row_after = next(u for u in peers_bob_after if u["id"] == alice_id)
    assert alice_row_after["unread_count"] == 0
    hist = c_alice.get(f"/api/chat/history?peer_id={bob_id}").get_json()
    assert hist[-1]["is_read"] is True
