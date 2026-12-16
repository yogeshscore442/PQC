import base64
import os
import pytest

from app import create_app, db, socketio
from app.models import AuditLog, Email, GroupChat, GroupMember, Message
from app.phishing_firewall import inspect_text_and_urls


@pytest.fixture
def app_ctx():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-phishing-firewall-secret",
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def _register_and_login(app_ctx, username):
    client = app_ctx.test_client()
    pw = "Quant#Test2026!Secure"
    reg = client.post("/auth/register", json={"username": username, "password": pw})
    assert reg.status_code == 201
    log = client.post("/auth/login", json={"username": username, "password": pw})
    assert log.status_code == 200
    uid = client.get("/auth/me").get_json()["user"]["id"]
    return client, uid


def test_phishing_firewall_core_heuristics():
    is_safe, finding, domains = inspect_text_and_urls(
        "Check documentation at https://example.com/docs and https://github.com/open-quantum-safe"
    )
    assert is_safe is True
    assert finding is None
    assert "example.com" in domains

    is_safe, finding, _ = inspect_text_and_urls("Urgent update: http://xn--paypa1-test.com/login")
    assert is_safe is False
    assert finding is not None
    assert "xn--paypa1-test.com" in finding["domain"]

    is_safe, finding, _ = inspect_text_and_urls("Verify your account at https://paypa1.com/signin")
    assert is_safe is False
    assert finding["category"] == "TYPOSQUATTING"

    is_safe, finding, _ = inspect_text_and_urls("Reset password at http://185.220.101.4/auth")
    assert is_safe is False

    # Newly hardened phishing vectors must also be blocked across Chat & Mail
    for bad_text in (
        "Verify immediately at https://verify-account-now.com",
        "Update KYC at hdfc-kyc-update.in/verify",
        "Check reward at https://bit.ly/3xK9mZ",
        "Confirm login via https://my-bank.ngrok-free.app/login",
        "Click https://abc.pages.dev/paypal-login",
        "Run javascript:alert(document.cookie)",
        "Login via http://company-portal-auth.com/login",
        "Urgent: account suspended! Verify your password at https://fresh-domain-check.com",
    ):
        ok, blk, _ = inspect_text_and_urls(bad_text)
        assert ok is False, f"Expected phishing block for: {bad_text}"
        assert blk is not None

    # Legitimate internal addresses and normal documentation URLs remain allowed
    for safe_text in (
        "Send mail to bob@pqc.local",
        "See docs at https://github.com/open-quantum-safe and https://example.com",
        "Local server http://127.0.0.1:5000/health",
    ):
        ok, blk, _ = inspect_text_and_urls(safe_text)
        assert ok is True, f"Unexpected block for safe text: {safe_text}"
        assert blk is None


def test_http_inspect_link_and_messages_send_firewall(app_ctx):
    c_alice, alice_id = _register_and_login(app_ctx, "alice.qnt")
    c_bob, bob_id = _register_and_login(app_ctx, "bob.qnt")

    # 1. Inspect safe link -> 200
    ok_res = c_alice.post("/api/security/inspect-link", json={"text": "Visit https://example.com"})
    assert ok_res.status_code == 200
    assert ok_res.get_json()["safe"] is True

    # 2. Inspect Punycode/homograph link -> 403 + AuditLog
    bad_res = c_alice.post("/api/security/inspect-link", json={"urls": ["http://xn--paypa1-test.com/login"]})
    assert bad_res.status_code == 403
    bad_data = bad_res.get_json()
    assert bad_data["safe"] is False
    assert bad_data["code"] == "PHISHING_BLOCKED"
    assert "xn--paypa1-test.com" in bad_data["detected_domain"]

    with app_ctx.app_context():
        log = AuditLog.query.filter_by(user_id=alice_id, action="PHISHING_LINK_BLOCKED").first()
        assert log is not None

    # 3. POST /api/messages/send blocks malicious payload before saving or reaching receiver
    send_bad = c_alice.post("/api/messages/send", json={
        "peer_id": bob_id,
        "message": "Login at http://xn--paypa1-test.com/login now",
    })
    assert send_bad.status_code == 403
    assert send_bad.get_json()["code"] == "PHISHING_BLOCKED"
    with app_ctx.app_context():
        assert Message.query.count() == 0

    # 4. Safe URL with ciphertext payload delivers cleanly via POST /api/messages/send
    send_ok = c_alice.post("/api/messages/send", json={
        "peer_id": bob_id,
        "urls": ["https://example.com"],
        "encrypted_payload": base64.b64encode(b"opaque-ciphertext").decode("ascii"),
        "iv": base64.b64encode(os.urandom(12)).decode("ascii"),
        "auth_tag": base64.b64encode(os.urandom(16)).decode("ascii"),
        "signature": base64.b64encode(os.urandom(64)).decode("ascii"),
        "signature_type": "ML-DSA-87",
        "mode": "Hybrid",
        "is_e2ee": True,
    })
    assert send_ok.status_code == 201
    with app_ctx.app_context():
        assert Message.query.count() == 1


def test_websocket_pre_send_phishing_block_e2ee_and_group(app_ctx):
    c_alice, alice_id = _register_and_login(app_ctx, "ws.alice")
    c_bob, bob_id = _register_and_login(app_ctx, "ws.bob")

    s_alice = socketio.test_client(app_ctx, flask_test_client=c_alice)
    s_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    s_alice.emit("register_session", {"user_id": alice_id})
    s_bob.emit("register_session", {"user_id": bob_id})
    s_alice.get_received()
    s_bob.get_received()

    # 1. E2EE message carrying malicious extracted URL must emit WS_ERR_PHISHING_BLOCKED and NEVER relay to Bob
    s_alice.emit("send_message", {
        "peer_id": bob_id,
        "encrypted_payload": base64.b64encode(b"opaque-ciphertext").decode("ascii"),
        "kem_ciphertext_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
        "iv": base64.b64encode(os.urandom(12)).decode("ascii"),
        "auth_tag": base64.b64encode(os.urandom(16)).decode("ascii"),
        "signature": base64.b64encode(os.urandom(64)).decode("ascii"),
        "signature_type": "ML-DSA-87",
        "sequence_number": 1,
        "mode": "Hybrid",
        "timestamp": "2026-12-11T12:00:00.000Z",
        "is_e2ee": True,
        "extracted_urls": ["http://xn--paypa1-test.com/login"],
    })
    alice_evs = s_alice.get_received()
    bob_evs = s_bob.get_received()
    err_ev = next((e for e in alice_evs if e["name"] == "error"), None)
    assert err_ev is not None
    assert err_ev["args"][0]["code"] == "WS_ERR_PHISHING_BLOCKED"
    assert "xn--paypa1-test.com" in err_ev["args"][0]["detected_domain"]
    assert not any(e["name"] == "receive_message" for e in bob_evs)

    # 2. Group message carrying phishing URL must also be blocked before persisting/broadcasting
    with app_ctx.app_context():
        grp = GroupChat(name="Security Ops", admin_id=alice_id)
        db.session.add(grp)
        db.session.flush()
        db.session.add(GroupMember(group_id=grp.id, user_id=alice_id))
        db.session.add(GroupMember(group_id=grp.id, user_id=bob_id))
        db.session.commit()
        grp_id = grp.id

    s_bob.emit("join_group", {"group_id": grp_id})
    s_alice.emit("join_group", {"group_id": grp_id})
    s_alice.get_received()
    s_bob.get_received()

    s_alice.emit("send_group_message", {
        "sender_id": alice_id,
        "group_id": grp_id,
        "message": "Urgent alert http://xn--paypa1-test.com/login",
        "mode": "Hybrid",
        "sequence_number": 1,
    })
    grp_err = next((e for e in s_alice.get_received() if e["name"] == "error"), None)
    assert grp_err is not None
    assert grp_err["args"][0]["code"] == "WS_ERR_PHISHING_BLOCKED"
    assert not any(e["name"] == "receive_group_message" for e in s_bob.get_received())
    with app_ctx.app_context():
        assert Message.query.count() == 0


def test_mail_send_phishing_firewall(app_ctx):
    c_alice, _ = _register_and_login(app_ctx, "mail.alice")
    c_bob, _ = _register_and_login(app_ctx, "mail.bob")

    # Phishing mail -> 403 and zero rows persisted
    bad_mail = c_alice.post("/api/mail/send", json={
        "recipient_email": "mail.bob@pqc.local",
        "subject": "Account Alert",
        "body": "Please verify immediately: http://xn--paypa1-test.com/login",
        "mode": "Hybrid",
        "nist_level": 5,
    })
    assert bad_mail.status_code == 403
    assert bad_mail.get_json()["code"] == "PHISHING_BLOCKED"
    with app_ctx.app_context():
        assert Email.query.count() == 0

    # Safe mail -> 201 and saved
    ok_mail = c_alice.post("/api/mail/send", json={
        "recipient_email": "mail.bob@pqc.local",
        "subject": "Clean Reference",
        "body": "See official spec at https://example.com",
        "mode": "Hybrid",
        "nist_level": 5,
    })
    assert ok_mail.status_code == 201
    with app_ctx.app_context():
        assert Email.query.count() == 1

