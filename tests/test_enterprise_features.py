import io
import os
import pytest

from app import create_app, db
from app.models import DeviceSession, User, UserSessionKey


@pytest.fixture
def app_ctx():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-enterprise-secret",
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def _register_and_login(client, username="alice", password="Password123!"):
    r = client.post("/auth/register", json={"username": username, "password": password})
    assert r.status_code in (200, 201)
    r2 = client.post("/auth/login", json={"username": username, "password": password})
    assert r2.status_code == 200
    return r2.get_json()


def test_dashboard_summary_endpoint(app_ctx):
    client = app_ctx.test_client()
    _register_and_login(client, "alice")
    resp = client.get("/api/dashboard/summary")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["pqc_status"] == "ACTIVE"
    for key in ("active_chats", "encrypted_messages", "encrypted_emails", "encrypted_files", "connected_devices"):
        assert key in data
        assert isinstance(data[key], int)


def test_connected_devices_and_remote_revoke(app_ctx):
    c1 = app_ctx.test_client()
    c2 = app_ctx.test_client()

    r = c1.post("/auth/register", json={"username": "bob", "password": "Password123!"})
    assert r.status_code == 201

    assert c1.post("/auth/login", json={"username": "bob", "password": "Password123!"}, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0"}).status_code == 200
    assert c2.post("/auth/login", json={"username": "bob", "password": "Password123!"}, headers={"User-Agent": "Mozilla/5.0 (Linux; Android 14) Chrome/120.0"}).status_code == 200

    res = c1.get("/api/devices")
    assert res.status_code == 200
    devices = res.get_json()
    assert len(devices) == 2
    current_devs = [d for d in devices if d["is_current"]]
    remote_devs = [d for d in devices if not d["is_current"]]
    assert len(current_devs) == 1
    assert len(remote_devs) == 1

    # Revoke remote session (c2)
    revoke_res = c1.post(f"/api/devices/{remote_devs[0]['id']}/revoke")
    assert revoke_res.status_code == 200
    assert revoke_res.get_json()["revoked"] is True

    # Remote client c2 should immediately be blocked with 401 session_revoked
    c2_check = c2.get("/api/dashboard/summary")
    assert c2_check.status_code == 401
    assert c2_check.get_json().get("session_revoked") is True


def test_panic_wipe_revokes_all_sessions_and_keys(app_ctx):
    c1 = app_ctx.test_client()
    c2 = app_ctx.test_client()
    c1.post("/auth/register", json={"username": "carol", "password": "Password123!"})
    c1.post("/auth/login", json={"username": "carol", "password": "Password123!"})
    c2.post("/auth/login", json={"username": "carol", "password": "Password123!"})

    with app_ctx.app_context():
        carol = User.query.filter_by(username="carol").first()
        carol.e2ee_public_bundle_json = '{"suite":"test"}'
        db.session.add(UserSessionKey(
            user_id=carol.id,
            session_peer_id=carol.id,
            mode="Hybrid",
            shared_secret_hash="00" * 32,
            status="ACTIVE",
        ))
        db.session.commit()

    wipe_res = c1.post("/auth/panic_wipe")
    assert wipe_res.status_code == 200
    assert wipe_res.get_json()["wiped"] is True

    # Verify both c1 and c2 are unauthorized after wipe
    assert c1.get("/api/dashboard/summary").status_code == 401
    assert c2.get("/api/dashboard/summary").status_code == 401

    with app_ctx.app_context():
        carol = User.query.filter_by(username="carol").first()
        assert carol.e2ee_public_bundle_json is None
        assert DeviceSession.query.filter_by(user_id=carol.id, is_revoked=False).count() == 0
        assert UserSessionKey.query.filter_by(user_id=carol.id, status="ACTIVE").count() == 0


def test_reports_submission_and_stats(app_ctx):
    client = app_ctx.test_client()
    _register_and_login(client, "dave")

    post_res = client.post("/api/reports", json={
        "category": "Security Vulnerability",
        "subject": "Unexpected token reuse test",
        "details": "Detailed reproducible security report description for verification.",
    })
    assert post_res.status_code == 201
    payload = post_res.get_json()
    assert payload["success"] is True
    assert payload["report"]["report_uid"].startswith("RPT-")
    assert payload["report"]["status"] == "PENDING"

    list_res = client.get("/api/reports")
    assert list_res.status_code == 200
    listed = list_res.get_json()
    assert listed["stats"]["total"] == 1
    assert listed["stats"]["pending"] == 1
    assert listed["stats"]["resolved"] == 0
    assert listed["stats"]["dismissed"] == 0
    assert len(listed["reports"]) == 1
    assert listed["reports"][0]["subject"] == "Unexpected token reuse test"


def test_client_e2ee_binary_png_and_pdf_upload_and_download(app_ctx):
    client = app_ctx.test_client()
    _register_and_login(client, "eve")

    # Simulated AES-256-GCM ciphertext bytes (intentionally NOT starting with PNG/PDF magic bytes)
    cipher_png = os.urandom(256)
    cipher_pdf = os.urandom(512)

    for fname, raw_blob in [("photo.png", cipher_png), ("contract.pdf", cipher_pdf)]:
        up_res = client.post(
            "/api/files/upload",
            data={
                "file": (io.BytesIO(raw_blob), fname),
                "client_e2ee": "1",
                "encrypted_file_key": '{"mlkem":"test","wrapped":"test"}',
                "iv": "00112233445566778899aabb",
                "auth_tag": "ccddeeff00112233445566778899aabb",
                "sha3_digest": "SHA256:" + ("ab" * 32),
                "cipher_suite": "ML-KEM-1024 + AES-256-GCM",
                "original_size": str(len(raw_blob) - 16),
            },
            content_type="multipart/form-data",
        )
        assert up_res.status_code == 201, up_res.get_data(as_text=True)
        att = up_res.get_json()["attachment"]
        assert att["is_client_e2ee"] is True
        assert att["cipher_suite"] == "ML-KEM-1024 + AES-256-GCM"

        meta_res = client.get(f"/api/files/e2ee_meta/{att['id']}")
        assert meta_res.status_code == 200
        assert meta_res.get_json()["iv"] == "00112233445566778899aabb"

        dl_res = client.get(f"/api/files/download/{att['id']}")
        assert dl_res.status_code == 200
        assert dl_res.data == raw_blob


def test_username_check_change_password_and_screenshot_audit(app_ctx):
    client = app_ctx.test_client()
    r = client.post("/auth/register", json={
        "username": "arjun.kumar.q8f",
        "display_name": "Arjun Kumar",
        "password": "StrongInitialPassword123!",
    })
    assert r.status_code == 201

    # Check handle uniqueness & format validation
    chk_taken = client.get("/auth/check_username?username=arjun.kumar.q8f").get_json()
    assert chk_taken["available"] is False
    chk_short = client.get("/auth/check_username?username=abc").get_json()
    assert chk_short["valid"] is False
    chk_free = client.get("/auth/check_username?username=arjun.unique.9x2").get_json()
    assert chk_free["valid"] is True and chk_free["available"] is True

    assert client.post("/auth/login", json={"username": "arjun.kumar.q8f", "password": "StrongInitialPassword123!"}).status_code == 200

    # Reject weak new password (< 14 chars or missing complexity)
    bad_pw = client.post("/auth/change_password", json={
        "current_password": "StrongInitialPassword123!",
        "new_password": "Short1!",
    })
    assert bad_pw.status_code == 400

    # Accept 14+ char quantum-hardened password
    good_pw = client.post("/auth/change_password", json={
        "current_password": "StrongInitialPassword123!",
        "new_password": "Quantum#Shield!Vault9988",
    })
    assert good_pw.status_code == 200
    assert good_pw.get_json()["success"] is True

    # Verify screenshot capture block logs to audit trail & summary includes extended fields
    sc_res = client.post("/api/audit/screenshot_blocked", json={"trigger": "PrintScreen Key"})
    assert sc_res.status_code == 200
    logs = client.get("/api/audit/logs").get_json()
    assert any(l["action"] == "SCREENSHOT_CAPTURE_BLOCKED" for l in logs)

    summary = client.get("/api/dashboard/summary").get_json()
    for field in ("unread_emails", "verified_email_senders", "vault_bytes", "entropy_score", "key_version"):
        assert field in summary


def test_revoked_session_allows_fresh_relogin(app_ctx):
    c1 = app_ctx.test_client()
    c2 = app_ctx.test_client()
    assert c1.post("/auth/register", json={"username": "relogin.user", "password": "Password123!"}).status_code == 201
    assert c1.post("/auth/login", json={"username": "relogin.user", "password": "Password123!"}).status_code == 200
    assert c2.post("/auth/login", json={"username": "relogin.user", "password": "Password123!"}).status_code == 200

    devs = c1.get("/api/devices").get_json()
    remote = next(d for d in devs if not d["is_current"])
    assert c1.post(f"/api/devices/{remote['id']}/revoke").status_code == 200

    # Protected API endpoint still returns 401 session_revoked on revoked client c2
    blocked = c2.get("/api/dashboard/summary")
    assert blocked.status_code == 401
    assert blocked.get_json().get("session_revoked") is True

    # Even if c2 still carries a revoked cookie, GET / and POST /auth/login work cleanly
    with c2.session_transaction() as sess:
        sess["user_id"] = 1
        sess["device_session_id"] = "stale-revoked-token"
    assert c2.get("/").status_code == 200

    with c2.session_transaction() as sess:
        sess["user_id"] = 1
        sess["device_session_id"] = "stale-revoked-token"
    relogin = c2.post("/auth/login", json={"username": "relogin.user", "password": "Password123!"})
    assert relogin.status_code == 200
    assert relogin.get_json()["user"]["username"] == "relogin.user"
    assert c2.get("/api/dashboard/summary").status_code == 200
