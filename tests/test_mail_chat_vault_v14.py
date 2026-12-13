import io
import json
import os
import tempfile
import pytest

from app import create_app, db
from app.models import Attachment, Email


@pytest.fixture
def app_ctx(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test_v14.db'}",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-v14-secret-key-quant",
        "UPLOAD_FOLDER": str(uploads),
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
    assert reg.status_code == 201, reg.get_json()
    log = client.post("/auth/login", json={"username": username, "password": pw})
    assert log.status_code == 200, log.get_json()
    uid = client.get("/auth/me").get_json()["user"]["id"]
    return client, uid


def test_file_wallet_rename_and_idor_protection(app_ctx):
    c_alice, _ = _register_and_login(app_ctx, "alice_vault")
    c_bob, _ = _register_and_login(app_ctx, "bob_vault")

    up = c_alice.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"Confidential PQC PDF Bytes"), "original_report.pdf"),
            "custom_filename": "original_report.pdf",
            "client_e2ee": "1",
            "encrypted_file_key": json.dumps({"v": "client-mlkem1024-v1", "aad_name": "original_report.pdf"}),
            "iv": "dGVzdGl2MTIzNA==",
            "auth_tag": "dGVzdHRhZzEyMzQ=",
            "sha3_digest": "SHA256:abcd",
            "cipher_suite": "ML-KEM-1024 + AES-256-GCM",
            "original_size": "26",
        },
        content_type="multipart/form-data",
    )
    assert up.status_code == 201, up.get_json()
    file_id = up.get_json()["attachment"]["id"]

    # Bob cannot rename Alice's file (IDOR guard)
    r_idor = c_bob.patch(f"/api/files/rename/{file_id}", json={"filename": "hacked.pdf"})
    assert r_idor.status_code == 403

    # Alice renames cleanly (also preserves extension if omitted)
    r_ok = c_alice.patch(f"/api/files/rename/{file_id}", json={"filename": "renamed_board_deck"})
    assert r_ok.status_code == 200, r_ok.get_json()
    att_json = r_ok.get_json()["attachment"]
    assert att_json["filename"] == "renamed_board_deck.pdf"

    # Disallowed extension blocked
    r_bad_ext = c_alice.patch(f"/api/files/rename/{file_id}", json={"filename": "shell.exe"})
    assert r_bad_ext.status_code == 400

    # Alice still downloads encrypted bytes & list shows new name
    lst = c_alice.get("/api/files/list").get_json()
    assert any(f["id"] == file_id and f["filename"] == "renamed_board_deck.pdf" for f in lst)
    dl = c_alice.get(f"/api/files/download/{file_id}")
    assert dl.status_code == 200
    assert dl.data == b"Confidential PQC PDF Bytes"


def test_mail_drafts_attachments_folders_and_phishing_guard(app_ctx):
    c_alice, alice_id = _register_and_login(app_ctx, "alice_mail")
    c_bob, bob_id = _register_and_login(app_ctx, "bob_mail")

    # 1. Alice uploads a File Wallet attachment (client E2EE simulation)
    up = c_alice.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"EncryptedVaultPayload"), "contract_v2.pdf"),
            "custom_filename": "contract_v2.pdf",
            "client_e2ee": "1",
            "encrypted_file_key": json.dumps({"v": "client-mlkem1024-v1", "aad_name": "contract_v2.pdf"}),
            "iv": "dGVzdGl2MTIzNA==",
            "auth_tag": "dGVzdHRhZzEyMzQ=",
            "sha3_digest": "SHA256:abcd",
            "cipher_suite": "ML-KEM-1024 + AES-256-GCM",
            "original_size": "21",
        },
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    att_id = up.get_json()["attachment"]["id"]

    # 2. Auto-save Drafts (create & update in place)
    d1 = c_alice.post("/api/mail/drafts", json={
        "recipient_email": "bob_mail@pqc.local",
        "subject": "Draft Contract",
        "body": "Work in progress",
        "attachment_ids": [att_id],
    })
    assert d1.status_code == 200, d1.get_json()
    draft_id = d1.get_json()["draft_id"]

    d2 = c_alice.post("/api/mail/drafts", json={
        "draft_id": draft_id,
        "recipient_email": "bob_mail@pqc.local",
        "subject": "Final Contract Review",
        "body": "Please review attached contract.",
        "attachment_ids": [att_id],
    })
    assert d2.status_code == 200
    assert d2.get_json()["draft_id"] == draft_id

    drafts = c_alice.get("/api/mail/drafts").get_json()
    assert len(drafts) == 1
    assert drafts[0]["subject"] == "Final Contract Review"
    assert len(drafts[0]["attachments"]) == 1

    # 3. Default Outbound Phishing Detection blocks suspicious mails
    scan_bad = c_alice.post("/api/security/inspect-mail", json={
        "recipient_email": "bob_mail@pqc.local",
        "subject": "URGENT Action Needed",
        "body": "Verify your password at https://paypa1.com/signin immediately!",
    })
    assert scan_bad.status_code == 403
    assert scan_bad.get_json()["code"] == "PHISHING_BLOCKED"

    send_bad = c_alice.post("/api/mail/send", json={
        "recipient_email": "bob_mail@pqc.local",
        "subject": "Wallet Verification",
        "body": "Please send your 12-word seed phrase to verify your wallet now.",
    })
    assert send_bad.status_code == 403
    assert send_bad.get_json()["code"] == "PHISHING_BLOCKED"

    # 4. Send valid draft with File Wallet attachment & zero-knowledge share grant
    peer_wrap = json.dumps({"v": "client-peer-mlkem1024-v1", "aad_name": "contract_v2.pdf"})
    sent_res = c_alice.post("/api/mail/send", json={
        "recipient_email": "bob_mail@pqc.local",
        "subject": "Final Contract Review",
        "body": "Clean confidential PQC mail with attachment.",
        "attachment_ids": [att_id],
        "shared_key_wraps": {str(att_id): peer_wrap},
        "draft_id": draft_id,
    })
    assert sent_res.status_code == 201, sent_res.get_json()
    mail_id = sent_res.get_json()["email_id"]

    # Draft moved out of Drafts -> appears in Sent & Bob's Inbox
    assert c_alice.get("/api/mail/drafts").get_json() == []
    assert len(c_alice.get("/api/mail/sent").get_json()) == 1
    bob_inbox = c_bob.get("/api/mail/inbox").get_json()
    assert len(bob_inbox) == 1
    assert bob_inbox[0]["id"] == mail_id
    assert len(bob_inbox[0]["attachments"]) == 1

    # Bob is authorized to fetch wrapped metadata & download encrypted attachment
    meta_bob = c_bob.get(f"/api/files/e2ee_meta/{att_id}")
    assert meta_bob.status_code == 200
    assert "client-peer-mlkem1024-v1" in meta_bob.get_json()["encrypted_file_key"]
    dl_bob = c_bob.get(f"/api/files/download/{att_id}")
    assert dl_bob.status_code == 200
    assert dl_bob.data == b"EncryptedVaultPayload"

    # 5. Archive -> Unarchive -> Trash -> Restore -> Permanent Delete isolation
    arch = c_bob.post(f"/api/mail/{mail_id}/archive", json={"archived": True})
    assert arch.status_code == 200
    assert c_bob.get("/api/mail/inbox").get_json() == []
    assert len(c_bob.get("/api/mail/archived").get_json()) == 1
    # Alice's Sent still intact!
    assert len(c_alice.get("/api/mail/sent").get_json()) == 1

    tr = c_bob.post(f"/api/mail/{mail_id}/trash")
    assert tr.status_code == 200
    assert c_bob.get("/api/mail/archived").get_json() == []
    assert len(c_bob.get("/api/mail/trash").get_json()) == 1

    rst = c_bob.post(f"/api/mail/{mail_id}/restore")
    assert rst.status_code == 200
    assert c_bob.get("/api/mail/trash").get_json() == []
    assert len(c_bob.get("/api/mail/inbox").get_json()) == 1

    c_bob.post(f"/api/mail/{mail_id}/trash")
    perm = c_bob.delete(f"/api/mail/{mail_id}/permanent")
    assert perm.status_code == 200
    assert c_bob.get("/api/mail/trash").get_json() == []
    assert c_bob.get("/api/mail/inbox").get_json() == []
    # Alice's Sent still preserved until Alice purges too
    assert len(c_alice.get("/api/mail/sent").get_json()) == 1
