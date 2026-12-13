import base64
import os
import tempfile
import uuid

import pytest

from app import create_app, db, socketio


_TINY_PNG_DATA_URL = (
    "data:image/png;base64,"
    + base64.b64encode(
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\rIDATx\x9cc```\xf8\x0f\x00"
        b"\x01\x04\x01\x00\x18\xdd\x8d\xb1\x00\x00\x00\x00IEND\xaeB`\x82"
    ).decode("ascii")
)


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
    pw = "Quantum#Avatar9921!"
    env = {"REMOTE_ADDR": remote_ip}
    reg = c.post("/auth/register", json={"username": username, "password": pw}, environ_base=env)
    assert reg.status_code == 201, reg.get_data(as_text=True)
    log = c.post("/auth/login", json={"username": username, "password": pw}, environ_base=env)
    assert log.status_code == 200, log.get_data(as_text=True)
    data = log.get_json()
    uid = data["user"]["id"]
    csrf = data["csrf_token"]
    return c, uid, csrf, data


def test_avatar_persistence_isolation_and_realtime_sync(app_ctx):
    tag = uuid.uuid4().hex[:8]
    u_a = f"ava_{tag}"
    u_b = f"avb_{tag}"

    client_a, uid_a, csrf_a, login_a = _register_and_login(app_ctx, u_a, "10.88.1.11")
    client_b, uid_b, _csrf_b, login_b = _register_and_login(app_ctx, u_b, "10.88.1.12")

    assert login_a["user"]["avatar_url"] == ""
    assert login_b["user"]["avatar_url"] == ""

    sock_b = socketio.test_client(app_ctx, flask_test_client=client_b)
    sock_b.get_received()

    # 1. Account A updates avatar & display name on backend DB
    up = client_a.post(
        "/auth/profile",
        json={"display_name": "Captain Alice", "avatar_data": _TINY_PNG_DATA_URL},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert up.status_code == 200
    up_user = up.get_json()["user"]
    assert up_user["user_id"] == uid_a
    assert f"/api/users/{uid_a}/avatar?v=" in up_user["avatar_url"]
    assert int(up_user["avatar_updated_at"]) > 0

    # 2. Peer B receives real-time PROFILE_UPDATED event with cache-busted avatar_url
    events_b = sock_b.get_received()
    prof_ev = [e["args"][0] for e in events_b if e["name"] == "PROFILE_UPDATED" and e["args"][0]["user_id"] == uid_a]
    assert len(prof_ev) == 1
    assert prof_ev[0]["display_name"] == "Captain Alice"
    assert prof_ev[0]["avatar_url"] == up_user["avatar_url"]

    # 3. Directory API (/api/users), /api/chat/info peer endpoint, and binary avatar serve persisted avatar ONLY for A
    dir_b = client_b.get("/api/users").get_json()
    row_a = next(u for u in dir_b if u["id"] == uid_a)
    assert row_a["avatar_url"] == up_user["avatar_url"]

    chat_info_a = client_b.get(f"/api/chat/info?peer_id={uid_a}").get_json()
    assert chat_info_a["display_name"] == "Captain Alice"
    assert chat_info_a["avatar_url"] == up_user["avatar_url"]
    assert int(chat_info_a["avatar_updated_at"]) == int(up_user["avatar_updated_at"])

    img_res = client_b.get(up_user["avatar_url"])
    assert img_res.status_code == 200
    assert img_res.mimetype == "image/png"

    # 4. Fresh login / /auth/me on Account B must NEVER inherit Account A's avatar
    me_b = client_b.get("/auth/me").get_json()
    assert me_b["user"]["id"] == uid_b
    assert me_b["user"]["avatar_data"] == ""
    assert me_b["user"]["avatar_url"] == ""
    assert client_b.get(f"/api/users/{uid_b}/avatar").status_code == 404

    # 5. Fresh login from another device onto Account A fetches Account A's saved avatar from DB
    client_a2 = app_ctx.test_client()
    log_a2 = client_a2.post(
        "/auth/login",
        json={"username": u_a, "password": "Quantum#Avatar9921!"},
        environ_base={"REMOTE_ADDR": "10.88.1.13"},
    )
    assert log_a2.status_code == 200
    u_a2 = log_a2.get_json()["user"]
    assert u_a2["avatar_url"] == up_user["avatar_url"]

    # 6. Group member API includes avatar_url for members
    grp = client_a.post(
        "/api/groups",
        json={"name": f"SyncGrp_{tag}", "members": [uid_b]},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert grp.status_code == 201
    grps = client_b.get("/api/groups").get_json()
    target_g = next(g for g in grps if g["id"] == grp.get_json()["id"])
    grp_a = next(m for m in target_g["members"] if m["id"] == uid_a)
    grp_b = next(m for m in target_g["members"] if m["id"] == uid_b)
    assert grp_a["avatar_url"] == up_user["avatar_url"]
    assert grp_b["avatar_url"] == ""

    sock_b.disconnect()


def test_wallet_custom_filename_upload_and_allowlist(app_ctx):
    import io
    import json

    tag = uuid.uuid4().hex[:8]
    u = f"wname_{tag}"
    client, _uid, csrf, _login = _register_and_login(app_ctx, u, "10.88.2.21")

    # 1. Custom base name without extension preserves original extension (.txt)
    up1 = client.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"ciphertext-blob-1"), "draft_notes.txt"),
            "custom_filename": "Quarter 4 Secret Brief",
            "client_e2ee": "1",
            "encrypted_file_key": json.dumps({"v": "client-mlkem1024-v1", "aad_name": "Quarter 4 Secret Brief.txt"}),
            "iv": base64.b64encode(b"123456789012").decode("ascii"),
            "auth_tag": base64.b64encode(b"1234567890123456").decode("ascii"),
            "sha3_digest": "SHA256:abc",
            "original_size": "17",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert up1.status_code == 201, up1.get_data(as_text=True)
    att1 = up1.get_json()["attachment"]
    assert att1["filename"] == "Quarter_4_Secret_Brief.txt"
    assert att1["is_client_e2ee"] is True

    meta1 = client.get(f"/api/files/e2ee_meta/{att1['id']}")
    assert meta1.status_code == 200
    meta1_json = meta1.get_json()
    assert meta1_json["filename"] == "Quarter_4_Secret_Brief.txt"
    assert json.loads(meta1_json["encrypted_file_key"])["aad_name"] == "Quarter 4 Secret Brief.txt"

    # 2. Explicit custom extension in allowlist works
    up2 = client.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"hello plaintext bytes"), "notes.txt"),
            "custom_filename": "renamed_report.md",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert up2.status_code == 201, up2.get_data(as_text=True)
    assert up2.get_json()["attachment"]["filename"] == "renamed_report.md"

    # 3. Attempting to rename extension to disallowed executable (.exe) is strictly blocked
    up3 = client.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"hello"), "safe.txt"),
            "custom_filename": "payload.exe",
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert up3.status_code == 400
    assert "allowlist" in up3.get_json()["error"].lower()
