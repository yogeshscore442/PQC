import base64
import os
import tempfile
import uuid

import pytest

from app import create_app, db, socketio
from app.models import GroupChat

SAMPLE_PNG_B64 = (
    "data:image/png;base64,"
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
SAMPLE_PNG_B64_2 = (
    "data:image/png;base64,"
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEklEQVR42mP8z8BQzwAEjDAGACcBA/+8xK4AAAAASUVORK5CYII="
)


@pytest.fixture(scope="module")
def app_ctx():
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_db.close()
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_db.name}",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-v15-group-secret",
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.engine.dispose()
    if os.path.exists(tmp_db.name):
        try:
            os.remove(tmp_db.name)
        except OSError:
            pass


def _reg_and_login(app_obj, username: str, display_name: str, remote_ip: str):
    c = app_obj.test_client()
    pw = "Quantum#Group992!Test"
    env = {"REMOTE_ADDR": remote_ip}
    r1 = c.post(
        "/auth/register",
        json={"username": username, "display_name": display_name, "password": pw},
        environ_base=env,
    )
    assert r1.status_code == 201, r1.get_data(as_text=True)
    r2 = c.post(
        "/auth/login",
        json={"username": username, "password": pw},
        environ_base=env,
    )
    assert r2.status_code == 200, r2.get_data(as_text=True)
    return c, r2.get_json()["user"]


def test_group_creator_only_avatar_and_non_member_acl(app_ctx):
    tag = uuid.uuid4().hex[:6]
    c_alice, alice = _reg_and_login(app_ctx, f"grp_alice_{tag}", "Alice Creator", "10.91.1.1")
    c_bob, bob = _reg_and_login(app_ctx, f"grp_bob_{tag}", "Bob Member", "10.91.1.2")
    c_eve, _eve = _reg_and_login(app_ctx, f"grp_eve_{tag}", "Eve Outsider", "10.91.1.3")

    res = c_alice.post(
        "/api/groups",
        json={"name": "Quantum Core", "members": [bob["id"]], "avatar_data": SAMPLE_PNG_B64},
    )
    assert res.status_code == 201, res.get_data(as_text=True)
    grp = res.get_json()
    gid = grp["id"]
    assert grp["admin_id"] == alice["id"]
    assert grp["avatar_url"].startswith(f"/api/groups/{gid}/avatar?v=")

    # Member can view avatar; outsider gets 403
    assert c_bob.get(f"/api/groups/{gid}/avatar").status_code == 200
    assert c_eve.get(f"/api/groups/{gid}/avatar").status_code == 403

    # Non-creator member (Bob) MUST be blocked with 403 when attempting to change group image
    bob_try = c_bob.post(f"/api/groups/{gid}/avatar", json={"avatar_data": SAMPLE_PNG_B64_2})
    assert bob_try.status_code == 403
    assert "creator" in bob_try.get_json()["error"].lower()

    # Creator (Alice) updates group image cleanly and broadcasts group_updated
    s_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    s_bob.get_received()
    alice_up = c_alice.post(f"/api/groups/{gid}/avatar", json={"avatar_data": SAMPLE_PNG_B64_2})
    assert alice_up.status_code == 200
    up_json = alice_up.get_json()
    assert up_json["avatar_data"] == SAMPLE_PNG_B64_2
    bob_evs = s_bob.get_received()
    assert any(e["name"] == "group_updated" and e["args"][0]["group_id"] == gid for e in bob_evs)

    # Creator removes group image cleanly
    rm = c_alice.post(f"/api/groups/{gid}/avatar", json={"avatar_data": ""})
    assert rm.status_code == 200
    assert rm.get_json()["avatar_url"] == ""
    assert c_bob.get(f"/api/groups/{gid}/avatar").status_code == 404


def test_group_unread_counts_sender_profiles_and_multiparty_handshake(app_ctx):
    tag = uuid.uuid4().hex[:6]
    c_alice, alice = _reg_and_login(app_ctx, f"mp_alice_{tag}", "Alice Prime", "10.92.1.1")
    c_bob, bob = _reg_and_login(app_ctx, f"mp_bob_{tag}", "Bob Sync", "10.92.1.2")
    c_carol, carol = _reg_and_login(app_ctx, f"mp_carol_{tag}", "Carol Lab", "10.92.1.3")

    # Alice uploads custom profile avatar
    assert c_alice.post("/auth/profile", json={"avatar_data": SAMPLE_PNG_B64, "display_name": "Alice Prime"}).status_code == 200

    res = c_alice.post("/api/groups", json={"name": "PQC Multi-Party", "members": [bob["id"], carol["id"]]})
    assert res.status_code == 201
    gid = res.get_json()["id"]

    s_alice = socketio.test_client(app_ctx, flask_test_client=c_alice)
    s_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    s_carol = socketio.test_client(app_ctx, flask_test_client=c_carol)
    s_alice.get_received()
    s_bob.get_received()
    s_carol.get_received()

    # 1. Non-admin member Bob clicks Execute Handshake -> MUST broadcast group_handshake_established to ALL members
    s_bob.emit("initiate_group_handshake", {"group_id": gid, "mode": "Hybrid", "nist_level": 5})
    for sock in (s_alice, s_bob, s_carol):
        evs = sock.get_received()
        hs_evs = [e["args"][0] for e in evs if e["name"] == "group_handshake_established"]
        assert len(hs_evs) == 1
        assert hs_evs[0]["group_id"] == gid
        assert hs_evs[0]["kem_alg"] == "ML-KEM-1024"
        assert set(hs_evs[0]["synced_member_ids"]) == {alice["id"], bob["id"], carol["id"]}

    # 2. All 3 members send messages concurrently without needing manual join_group first
    s_alice.emit("send_group_message", {"group_id": gid, "message": "Hello from Alice", "sequence_number": 1})
    s_bob.emit("send_group_message", {"group_id": gid, "message": "Hi Alice & Carol!", "sequence_number": 1})
    s_carol.emit("send_group_message", {"group_id": gid, "message": "All three talking live!", "sequence_number": 1})

    carol_msgs = [e["args"][0] for e in s_carol.get_received() if e["name"] == "receive_group_message"]
    assert len(carol_msgs) == 3
    alice_frame = next(m for m in carol_msgs if m["sender_id"] == alice["id"])
    assert alice_frame["sender_display_name"] == "Alice Prime"
    assert alice_frame["sender_username"] == alice["username"]
    assert alice_frame["sender_avatar_data"] == SAMPLE_PNG_B64
    assert alice_frame["sender_avatar_url"].startswith(f"/api/users/{alice['id']}/avatar")

    # 3. Unread notification counts: Carol has 2 unread (from Alice + Bob, excluding her own)
    carol_groups = c_carol.get("/api/groups").get_json()
    grp_for_carol = next(g for g in carol_groups if g["id"] == gid)
    assert grp_for_carol["unread_count"] == 2
    assert grp_for_carol["session"]["secured"] is True

    # Dashboard unread_messages also counts unread group messages
    dash_carol = c_carol.get("/api/dashboard/summary").get_json()
    assert dash_carol["unread_messages"] >= 2

    # 4. Opening group history enriches sender avatars AND resets Carol's unread count to 0
    hist = c_carol.get(f"/api/chat/history?group_id={gid}").get_json()
    assert len(hist) == 3
    assert [m["decrypted_content"] for m in hist] == [
        "Hello from Alice",
        "Hi Alice & Carol!",
        "All three talking live!",
    ]
    assert hist[0]["sender_display_name"] == "Alice Prime"
    assert hist[0]["sender_avatar_data"] == SAMPLE_PNG_B64

    carol_groups_after = c_carol.get("/api/groups").get_json()
    assert next(g for g in carol_groups_after if g["id"] == gid)["unread_count"] == 0
