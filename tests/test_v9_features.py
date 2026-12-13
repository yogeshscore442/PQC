"""Tests for QUANT v9 features: signed peer profile sync, vault-first file sharing ACLs, and /auth/me key lock status."""

from __future__ import annotations

import io
import json
import os
import tempfile
import uuid

import pytest

from app import create_app
from app.models import User, db


@pytest.fixture
def client():
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_db.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{tmp_db.name}"
    os.environ["TESTING"] = "1"

    app = create_app()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    with app.test_client() as test_client:
        yield test_client, app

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


def test_profile_avatar_and_bio_sync_across_peers(client):
    _, app = client
    tag = uuid.uuid4().hex[:8]
    u_alice = f"v9_alice_{tag}"
    u_bob = f"v9_bob_{tag}"
    alice, _ = _reg_and_login(app, u_alice)
    bob, _ = _reg_and_login(app, u_bob)

    # /auth/me reports keys unlocked cleanly
    me = alice.get("/auth/me")
    assert me.status_code == 200
    assert me.get_json()["keys_unlocked"] is True

    # Reject non-image avatar schemes (e.g. XSS svg or javascript)
    bad = alice.post("/auth/profile", json={"avatar_data": "data:image/svg+xml;base64,PHN2Zz4="})
    assert bad.status_code == 400

    thumb = "data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA="
    upd = alice.post("/auth/profile", json={
        "display_name": "Alice Q",
        "bio": "ML-DSA Verified Researcher",
        "avatar_data": thumb,
        "profile_sig_b64": "dGVzdC1zaWc=",
    })
    assert upd.status_code == 200, upd.get_data(as_text=True)
    uj = upd.get_json()["user"]
    assert uj["display_name"] == "Alice Q"
    assert uj["bio"] == "ML-DSA Verified Researcher"
    assert uj["avatar_data"] == thumb
    assert uj["profile_version"] >= 2

    # Peer (Bob) fetches /api/users and sees Alice's updated avatar, display_name & bio
    peers_res = bob.get("/api/users")
    assert peers_res.status_code == 200
    alice_entry = next(u for u in peers_res.get_json() if u["username"] == u_alice)
    assert alice_entry["display_name"] == "Alice Q"
    assert alice_entry["bio"] == "ML-DSA Verified Researcher"
    assert alice_entry["avatar_data"] == thumb


def test_vault_first_file_sharing_acl(client):
    _, app = client
    tag = uuid.uuid4().hex[:8]
    alice, _ = _reg_and_login(app, f"v9_va_{tag}")
    bob, bob_login = _reg_and_login(app, f"v9_vb_{tag}")
    eve, _ = _reg_and_login(app, f"v9_ve_{tag}")
    bob_id = bob_login["user"]["id"]

    # Alice uploads a file into her File Wallet
    up = alice.post(
        "/api/files/upload",
        data={
            "file": (io.BytesIO(b"Confidential PQC Architecture Spec v9"), "spec_v9.txt"),
            "hash_algo": "sha3_512",
        },
        content_type="multipart/form-data",
    )
    assert up.status_code == 201, up.get_data(as_text=True)
    file_id = up.get_json()["attachment"]["id"]

    # Before sharing, Bob & Eve are strictly denied
    assert bob.get(f"/api/files/download/{file_id}").status_code == 403
    assert eve.get(f"/api/files/download/{file_id}").status_code == 403

    # Alice authorizes share of the encrypted vault file to Bob
    sh = alice.post("/api/files/share", json={"file_id": file_id, "peer_id": bob_id})
    assert sh.status_code == 200, sh.get_data(as_text=True)
    assert sh.get_json()["shared"] is True

    # Bob can now download & decrypt; Eve remains strictly denied
    bob_dl = bob.get(f"/api/files/download/{file_id}")
    assert bob_dl.status_code == 200
    assert bob_dl.data == b"Confidential PQC Architecture Spec v9"
    assert eve.get(f"/api/files/download/{file_id}").status_code == 403
