import base64
import json
import os
import shutil
import subprocess
import pytest

from app import create_app, db, socketio
from app.chat.events import attack_counters, captured_packets_buffer
from app.models import AuditLog, Message, User


@pytest.fixture
def app_ctx():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "WTF_CSRF_ENABLED": False,
        "SECRET_KEY": "test-e2ee-secret",
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def _valid_public_bundle():
    return {
        "suite": "Browser-Hybrid-X25519+ML-KEM-1024+ML-DSA-87+AES-256-GCM",
        "x25519_public_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
        "mlkem1024_public_b64": base64.b64encode(os.urandom(1568)).decode("ascii"),
        "mldsa87_public_b64": base64.b64encode(os.urandom(2592)).decode("ascii"),
        "fingerprint": "ABCD 1234 5678 90EF 1122 3344 5566 7788",
        "published_at": "2026-12-09T15:00:00.000Z",
    }


def test_e2ee_public_directory_rejects_private_keys_and_bad_lengths(app_ctx):
    client = app_ctx.test_client()
    r = client.post("/auth/register", json={"username": "alice", "password": "password123"})
    assert r.status_code == 201
    assert client.post("/auth/login", json={"username": "alice", "password": "password123"}).status_code == 200

    # Reject private key material (top-level and nested)
    bad_bundle = _valid_public_bundle()
    bad_bundle["mlkemSecret"] = base64.b64encode(os.urandom(32)).decode("ascii")
    res_priv = client.post("/api/keys/e2ee_bundle", json={"e2ee_public_bundle": bad_bundle})
    assert res_priv.status_code == 400
    assert "private key" in res_priv.get_json()["error"].lower()

    bad_nested = _valid_public_bundle()
    bad_nested["meta"] = {"x25519_private_b64": "leak"}
    res_nested = client.post("/api/keys/e2ee_bundle", json={"e2ee_public_bundle": bad_nested})
    assert res_nested.status_code == 400

    # Reject invalid key lengths
    bad_len = _valid_public_bundle()
    bad_len["x25519_public_b64"] = base64.b64encode(os.urandom(16)).decode("ascii")
    res_len = client.post("/api/keys/e2ee_bundle", json={"e2ee_public_bundle": bad_len})
    assert res_len.status_code == 400

    # Accept valid public-only bundle
    good_bundle = _valid_public_bundle()
    res_ok = client.post("/api/keys/e2ee_bundle", json={"e2ee_public_bundle": good_bundle})
    assert res_ok.status_code == 200

    # Verify directory & chat info expose only public keys
    dir_res = client.get("/api/keys/directory")
    assert dir_res.status_code == 200
    alice_entry = next(u for u in dir_res.get_json() if u["username"] == "alice")
    assert alice_entry["has_e2ee_bundle"] is True
    assert alice_entry["e2ee_suite"] == good_bundle["suite"]


def test_register_accepts_public_bundle_and_blocks_private_key(app_ctx):
    client = app_ctx.test_client()
    bad_bundle = _valid_public_bundle()
    bad_bundle["privateKey"] = "should-fail"
    res_bad = client.post("/auth/register", json={
        "username": "mallory",
        "password": "password123",
        "e2ee_public_bundle": bad_bundle,
    })
    assert res_bad.status_code == 400

    good_bundle = _valid_public_bundle()
    res_ok = client.post("/auth/register", json={
        "username": "carol",
        "password": "password123",
        "e2ee_public_bundle": good_bundle,
    })
    assert res_ok.status_code == 201
    with app_ctx.app_context():
        carol = User.query.filter_by(username="carol").first()
        assert carol is not None
        stored = json.loads(carol.e2ee_public_bundle_json)
        assert stored["x25519_public_b64"] == good_bundle["x25519_public_b64"]


def test_zero_knowledge_e2ee_relay_and_tamper_alert(app_ctx):
    c_alice = app_ctx.test_client()
    c_bob = app_ctx.test_client()

    assert c_alice.post("/auth/register", json={"username": "alice", "password": "password123"}).status_code == 201
    assert c_bob.post("/auth/register", json={"username": "bob", "password": "password123"}).status_code == 201

    assert c_alice.post("/auth/login", json={"username": "alice", "password": "password123"}).status_code == 200
    assert c_bob.post("/auth/login", json={"username": "bob", "password": "password123"}).status_code == 200

    alice_id = c_alice.get("/auth/me").get_json()["user"]["id"]
    bob_id = c_bob.get("/auth/me").get_json()["user"]["id"]

    s_alice = socketio.test_client(app_ctx, flask_test_client=c_alice)
    s_bob = socketio.test_client(app_ctx, flask_test_client=c_bob)
    s_alice.emit("register_session", {"user_id": alice_id})
    s_bob.emit("register_session", {"user_id": bob_id})
    s_alice.get_received()
    s_bob.get_received()

    # Reject any plaintext leakage on E2EE relay
    s_alice.emit("send_message", {
        "peer_id": bob_id,
        "encrypted_payload": "Y2lwaGVydGV4dA==",
        "kem_ciphertext_b64": "a2VtY3Q=",
        "iv": "MTIzNDU2Nzg5MDEy",
        "auth_tag": "dGFnMTIzNDU2Nzg5MA==",
        "signature": "c2ln",
        "signature_type": "ML-DSA-87",
        "sequence_number": 1,
        "mode": "Hybrid",
        "timestamp": "2026-12-09T15:01:00.000Z",
        "is_e2ee": True,
        "message": "LEAKED PLAINTEXT",
    })
    err_ev = next((e for e in s_alice.get_received() if e["name"] == "error"), None)
    assert err_ev is not None

    captured_packets_buffer.clear()
    # Valid ciphertext-only E2EE frame
    ts = "2026-12-09T15:02:00.000Z"
    ct_b64 = base64.b64encode(b"opaque-ciphertext-bytes").decode("ascii")
    kem_ct_b64 = base64.b64encode(os.urandom(1568)).decode("ascii")
    iv_b64 = base64.b64encode(os.urandom(12)).decode("ascii")
    tag_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
    sig_b64 = base64.b64encode(os.urandom(64)).decode("ascii")

    s_alice.emit("send_message", {
        "peer_id": bob_id,
        "encrypted_payload": ct_b64,
        "kem_ciphertext_b64": kem_ct_b64,
        "iv": iv_b64,
        "auth_tag": tag_b64,
        "signature": sig_b64,
        "signature_type": "ML-DSA-87",
        "sequence_number": 1,
        "mode": "Hybrid",
        "timestamp": ts,
        "is_e2ee": True,
    })

    bob_events = s_bob.get_received()
    recv_ev = next((e for e in bob_events if e["name"] == "receive_message"), None)
    assert recv_ev is not None
    msg_payload = recv_ev["args"][0]
    assert msg_payload["is_e2ee"] is True
    assert msg_payload["encrypted_payload"] == ct_b64
    assert msg_payload["kem_ciphertext_b64"] == kem_ct_b64
    assert msg_payload["iv"] == iv_b64
    assert msg_payload["signature"] == sig_b64
    assert msg_payload["timestamp"] == ts
    assert "decrypted_content" not in msg_payload

    # History returns ciphertext + kem_ciphertext_b64 + client timestamp with decrypted_content=None
    hist = c_bob.get(f"/api/chat/history?peer_id={alice_id}").get_json()
    assert len(hist) == 1
    assert hist[0]["is_e2ee"] is True
    assert hist[0]["kem_ciphertext_b64"] == kem_ct_b64
    assert hist[0]["timestamp"] == ts
    assert hist[0]["decrypted_content"] is None

    # Captured packet telemetry stores zero plaintext
    assert len(captured_packets_buffer) >= 1
    assert captured_packets_buffer[0]["is_e2ee"] is True
    assert "plaintext_content" not in captured_packets_buffer[0]

    # Recipient tamper alert endpoint records blocked attempt
    before_blocked = attack_counters["blocked"]
    t_res = c_bob.post("/api/chat/e2ee_tamper_alert", json={
        "sender_id": alice_id,
        "message_id": msg_payload["id"],
        "sequence_number": 1,
    })
    assert t_res.status_code == 200
    assert attack_counters["blocked"] == before_blocked + 1
    with app_ctx.app_context():
        audit = AuditLog.query.filter_by(action="Tamper Attack Blocked (Client ML-DSA)").first()
        assert audit is not None
        assert audit.result == "BLOCKED"


def test_browser_e2ee_crypto_and_pre_decryption_mldsa_block():
    """Executes e2ee_client.js + noble-pq.min.js under Node WebCrypto to verify full E2EE & 1-byte tamper block."""
    if not shutil.which("node"):
        pytest.skip("Node.js not installed")

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    noble_path = os.path.join(repo_root, "app", "static", "js", "vendor", "noble-pq.min.js")
    fb_path = os.path.join(repo_root, "app", "static", "js", "vendor", "webcrypto-fallback.js")
    e2ee_path = os.path.join(repo_root, "app", "static", "js", "e2ee_client.js")

    script = f"""
const fs = require('fs');
const vm = require('vm');
const crypto = require('crypto');

let decryptCalls = 0;
const wrappedSubtle = new Proxy(crypto.webcrypto.subtle, {{
  get(target, prop) {{
    if (prop === 'decrypt') {{
      return (...args) => {{
        decryptCalls++;
        return target.decrypt(...args);
      }};
    }}
    const val = target[prop];
    return typeof val === 'function' ? val.bind(target) : val;
  }}
}});

const ctx = {{
  console,
  crypto: {{
    getRandomValues: (arr) => crypto.webcrypto.getRandomValues(arr),
    subtle: wrappedSubtle,
  }},
  Uint8Array, Uint32Array, DataView, Math, TextEncoder, TextDecoder, Map, Set, JSON, Error, Promise, BigInt, Array, String, Number, Boolean,
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
}};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync({json.dumps(noble_path)}, 'utf8'), ctx);
vm.runInContext(fs.readFileSync({json.dumps(fb_path)}, 'utf8'), ctx);
vm.runInContext(fs.readFileSync({json.dumps(e2ee_path)}, 'utf8'), ctx);

(async () => {{
  const E2EE = ctx.QuantE2EE;
  const alicePub = await E2EE.prepareRegistrationPublicBundle('alice');
  const bobPub = await E2EE.prepareRegistrationPublicBundle('bob');

  // Verify public bundle contains NO private/secret keys
  for (const k of Object.keys(alicePub)) {{
    if (/priv|secret/i.test(k)) throw new Error('Private key exposed in public bundle: ' + k);
  }}
  if (Buffer.from(alicePub.x25519_public_b64, 'base64').length !== 32) throw new Error('Bad X25519 pub size');
  if (Buffer.from(alicePub.mlkem1024_public_b64, 'base64').length !== 1568) throw new Error('Bad ML-KEM pub size');
  if (Buffer.from(alicePub.mldsa87_public_b64, 'base64').length !== 2592) throw new Error('Bad ML-DSA pub size');

  const pkg = await E2EE.encryptAndSignMessage({{
    senderUsername: 'alice',
    senderId: 10,
    receiverId: 20,
    peerBundle: bobPub,
    plaintext: 'Confidential Post-Quantum Payload',
    sequenceNumber: 1,
    timestamp: '2026-12-09T15:05:00.000Z',
  }});
  if (Buffer.from(pkg.iv, 'base64').length !== 12) throw new Error('Nonce must be 96 bits');

  // 1. Tamper 1 byte of ciphertext BEFORE delivery -> ML-DSA MUST block before subtle.decrypt is ever called!
  const tampered = {{ ...pkg, encrypted_payload: E2EE.tamperCiphertextOneByte(pkg.encrypted_payload) }};
  const blockedRes = await E2EE.verifyAndDecryptMessage({{
    receiverUsername: 'bob',
    receiverId: 20,
    senderBundle: alicePub,
    pkg: tampered,
  }});
  if (!blockedRes.blocked || blockedRes.verified !== false) throw new Error('Tamper was not blocked');
  if (blockedRes.error !== 'Tampered Message / Signature Verification Failed') throw new Error('Unexpected alert message');
  if (decryptCalls !== 0) throw new Error('AES-GCM decrypt was called despite failed ML-DSA signature!');

  // 2. Untampered message verifies ML-DSA and decrypts exact plaintext
  const okRes = await E2EE.verifyAndDecryptMessage({{
    receiverUsername: 'bob',
    receiverId: 20,
    senderBundle: alicePub,
    pkg,
  }});
  if (!okRes.verified || okRes.plaintext !== 'Confidential Post-Quantum Payload') throw new Error('Decrypt mismatch');
  if (decryptCalls !== 1) throw new Error('Expected exactly 1 AES-GCM decrypt call on valid message');

  // 3. Simulate plain HTTP LAN IP context (no crypto.subtle) using QuantCryptoFallback
  const lanCtx = {{
    console,
    crypto: {{ getRandomValues: (arr) => crypto.webcrypto.getRandomValues(arr) }},
    Uint8Array, Uint32Array, DataView, Math, TextEncoder, TextDecoder, Map, Set, JSON, Error, Promise, BigInt, Array, String, Number, Boolean,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  }};
  lanCtx.window = lanCtx;
  vm.createContext(lanCtx);
  vm.runInContext(fs.readFileSync({json.dumps(noble_path)}, 'utf8'), lanCtx);
  vm.runInContext(fs.readFileSync({json.dumps(fb_path)}, 'utf8'), lanCtx);
  vm.runInContext(fs.readFileSync({json.dumps(e2ee_path)}, 'utf8'), lanCtx);

  const lanBobPub = await lanCtx.QuantE2EE.prepareRegistrationPublicBundle('lan_bob');
  const pkgFromLocalhostToLan = await E2EE.encryptAndSignMessage({{
    senderUsername: 'alice',
    senderId: 10,
    receiverId: 30,
    peerBundle: lanBobPub,
    plaintext: 'LAN HTTP Interop Message!',
    sequenceNumber: 2,
    timestamp: '2026-12-09T15:06:00.000Z',
  }});
  const lanDec = await lanCtx.QuantE2EE.verifyAndDecryptMessage({{
    receiverUsername: 'lan_bob',
    receiverId: 30,
    senderBundle: alicePub,
    pkg: pkgFromLocalhostToLan,
  }});
  if (!lanDec.verified || lanDec.plaintext !== 'LAN HTTP Interop Message!') throw new Error('LAN fallback interop failed');

  console.log('NODE_E2EE_OK');
}})().catch((e) => {{
  console.error(e);
  process.exit(1);
}});
"""
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Node E2EE verification failed:\n{proc.stdout}\n{proc.stderr}"
    assert "NODE_E2EE_OK" in proc.stdout


def test_nestack_security_hardening_controls(app_ctx):
    client = app_ctx.test_client()

    # 1. Health endpoint & Server banner / security headers
    h = client.get("/health")
    assert h.status_code == 200
    assert h.get_json()["status"] == "ok"
    assert h.headers.get("Server") == "QUANT-PQC"
    assert h.headers.get("X-Permitted-Cross-Domain-Policies") == "none"

    # 2. Privilege escalation rejection (403) & schema tampering rejection (400)
    r_priv = client.post("/auth/register", json={
        "username": "esc_user",
        "password": "password123",
        "role": "admin",
    })
    assert r_priv.status_code == 403
    assert "privilege escalation" in r_priv.get_json()["error"].lower()

    r_extra = client.post("/auth/register", json={
        "username": "extra_user",
        "password": "password123",
        "unexpected_field": 123,
    })
    assert r_extra.status_code == 400

    r_null = client.post("/auth/register", json={
        "username": "bad\x00user",
        "password": "password123",
    })
    assert r_null.status_code in (400, 403)

    # 3. Cache-Control: no-store & global JSON 404 on API routes
    nf = client.get("/api/nonexistent_endpoint")
    assert nf.status_code == 404
    assert nf.is_json
    assert nf.headers.get("Cache-Control") == "no-store"

    # 4. Atomic brute-force lockout & Retry-After header
    assert client.post("/auth/register", json={"username": "locktarget", "password": "password123"}).status_code == 201
    for _ in range(7):
        res_fail = client.post("/auth/login", json={"username": "locktarget", "password": "wrongpassword"})
        assert res_fail.status_code == 401
    res_locked = client.post("/auth/login", json={"username": "locktarget", "password": "wrongpassword"})
    assert res_locked.status_code == 429
    assert int(res_locked.headers.get("Retry-After", "0")) > 0
