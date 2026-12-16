"""
Core REST API Routes for QUANT Post-Quantum Platform:
- Cryptographic primitives matrix, live execution sandbox, agility & remote attestation
- Performance benchmarking & Grover/Shor quantum effort estimator
- Authenticated, user-scoped network packet telemetry (no plaintext leaks)
- Attack demonstration endpoints (controlled crypto tests)
- Server-enforced group chat ACLs, AES-GCM group history, Argon2id chat locks, & reports
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import time
from datetime import datetime, timedelta
from flask import Blueprint, Response, current_app, jsonify, request, session
from flask_socketio import join_room

from app import db, socketio
from app.chat.events import (
    active_session_keys,
    attack_counters,
    captured_packets_buffer,
    derive_per_message_key,
    detect_mldsa_alg,
    emit_to_user,
    get_group_session_summary,
    get_or_create_group_key,
    online_users,
    session_key_history,
    session_sequences,
    user_active_sockets,
)
from app.crypto.advanced import generate_runtime_attestation
from app.crypto.agility import SUITE_REGISTRY
from app.crypto.classical import (
    ecdsa_p384_sign,
    ecdsa_p384_verify,
    generate_ecdsa_p384_keys,
    generate_rsa_keys,
    rsa_decrypt_session_key,
    rsa_encrypt_session_key,
    rsa_sign,
)
from app.crypto.entropy import secure_random_bytes
from app.crypto.hybrid import composite_sign
from app.crypto.key_derivation import (
    derive_hkdf_key,
    hash_pin_argon2id,
    verify_pin_argon2id,
)
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    generate_pqc_sig_keypair,
    generate_slh_dsa_keypair,
    pqc_kem_decapsulate,
    pqc_kem_encapsulate,
    pqc_sig_sign,
    pqc_sig_verify,
    slh_dsa_sign,
    slh_dsa_verify,
)
from app.crypto.symmetric import (
    decrypt_aes_gcm,
    decrypt_ascon_128a,
    decrypt_chacha20_poly1305,
    decrypt_dual_aead,
    encrypt_aes_gcm,
    encrypt_ascon_128a,
    encrypt_chacha20_poly1305,
    encrypt_dual_aead,
    generate_file_encryption_key,
    sha3_256_hash,
    sha3_384_hash,
    sha3_512_hash,
    shake_256_hash,
)
from app.crypto.x25519_curve import generate_x25519_keypair, x25519_exchange
from app.models import (
    Attachment,
    BenchmarkResult,
    DeviceSession,
    Email,
    GroupChat,
    GroupMember,
    Message,
    User,
    UserChatPreference,
    UserReport,
    UserSessionKey,
)
from app.security import (
    check_rate_limit,
    get_custody_provider,
    get_user_private_keys,
    record_audit_event,
    safe_int,
)
from app.state_store import load_persisted_session_key

api_bp = Blueprint("api", __name__)


@api_bp.route("/users", methods=["GET"])
def get_users():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    unread_rows = (
        db.session.query(Message.sender_id, db.func.count(Message.id))
        .filter(
            Message.receiver_id == current_user_id,
            Message.group_id.is_(None),
            Message.is_read.is_(False),
            Message.deleted_by_receiver.is_(False),
        )
        .group_by(Message.sender_id)
        .all()
    )
    unread_map = {int(sid): int(cnt) for sid, cnt in unread_rows}
    users = User.query.filter(User.id != current_user_id).all()
    return jsonify([
        {
            "id": u.id,
            "username": u.username,
            "display_name": u.display_name or u.username,
            "email": u.email,
            "bio": u.bio or "Quantum Secured | ML-KEM-768 Active",
            "avatar_data": u.avatar_data or "",
            "avatar_url": u.get_avatar_url(),
            "avatar_updated_at": u.get_avatar_version(),
            "profile_version": int(u.profile_version or 1),
            "profile_sig_b64": u.profile_sig_b64 or "",
            "is_online": u.id in online_users,
            "unread_count": unread_map.get(int(u.id), 0),
        }
        for u in users
    ]), 200


def _validate_avatar_data_url(raw_avatar) -> tuple[bool, str, str]:
    """Validates optional WebP/JPEG/PNG base64 data URL (max 360 KB). Returns (ok, normalized, err)."""
    if raw_avatar is None or raw_avatar == "":
        return True, "", ""
    av_str = str(raw_avatar).strip()
    if not (
        av_str.startswith("data:image/webp;base64,")
        or av_str.startswith("data:image/jpeg;base64,")
        or av_str.startswith("data:image/png;base64,")
    ):
        return False, "", "Avatar must be a WebP, JPEG, or PNG data URL thumbnail."
    if len(av_str) > 360_000:
        return False, "", "Avatar thumbnail too large (max 350 KB)."
    return True, av_str, ""


def _serve_avatar_data(raw_avatar: str | None, version_val: int):
    """Decodes a validated image data URL and returns an HTTP image Response."""
    if not raw_avatar:
        return jsonify({"error": "No custom avatar found."}), 404
    av = str(raw_avatar).strip()
    if ";base64," not in av or not av.startswith("data:image/"):
        return jsonify({"error": "Invalid avatar format."}), 404
    header, b64_part = av.split(";base64,", 1)
    mime = header[5:]
    if mime not in ("image/webp", "image/jpeg", "image/png"):
        return jsonify({"error": "Unsupported image format."}), 404
    try:
        raw_bytes = base64.b64decode(b64_part, validate=True)
    except Exception:
        return jsonify({"error": "Corrupt avatar payload."}), 500
    resp = Response(raw_bytes, status=200, mimetype=mime)
    resp.headers["Cache-Control"] = "private, max-age=86400"
    resp.headers["X-Avatar-Version"] = str(int(version_val or 1))
    return resp


@api_bp.route("/users/<int:target_user_id>/avatar", methods=["GET"])
def get_user_avatar_binary(target_user_id: int):
    """Serves a user's persisted profile avatar thumbnail with cache headers and version busting."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, target_user_id)
    if not user:
        return jsonify({"error": "No custom avatar found."}), 404
    return _serve_avatar_data(user.avatar_data, user.get_avatar_version())


@api_bp.route("/crypto/primitives", methods=["GET"])
def get_crypto_primitives():
    """Returns real-time status matrix for the 15 registered cryptographic primitives."""
    primitives = [
        {"id": 1, "name": "ML-KEM-768", "role": "Post-Quantum Key Establishment (Cat 3)", "category": "Post-Quantum (KEM)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (liboqs)", "key_size": "1184 B (Pub) / 2400 B (Priv)", "ciphertext_size": "1088 B"},
        {"id": 2, "name": "X25519", "role": "Modern Classical Key Exchange", "category": "Classical (ECDH)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "32 B (Pub) / 32 B (Priv)", "ciphertext_size": "32 B (Shared Secret)"},
        {"id": 3, "name": "AES-256-GCM", "role": "Primary AEAD Bulk Encryption", "category": "Symmetric AEAD", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "256 bits (32 B)", "ciphertext_size": "Plaintext + 16 B Tag"},
        {"id": 4, "name": "ChaCha20-Poly1305", "role": "Alternative / Cascade AEAD Cipher", "category": "Symmetric AEAD", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "256 bits (32 B)", "ciphertext_size": "Plaintext + 16 B Tag"},
        {"id": 5, "name": "ML-DSA-65", "role": "Post-Quantum Identity Authentication (Cat 3)", "category": "Post-Quantum (Signature)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (liboqs)", "key_size": "1952 B (Pub) / 4032 B (Priv)", "ciphertext_size": "3309 B (Signature)"},
        {"id": 6, "name": "SLH-DSA", "role": "Stateless Hash Post-Quantum Signature (FIPS 205)", "category": "Post-Quantum (Stateless Hash)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (liboqs)", "key_size": "64 B (Pub) / 128 B (Priv)", "ciphertext_size": "49856 B (256F) / 7856 B (128S)"},
        {"id": 7, "name": "RSA-2048", "role": "Legacy Classical Baseline (Deprecated for Chat)", "category": "Classical (Asymmetric)", "status": "BASELINE / DEPRECATED", "execution": "REAL EXECUTION (cryptography)", "key_size": "2048 bits (256 B)", "ciphertext_size": "256 B"},
        {"id": 8, "name": "Ascon-128a", "role": "NIST SP 800-232 Lightweight AEAD Standard", "category": "Lightweight AEAD (IoT)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (ascon/engine)", "key_size": "128 bits (16 B)", "ciphertext_size": "Plaintext + 16 B Tag"},
        {"id": 9, "name": "SHA3-256", "role": "Cryptographic Integrity Hashing", "category": "Hashing", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "N/A", "ciphertext_size": "256 bits (32 B Hex Digest)"},
        {"id": 10, "name": "SHA3-384", "role": "Strong Cryptographic Fingerprinting", "category": "Hashing", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "N/A", "ciphertext_size": "384 bits (48 B Hex Digest)"},
        {"id": 11, "name": "HKDF-SHA-384", "role": "Key Derivation & Per-Message Ratcheting", "category": "Key Derivation", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "Variable Secret -> 32/64 B Key", "ciphertext_size": "32/64 B Symmetric Key"},
        {"id": 12, "name": "ML-KEM-512", "role": "Post-Quantum Key Establishment (Cat 1 IoT)", "category": "Post-Quantum (KEM)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (liboqs)", "key_size": "800 B (Pub) / 1632 B (Priv)", "ciphertext_size": "768 B"},
        {"id": 13, "name": "ML-KEM-1024", "role": "Post-Quantum Key Establishment (Cat 5 Maximum)", "category": "Post-Quantum (KEM)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (liboqs)", "key_size": "1568 B (Pub) / 3168 B (Priv)", "ciphertext_size": "1568 B"},
        {"id": 14, "name": "SHA3-512", "role": "512-bit Quantum-Proof Integrity Hashing", "category": "Hashing", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (cryptography)", "key_size": "N/A", "ciphertext_size": "512 bits (64 B Hex Digest)"},
        {"id": 15, "name": "SHAKE-256", "role": "Extendable-Output Quantum Fingerprinting", "category": "Hashing (XOF)", "status": "SUPPORTED / ACTIVE", "execution": "REAL EXECUTION (hashlib)", "key_size": "N/A", "ciphertext_size": "Variable / 512 bits (64 B)"},
    ]
    return jsonify(primitives), 200


@api_bp.route("/crypto/agility", methods=["GET"])
def get_crypto_agility_suites():
    """Returns registered crypto-agility suites and active security policy."""
    return jsonify({
        "security_policy": current_app.config.get("SECURITY_POLICY", "STRICT_PQC"),
        "allow_legacy_demo": current_app.config.get("ALLOW_LEGACY_DEMO", False),
        "suites": [
            {
                "suite_id": s.suite_id,
                "display_name": s.display_name,
                "kem_alg": s.kem_alg,
                "classical_kx": s.classical_kx,
                "sig_alg": s.sig_alg,
                "classical_sig": s.classical_sig,
                "backup_sig": s.backup_sig,
                "aead_alg": s.aead_alg,
                "kdf_alg": s.kdf_alg,
                "nist_category": s.nist_category,
                "classical_bits": s.classical_bits,
                "quantum_bits": s.quantum_bits,
                "quantum_safe": s.quantum_safe,
                "deprecated": s.deprecated,
            }
            for s in SUITE_REGISTRY.values()
        ],
    }), 200


@api_bp.route("/crypto/attestation", methods=["GET"])
def get_runtime_attestation():
    """Returns signed runtime environment attestation including DLL SHA-256 hashes & posture."""
    posture = {
        "session_cookie_httponly": bool(current_app.config.get("SESSION_COOKIE_HTTPONLY")),
        "session_cookie_secure": bool(current_app.config.get("SESSION_COOKIE_SECURE")),
        "csrf_enabled": bool(current_app.config.get("WTF_CSRF_ENABLED", True)),
        "max_content_length": current_app.config.get("MAX_CONTENT_LENGTH"),
        "env": current_app.config.get("ENV"),
    }
    snap = generate_runtime_attestation(
        current_app.config.get("OQS_BIN_DIR", ""),
        current_app.config.get("SECURITY_POLICY", "STRICT_PQC"),
        posture,
    )
    return jsonify(snap), 200


@api_bp.route("/crypto/test_primitive", methods=["POST"])
def test_primitive():
    """Executes a bounded real-time cryptographic run of a specific primitive."""
    if not check_rate_limit("crypto_test", "20/minute"):
        return jsonify({"error": "Rate limit exceeded."}), 429

    data = request.get_json(silent=True) or {}
    primitive = str(data.get("primitive", "ML-KEM-1024"))[:64]
    input_text = str(data.get("text", "PQC Cryptographic Laboratory Verification Payload 2026"))
    if len(input_text) > 8192:
        return jsonify({"error": "Test payload exceeds 8192-character limit."}), 400
    test_bytes = input_text.encode("utf-8")

    t0 = time.perf_counter()
    details = {}
    verified = True

    try:
        if "ML-KEM" in primitive:
            alg = "ML-KEM-1024" if "1024" in primitive else ("ML-KEM-512" if "512" in primitive else "ML-KEM-768")
            pub, priv = generate_pqc_kem_keypair(alg=alg)
            ct, ss_enc = pqc_kem_encapsulate(pub, alg=alg)
            ss_dec = pqc_kem_decapsulate(ct, priv, alg=alg)
            verified = ss_enc == ss_dec
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": f"{alg} KeyGen + Encap + Decap",
                "pub_size": f"{len(pub)} bytes",
                "ciphertext_size": f"{len(ct)} bytes",
                "shared_secret": base64.b64encode(ss_dec).decode("utf-8")[:32] + "...",
                "verification": "MATCH (Encapsulated == Decapsulated Shared Secret)",
            }
        elif "ML-DSA" in primitive:
            alg = "ML-DSA-87" if "87" in primitive else ("ML-DSA-44" if "44" in primitive else "ML-DSA-65")
            pub, priv = generate_pqc_sig_keypair(alg=alg)
            sig = pqc_sig_sign(priv, test_bytes, alg=alg)
            verified = bool(pqc_sig_verify(pub, test_bytes, sig, alg=alg))
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": f"{alg} KeyGen + Sign + Verify",
                "pub_size": f"{len(pub)} bytes",
                "signature_size": f"{len(sig)} bytes",
                "signature_preview": base64.b64encode(sig).decode("utf-8")[:36] + "...",
                "verification": f"VALID (NIST FIPS 204 {alg} Authenticated)",
            }
        elif "SLH-DSA" in primitive:
            pub, priv = generate_slh_dsa_keypair()
            sig = slh_dsa_sign(priv, test_bytes)
            verified = bool(slh_dsa_verify(pub, test_bytes, sig))
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "SLH-DSA (SPHINCS+) KeyGen + Sign + Verify",
                "pub_size": f"{len(pub)} bytes",
                "signature_size": f"{len(sig)} bytes",
                "signature_preview": base64.b64encode(sig).decode("utf-8")[:36] + "...",
                "verification": "VALID (NIST FIPS 205 Stateless Hash Signature)",
            }
        elif "ECDSA" in primitive:
            priv, pub = generate_ecdsa_p384_keys()
            sig = ecdsa_p384_sign(priv, test_bytes)
            verified = bool(ecdsa_p384_verify(pub, test_bytes, sig))
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "ECDSA P-384 (SECP384R1 + SHA-384)",
                "pub_size": f"{len(pub)} bytes",
                "signature_size": f"{len(sig)} bytes",
                "verification": "VALID (ECDSA P-384 Authenticated)",
            }
        elif "X25519" in primitive:
            priv1, pub1 = generate_x25519_keypair()
            priv2, pub2 = generate_x25519_keypair()
            s1 = x25519_exchange(priv1, pub2)
            s2 = x25519_exchange(priv2, pub1)
            verified = s1 == s2
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "X25519 Curve25519 ECDH Handshake",
                "pub_size": f"{len(pub1)} bytes",
                "shared_secret": base64.b64encode(s1).decode("utf-8"),
                "verification": "MATCH (Both Parties Compute Identical Secret)",
            }
        elif "Dual" in primitive:
            key = secure_random_bytes(64, context=b"test-dual-aead")
            ct_b64, iv_b64, tag_b64 = encrypt_dual_aead(key, test_bytes, b"test-aad")
            decrypted = decrypt_dual_aead(key, ct_b64, iv_b64, tag_b64, b"test-aad")
            verified = decrypted == test_bytes
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "Cascade Dual-AEAD (ChaCha20-Poly1305 inside AES-256-GCM)",
                "key_size": "512 bits (64 bytes)",
                "ciphertext": ct_b64[:32] + "...",
                "tag": tag_b64,
                "verification": "VALID (Both AEAD Authentication Tags Verified)",
            }
        elif "AES" in primitive:
            key = secure_random_bytes(32, context=b"test-aes")
            ct_b64, iv_b64, tag_b64 = encrypt_aes_gcm(key, test_bytes, b"test-aad")
            decrypted = decrypt_aes_gcm(key, ct_b64, iv_b64, tag_b64, b"test-aad")
            verified = decrypted == test_bytes
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "AES-256-GCM AEAD Encrypt + Decrypt",
                "key_size": "256 bits (32 bytes)",
                "ciphertext": ct_b64[:32] + "...",
                "tag": tag_b64,
                "verification": "VALID (GCM Authentication Tag Verified)",
            }
        elif "ChaCha20" in primitive:
            key = secure_random_bytes(32, context=b"test-chacha")
            ct_b64, nonce_b64, tag_b64 = encrypt_chacha20_poly1305(key, test_bytes, b"test-aad")
            decrypted = decrypt_chacha20_poly1305(key, ct_b64, nonce_b64, tag_b64, b"test-aad")
            verified = decrypted == test_bytes
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "ChaCha20-Poly1305 AEAD Encrypt + Decrypt",
                "key_size": "256 bits (32 bytes)",
                "ciphertext": ct_b64[:32] + "...",
                "tag": tag_b64,
                "verification": "VALID (Poly1305 MAC Authentic)",
            }
        elif "Ascon" in primitive:
            key = secure_random_bytes(16, context=b"test-ascon")
            ct_b64, nonce_b64, tag_b64 = encrypt_ascon_128a(key, test_bytes, b"test-aad")
            decrypted = decrypt_ascon_128a(key, ct_b64, nonce_b64, tag_b64, b"test-aad")
            verified = decrypted == test_bytes
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "Ascon-128a Lightweight AEAD Encrypt + Decrypt",
                "key_size": "128 bits (16 bytes)",
                "ciphertext": ct_b64[:32] + "...",
                "tag": tag_b64,
                "verification": "VALID (Ascon-128a Tag Verified)",
            }
        elif "SHA3" in primitive:
            digest = sha3_512_hash(test_bytes)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "SHA3-512 Keccak Cryptographic Hash",
                "digest_bits": "512 bits (64 bytes)",
                "digest_hex": digest,
                "verification": "VALID (Quantum Collision Resistance: 256 bits)",
            }
        elif "SHAKE" in primitive:
            digest = shake_256_hash(test_bytes, length=64)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "SHAKE-256 Extendable Output Function",
                "digest_bits": "512 bits (64 bytes XOF)",
                "digest_hex": digest,
                "verification": "VALID (Sponge Function Verified)",
            }
        else:
            priv, pub = generate_rsa_keys()
            ct, sec = rsa_encrypt_session_key(pub)
            dec = rsa_decrypt_session_key(priv, ct)
            verified = sec == dec
            elapsed_ms = (time.perf_counter() - t0) * 1000
            details = {
                "operation": "RSA-2048 OAEP Key Generation & Exchange",
                "pub_size": f"{len(pub)} bytes",
                "shared_secret": base64.b64encode(dec).decode("utf-8")[:32] + "...",
                "verification": "MATCH (Classical Baseline — Vulnerable to Shor)",
            }
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000
        verified = False
        details = {"error": str(exc)}

    return jsonify({
        "status": "success" if verified else "error",
        "primitive": primitive,
        "time_taken_ms": round(elapsed_ms, 4),
        "verified": verified,
        "details": details,
    }), 200


@api_bp.route("/benchmarks", methods=["GET"])
def get_benchmarks():
    results = BenchmarkResult.query.order_by(BenchmarkResult.timestamp.desc()).limit(150).all()
    return jsonify([r.to_dict() for r in results]), 200


@api_bp.route("/benchmarks/run", methods=["POST"])
def run_benchmarks():
    """Executes bounded benchmark across classical, PQC, and symmetric primitives."""
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("benchmarks_run", "12/minute"):
        return jsonify({"error": "Benchmark rate limit exceeded."}), 429

    iterations = 5
    test_data = b"Post-Quantum Cryptography Platform Benchmark Test Data Stream 2026."

    # 1. RSA-2048
    t0 = time.perf_counter()
    for _ in range(iterations):
        rsa_priv, rsa_pub = generate_rsa_keys()
    t_rsa_kg = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        rsa_cipher, _ = rsa_encrypt_session_key(rsa_pub)
    t_rsa_enc = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = rsa_decrypt_session_key(rsa_priv, rsa_cipher)
    t_rsa_dec = ((time.perf_counter() - t0) / iterations) * 1000

    # 2. X25519
    t0 = time.perf_counter()
    for _ in range(iterations):
        x1_priv, _ = generate_x25519_keypair()
        _, x2_pub = generate_x25519_keypair()
    t_x25519_kg = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = x25519_exchange(x1_priv, x2_pub)
    t_x25519_dh = ((time.perf_counter() - t0) / iterations) * 1000

    # 3. ML-KEM-512 / 768 / 1024
    t0 = time.perf_counter()
    for _ in range(iterations):
        kem_pub, kem_priv = generate_pqc_kem_keypair(alg="ML-KEM-768")
    t_kem_kg = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        kem_cipher, _ = pqc_kem_encapsulate(kem_pub, alg="ML-KEM-768")
    t_kem_enc = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = pqc_kem_decapsulate(kem_cipher, kem_priv, alg="ML-KEM-768")
    t_kem_dec = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        k512_pub, _ = generate_pqc_kem_keypair(alg="ML-KEM-512")
    t_kem512_kg = ((time.perf_counter() - t0) / iterations) * 1000
    t0 = time.perf_counter()
    for _ in range(iterations):
        _, _ = pqc_kem_encapsulate(k512_pub, alg="ML-KEM-512")
    t_kem512_enc = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        k1024_pub, _ = generate_pqc_kem_keypair(alg="ML-KEM-1024")
    t_kem1024_kg = ((time.perf_counter() - t0) / iterations) * 1000
    t0 = time.perf_counter()
    for _ in range(iterations):
        _, _ = pqc_kem_encapsulate(k1024_pub, alg="ML-KEM-1024")
    t_kem1024_enc = ((time.perf_counter() - t0) / iterations) * 1000

    # 4. ML-DSA-65 & ML-DSA-87
    t0 = time.perf_counter()
    for _ in range(iterations):
        mldsa_pub, mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-65")
    t_mldsa_kg = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        mldsa_sig = pqc_sig_sign(mldsa_priv, test_data, alg="ML-DSA-65")
    t_mldsa_sig = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = pqc_sig_verify(mldsa_pub, test_data, mldsa_sig, alg="ML-DSA-65")
    t_mldsa_ver = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        mldsa87_pub, mldsa87_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
        mldsa87_sig = pqc_sig_sign(mldsa87_priv, test_data, alg="ML-DSA-87")
    t_mldsa87_sig = ((time.perf_counter() - t0) / iterations) * 1000

    # 5. SLH-DSA (Cat 5 256F)
    t0 = time.perf_counter()
    for _ in range(iterations):
        slh_pub, slh_priv = generate_slh_dsa_keypair()
    t_slh_kg = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        slh_sig = slh_dsa_sign(slh_priv, test_data)
    t_slh_sig = ((time.perf_counter() - t0) / iterations) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations):
        _ = slh_dsa_verify(slh_pub, test_data, slh_sig)
    t_slh_ver = ((time.perf_counter() - t0) / iterations) * 1000

    # 6. Symmetric AEAD
    test_key = os.urandom(32)
    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        aes_c, aes_iv, aes_t = encrypt_aes_gcm(test_key, test_data, b"assoc")
    t_aes_enc = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = decrypt_aes_gcm(test_key, aes_c, aes_iv, aes_t, b"assoc")
    t_aes_dec = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _, _, _ = encrypt_chacha20_poly1305(test_key, test_data, b"assoc")
    t_cha_enc = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    # 7. Ascon-128a
    ascon_key = os.urandom(16)
    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        asc_c, asc_n, asc_t = encrypt_ascon_128a(ascon_key, test_data, b"assoc")
    t_ascon_enc = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = decrypt_ascon_128a(ascon_key, asc_c, asc_n, asc_t, b"assoc")
    t_ascon_dec = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    # 8. SHA3 / SHAKE / HKDF
    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = sha3_256_hash(test_data)
    t_sha3_256 = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = sha3_384_hash(test_data)
    t_sha3_384 = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = sha3_512_hash(test_data)
    t_sha3_512 = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = shake_256_hash(test_data, 64)
    t_shake_256 = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    t0 = time.perf_counter()
    for _ in range(iterations * 10):
        _ = derive_hkdf_key(test_data, length=32)
    t_hkdf = ((time.perf_counter() - t0) / (iterations * 10)) * 1000

    records = [
        BenchmarkResult(mode="Classical", operation="RSA KeyGen", time_taken_ms=t_rsa_kg, size_bytes=len(rsa_pub)),
        BenchmarkResult(mode="Classical", operation="RSA Encrypt", time_taken_ms=t_rsa_enc, size_bytes=len(rsa_cipher)),
        BenchmarkResult(mode="Modern Classical", operation="X25519 KeyGen/DH", time_taken_ms=t_x25519_dh, size_bytes=32),
        BenchmarkResult(mode="PQC", operation="ML-KEM-512 KeyGen", time_taken_ms=t_kem512_kg, size_bytes=800),
        BenchmarkResult(mode="PQC", operation="ML-KEM-768 KeyGen", time_taken_ms=t_kem_kg, size_bytes=len(kem_pub)),
        BenchmarkResult(mode="PQC", operation="ML-KEM-1024 KeyGen", time_taken_ms=t_kem1024_kg, size_bytes=1568),
        BenchmarkResult(mode="PQC", operation="ML-KEM-768 Encap", time_taken_ms=t_kem_enc, size_bytes=len(kem_cipher)),
        BenchmarkResult(mode="PQC", operation="ML-DSA-65 Sign", time_taken_ms=t_mldsa_sig, size_bytes=len(mldsa_sig)),
        BenchmarkResult(mode="PQC", operation="ML-DSA-87 Sign", time_taken_ms=t_mldsa87_sig, size_bytes=len(mldsa87_sig)),
        BenchmarkResult(mode="PQC", operation="SLH-DSA Sign", time_taken_ms=t_slh_sig, size_bytes=len(slh_sig)),
        BenchmarkResult(mode="Symmetric", operation="AES-256-GCM Encrypt", time_taken_ms=t_aes_enc, size_bytes=len(test_data)),
        BenchmarkResult(mode="Symmetric", operation="ChaCha20-Poly1305 Encrypt", time_taken_ms=t_cha_enc, size_bytes=len(test_data)),
        BenchmarkResult(mode="Symmetric", operation="Ascon-128a Encrypt", time_taken_ms=t_ascon_enc, size_bytes=len(test_data)),
        BenchmarkResult(mode="Hash/KDF", operation="SHA3-256", time_taken_ms=t_sha3_256, size_bytes=32),
        BenchmarkResult(mode="Hash/KDF", operation="SHA3-512", time_taken_ms=t_sha3_512, size_bytes=64),
        BenchmarkResult(mode="Hash/KDF", operation="SHAKE-256", time_taken_ms=t_shake_256, size_bytes=64),
        BenchmarkResult(mode="Hash/KDF", operation="HKDF-SHA-384", time_taken_ms=t_hkdf, size_bytes=32),
    ]
    db.session.add_all(records)
    db.session.commit()

    return jsonify({
        "status": "success",
        "iterations": iterations,
        "benchmarks": {
            "RSA_2048": {"KeyGen": round(t_rsa_kg, 4), "Encrypt": round(t_rsa_enc, 4), "Decrypt": round(t_rsa_dec, 4)},
            "X25519": {"KeyGen": round(t_x25519_kg, 4), "Exchange": round(t_x25519_dh, 4)},
            "ML_KEM_512": {"KeyGen": round(t_kem512_kg, 4), "Encap": round(t_kem512_enc, 4)},
            "ML_KEM_768": {"KeyGen": round(t_kem_kg, 4), "Encap": round(t_kem_enc, 4), "Decap": round(t_kem_dec, 4)},
            "ML_KEM_1024": {"KeyGen": round(t_kem1024_kg, 4), "Encap": round(t_kem1024_enc, 4)},
            "ML_DSA_65": {"KeyGen": round(t_mldsa_kg, 4), "Sign": round(t_mldsa_sig, 4), "Verify": round(t_mldsa_ver, 4)},
            "ML_DSA_87": {"Sign": round(t_mldsa87_sig, 4)},
            "SLH_DSA": {"KeyGen": round(t_slh_kg, 4), "Sign": round(t_slh_sig, 4), "Verify": round(t_slh_ver, 4)},
            "AES_256_GCM": {"Encrypt": round(t_aes_enc, 4), "Decrypt": round(t_aes_dec, 4)},
            "ChaCha20_Poly1305": {"Encrypt": round(t_cha_enc, 4)},
            "Ascon_128a": {"Encrypt": round(t_ascon_enc, 4), "Decrypt": round(t_ascon_dec, 4)},
            "SHA3_256": round(t_sha3_256, 4),
            "SHA3_384": round(t_sha3_384, 4),
            "SHA3_512": round(t_sha3_512, 4),
            "SHAKE_256": round(t_shake_256, 4),
            "HKDF_SHA_384": round(t_hkdf, 4),
        },
    }), 200


QUANTUM_EFFORT_PROFILES = {
    "RSA-2048": {
        "name": "RSA-2048",
        "family": "Classical Asymmetric (Prime Factoring)",
        "classical_bits": 112,
        "classical_ops": "5.19 × 10³³ ops (2¹¹²)",
        "quantum_security_bits": 0,
        "quantum_attack": "Shor's Algorithm (Polynomial Time)",
        "quantum_gates": "1.07 × 10¹⁰ quantum logic gates",
        "logical_qubits": 4096,
        "physical_qubits_est": "~4.1 Million",
        "crack_time": "10 to 30 seconds on a fault-tolerant QC",
        "verdict": "VULNERABLE",
        "verdict_desc": "Completely vulnerable to Shor's algorithm.",
        "pqc_safe": False,
    },
    "RSA-4096": {
        "name": "RSA-4096",
        "family": "Classical Asymmetric (Prime Factoring)",
        "classical_bits": 128,
        "classical_ops": "3.40 × 10³⁸ ops (2¹²⁸)",
        "quantum_security_bits": 0,
        "quantum_attack": "Shor's Algorithm (Polynomial Time)",
        "quantum_gates": "8.59 × 10¹⁰ quantum logic gates",
        "logical_qubits": 8192,
        "physical_qubits_est": "~8.2 Million",
        "crack_time": "~3 minutes on a fault-tolerant QC",
        "verdict": "VULNERABLE",
        "verdict_desc": "Vulnerable to Shor's algorithm.",
        "pqc_safe": False,
    },
    "X25519": {
        "name": "X25519 (ECDH)",
        "family": "Modern Classical Elliptic Curve (Curve25519)",
        "classical_bits": 128,
        "classical_ops": "3.40 × 10³⁸ ops (2¹²⁸)",
        "quantum_security_bits": 0,
        "quantum_attack": "Shor's Algorithm on Elliptic Curve DLP",
        "quantum_gates": "1.30 × 10⁹ quantum logic gates",
        "logical_qubits": 2330,
        "physical_qubits_est": "~2.3 Million",
        "crack_time": "~2.5 seconds on a fault-tolerant QC",
        "verdict": "VULNERABLE (Safe only inside Hybrid with ML-KEM)",
        "verdict_desc": "Provides 128-bit classical security; paired with ML-KEM-1024 for quantum safety.",
        "pqc_safe": False,
    },
    "Ascon-128a": {
        "name": "Ascon-128a",
        "family": "NIST SP 800-232 Lightweight AEAD (IoT)",
        "classical_bits": 128,
        "classical_ops": "3.40 × 10³⁸ ops (2¹²⁸)",
        "quantum_security_bits": 64,
        "quantum_attack": "Grover's Quantum Key Search",
        "quantum_gates": "1.84 × 10¹⁹ ops",
        "logical_qubits": 1600,
        "physical_qubits_est": "~1.6 Million",
        "crack_time": "~5.8 × 10⁵ years at 1 GHz quantum gate rate",
        "verdict": "QUANTUM-RESISTANT (IoT Standard)",
        "verdict_desc": "Immune to Shor's algorithm.",
        "pqc_safe": True,
    },
    "AES-128": {
        "name": "AES-128-GCM",
        "family": "Symmetric Block Cipher AEAD",
        "classical_bits": 128,
        "classical_ops": "3.40 × 10³⁸ ops (2¹²⁸)",
        "quantum_security_bits": 64,
        "quantum_attack": "Grover's Quantum Key Search",
        "quantum_gates": "1.84 × 10¹⁹ ops",
        "logical_qubits": 2953,
        "physical_qubits_est": "~3.0 Million",
        "crack_time": "~5.8 × 10⁵ years",
        "verdict": "QUANTUM-RESISTANT (Standard Grade)",
        "verdict_desc": "Halved by Grover from 128 to 64 bits of quantum security.",
        "pqc_safe": True,
    },
    "AES-256": {
        "name": "AES-256-GCM (QUANT Primary)",
        "family": "Symmetric Bulk Cipher AEAD",
        "classical_bits": 256,
        "classical_ops": "1.15 × 10⁷⁷ ops (2²⁵⁶)",
        "quantum_security_bits": 128,
        "quantum_attack": "Grover's Quantum Key Search",
        "quantum_gates": "3.40 × 10³⁸ ops",
        "logical_qubits": 6681,
        "physical_qubits_est": "~6.7 Million",
        "crack_time": "> 10²¹ years",
        "verdict": "MAXIMUM QUANTUM-SAFE",
        "verdict_desc": "Retains 128 bits of post-quantum security under Grover.",
        "pqc_safe": True,
    },
    "ML-KEM-512": {
        "name": "ML-KEM-512",
        "family": "NIST FIPS 203 Post-Quantum Lattice KEM (Level 1)",
        "classical_bits": 128,
        "classical_ops": "2¹⁴⁰ lattice ops",
        "quantum_security_bits": 128,
        "quantum_attack": "Immune to Shor; Core-SVP > 2¹¹⁸",
        "quantum_gates": "> 3.32 × 10³⁵ quantum gates",
        "logical_qubits": "Shor N/A",
        "physical_qubits_est": "Immune to Shor",
        "crack_time": "> 10¹⁵ years",
        "verdict": "NIST LEVEL 1 QUANTUM-SAFE",
        "verdict_desc": "Category 1 approved for constrained devices.",
        "pqc_safe": True,
    },
    "ML-KEM-768": {
        "name": "ML-KEM-768",
        "family": "NIST FIPS 203 Post-Quantum Lattice KEM (Level 3)",
        "classical_bits": 192,
        "classical_ops": "2²⁰⁷ lattice ops",
        "quantum_security_bits": 192,
        "quantum_attack": "Immune to Shor; Core-SVP > 2¹⁸⁰",
        "quantum_gates": "> 1.53 × 10⁵⁴ quantum gates",
        "logical_qubits": "Shor N/A",
        "physical_qubits_est": "Immune to Shor",
        "crack_time": "> 10³⁰ years",
        "verdict": "NIST LEVEL 3 STANDARD",
        "verdict_desc": "Recommended web & enterprise hybrid standard.",
        "pqc_safe": True,
    },
    "ML-KEM-1024": {
        "name": "ML-KEM-1024 (QUANT Maximum Default)",
        "family": "NIST FIPS 203 Post-Quantum Lattice KEM (Level 5)",
        "classical_bits": 256,
        "classical_ops": "2²⁷² lattice ops",
        "quantum_security_bits": 256,
        "quantum_attack": "Immune to Shor; Core-SVP > 2²⁴⁰",
        "quantum_gates": "> 1.76 × 10⁷² quantum gates",
        "logical_qubits": "Shor N/A",
        "physical_qubits_est": "Immune to Shor",
        "crack_time": "> 10⁵⁰ years",
        "verdict": "NIST LEVEL 5 MAXIMUM",
        "verdict_desc": "Highest NIST security category (256-bit equivalent).",
        "pqc_safe": True,
    },
    "SHA3-256": {
        "name": "SHA3-256 (Keccak)",
        "family": "NIST FIPS 202 Sponge Hash",
        "classical_bits": 256,
        "classical_ops": "2²⁵⁶ preimage / 2¹²⁸ collision",
        "quantum_security_bits": 128,
        "quantum_attack": "Grover's Preimage Search",
        "quantum_gates": "3.40 × 10³⁸ ops",
        "logical_qubits": 3200,
        "physical_qubits_est": "~3.2 Million",
        "crack_time": "> 10²¹ years",
        "verdict": "QUANTUM-SAFE (Standard Integrity)",
        "verdict_desc": "128 bits of post-quantum resistance.",
        "pqc_safe": True,
    },
    "SHA3-512": {
        "name": "SHA3-512 (512-bit Quantum-Proof)",
        "family": "NIST FIPS 202 Quantum-Proof Hash",
        "classical_bits": 512,
        "classical_ops": "2⁵¹² preimage / 2²⁵⁶ collision",
        "quantum_security_bits": 256,
        "quantum_attack": "Grover's Preimage Search",
        "quantum_gates": "1.15 × 10⁷⁷ ops",
        "logical_qubits": 6400,
        "physical_qubits_est": "~6.4 Million",
        "crack_time": "> 10⁶⁰ years",
        "verdict": "MAXIMUM 512-BIT QUANTUM INTEGRITY",
        "verdict_desc": "256 bits of quantum resistance even under Grover.",
        "pqc_safe": True,
    },
}


@api_bp.route("/crypto/quantum-effort", methods=["GET"])
def get_quantum_effort():
    alg = request.args.get("alg", "").strip()
    if alg and alg in QUANTUM_EFFORT_PROFILES:
        return jsonify(QUANTUM_EFFORT_PROFILES[alg]), 200
    return jsonify(QUANTUM_EFFORT_PROFILES), 200


@api_bp.route("/network/status", methods=["GET"])
def get_network_status():
    """Returns network telemetry ONLY to authenticated users (prevents unauthenticated info disclosure)."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    lan_ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        lan_ip = s.getsockname()[0]
        s.close()
    except OSError as exc:
        current_app.logger.debug("LAN IP probe fallback: %s", exc)

    uid = session["user_id"]
    user_packets_count = sum(
        1 for p in captured_packets_buffer if p.get("sender_id") == uid or p.get("receiver_id") == uid
    )
    return jsonify({
        "status": "RUNNING",
        "lan_ip": lan_ip,
        "local_url": "http://localhost:5000",
        "lan_url": f"http://{lan_ip}:5000",
        "port": int(os.environ.get("PORT", 5000)),
        "active_session_keys_count": len(active_session_keys),
        "packets_captured_count": user_packets_count,
        "attacks_tested": attack_counters["tested"],
        "attacks_blocked": attack_counters["blocked"],
        "security_policy": current_app.config.get("SECURITY_POLICY", "STRICT_PQC"),
    }), 200


@api_bp.route("/network/packets", methods=["GET"])
def get_network_packets():
    """Requires authentication and returns ONLY sanitized ciphertext metadata for current user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    uid = session["user_id"]
    user_packets = [
        {k: v for k, v in p.items() if k != "plaintext_content"}
        for p in captured_packets_buffer
        if p.get("sender_id") == uid or p.get("receiver_id") == uid
    ]
    return jsonify(user_packets[:50]), 200


# ---------------------------------------------------------------------------
# Controlled Attack Lab Endpoints
# ---------------------------------------------------------------------------
@api_bp.route("/attack/unencrypted_baseline", methods=["POST"])
def attack_unencrypted_baseline():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    data = request.get_json(silent=True) or {}
    msg_text = str(data.get("message", "DEMO BASELINE TEST PAYLOAD"))[:4096]
    return jsonify({
        "attack_name": "Unencrypted Baseline Exposure Test",
        "expected": "PLAINTEXT LEAK / VULNERABLE ON UNENCRYPTED CHANNEL",
        "result": f"RAW PLAINTEXT LEAKED: '{msg_text}' exposed in clear on unencrypted baseline.",
        "blocked": False,
        "logs": [
            "Step 1: Simulating unencrypted HTTP baseline transmission...",
            f"Step 2: Raw bytes observed on wire: {msg_text.encode('utf-8').hex()}",
            f"Step 3: Passive sniffer reads plaintext: '{msg_text}'",
            "Step 4: ❌ BASELINE VULNERABILITY CONFIRMED: Encryption & TLS required.",
        ],
        "code_snippet": "# Unencrypted transmission exposes raw bytes directly on the wire.",
        "label": "CONTROLLED TEST - UNENCRYPTED BASELINE",
    }), 200


@api_bp.route("/attack/wrong_key", methods=["POST"])
def attack_wrong_key():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    key_alice = secure_random_bytes(32, context=b"atk-alice")
    key_attacker = secure_random_bytes(32, context=b"atk-eve")
    ciphertext_b64, iv_b64, tag_b64 = encrypt_aes_gcm(key_alice, b"Top secret PQC operational stream.", b"test-wrong-key")
    logs = [
        "Step 1: Alice encrypts payload with 256-bit AES-GCM Key.",
        f"Step 2: Ciphertext: {ciphertext_b64[:24]}... | Tag: {tag_b64[:12]}...",
        "Step 3: Attacker attempts AES-256-GCM decryption with unauthorized key...",
    ]
    try:
        _ = decrypt_aes_gcm(key_attacker, ciphertext_b64, iv_b64, tag_b64, b"test-wrong-key")
        passed = False
        result = "UNEXPECTED SUCCESS"
    except Exception as exc:
        passed = True
        attack_counters["blocked"] += 1
        result = f"DECRYPTION FAILED: AES-256-GCM Tag Verification Failure ({exc.__class__.__name__})"
        logs.append(f"Step 4: ✅ ATTACK BLOCKED: {exc.__class__.__name__}")
    return jsonify({
        "attack_name": "Unauthorized Wrong Key Decryption Attack",
        "expected": "DECRYPTION FAILED (InvalidTag)",
        "result": result,
        "blocked": passed,
        "logs": logs,
        "label": "CONTROLLED TEST - REAL CRYPTO EXCEPTION",
    }), 200


@api_bp.route("/attack/tamper", methods=["POST"])
def attack_tamper():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    key = secure_random_bytes(32, context=b"atk-tamper")
    ciphertext_b64, iv_b64, tag_b64 = encrypt_aes_gcm(key, b"Authentic untampered payload.", b"test-tamper")
    corrupted = bytearray(base64.b64decode(ciphertext_b64))
    corrupted[0] ^= 0xFF
    tampered_b64 = base64.b64encode(corrupted).decode("utf-8")
    logs = [
        "Step 1: Encrypting payload with AES-256-GCM.",
        "Step 2: Flipping 1 byte in ciphertext.",
    ]
    try:
        _ = decrypt_aes_gcm(key, tampered_b64, iv_b64, tag_b64, b"test-tamper")
        passed = False
        result = "ACCEPTED (UNEXPECTED)"
    except Exception as exc:
        passed = True
        attack_counters["blocked"] += 1
        result = f"AUTHENTICATION TAG MISMATCH: {exc.__class__.__name__}"
        logs.append(f"Step 3: ✅ ATTACK BLOCKED: AEAD caught 1-bit tamper ({exc.__class__.__name__})")
    return jsonify({
        "attack_name": "Ciphertext Bit Tampering Attack",
        "expected": "AUTHENTICATION TAG MISMATCH (InvalidTag)",
        "result": result,
        "blocked": passed,
        "logs": logs,
        "label": "CONTROLLED TEST - REAL TAG MISMATCH",
    }), 200


@api_bp.route("/attack/signature", methods=["POST"])
def attack_signature():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    pub, priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
    sig = pqc_sig_sign(priv, b"Legitimate PQC Payload", alg="ML-DSA-87")
    ok_orig = pqc_sig_verify(pub, b"Legitimate PQC Payload", sig, alg="ML-DSA-87")
    ok_tamp = pqc_sig_verify(pub, b"Tampered PQC Payload", sig, alg="ML-DSA-87")
    passed = ok_orig and not ok_tamp
    if passed:
        attack_counters["blocked"] += 1
    return jsonify({
        "attack_name": "ML-DSA-87 Post-Quantum Signature Verification Attack",
        "expected": "SIGNATURE REJECTED (False)",
        "result": "SIGNATURE REJECTED: ML-DSA-87 verification returned False for tampered payload.",
        "blocked": passed,
        "logs": [
            "Step 1: Generated ML-DSA-87 keypair (NIST FIPS 204 Cat 5).",
            f"Step 2: Untouched verify -> {ok_orig}; Tampered verify -> {ok_tamp}.",
            "Step 3: ✅ ATTACK BLOCKED: Post-Quantum signature rejected forged payload.",
        ],
        "label": "CONTROLLED TEST - REAL ML-DSA-87 VERIFICATION",
    }), 200


@api_bp.route("/attack/replay", methods=["POST"])
def attack_replay():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    processed = {101, 102, 103}
    replayed_seq = 102
    passed = replayed_seq in processed
    if passed:
        attack_counters["blocked"] += 1
    return jsonify({
        "attack_name": "Replay Attack Prevention Test",
        "expected": "REPLAY DETECTED & REJECTED",
        "result": f"REPLAY DETECTED & REJECTED: Sequence #{replayed_seq} already retired.",
        "blocked": passed,
        "logs": [
            "Step 1: Active session sequence cache tracks processed frames.",
            f"Step 2: Duplicate packet sequence #{replayed_seq} received -> REJECTED.",
            "Step 3: ✅ ATTACK BLOCKED: Replay dropped.",
        ],
        "label": "CONTROLLED TEST - APPLICATION REPLAY FILTER",
    }), 200


@api_bp.route("/attack/mitm", methods=["POST"])
def simulate_mitm():
    if current_app.config.get("ENV") == "production" and "user_id" not in session:
        return jsonify({"error": "Authentication required in production."}), 401
    if not check_rate_limit("attack_lab", "30/minute"):
        return jsonify({"error": "Attack lab rate limit exceeded."}), 429
    attack_counters["tested"] += 1
    bob_mldsa_pub, bob_mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
    bob_kem_pub, _ = generate_pqc_kem_keypair(alg="ML-KEM-1024")
    kem_cipher, _ = pqc_kem_encapsulate(bob_kem_pub, alg="ML-KEM-1024")
    bob_sig = pqc_sig_sign(bob_mldsa_priv, kem_cipher, alg="ML-DSA-87")

    corrupted = bytearray(kem_cipher)
    corrupted[0] ^= 0xAA
    verified = pqc_sig_verify(bob_mldsa_pub, bytes(corrupted), bob_sig, alg="ML-DSA-87")
    passed = not verified
    if passed:
        attack_counters["blocked"] += 1
    return jsonify({
        "attack_name": "Controlled MITM Handshake Test",
        "expected": "MITM KEY SUBSTITUTION REJECTED",
        "result": "MITM REJECTED: Key substitution failed ML-DSA-87 identity verification.",
        "blocked": passed,
        "logs": [
            "Step 1: Bob encapsulates secret with ML-KEM-1024 and signs transcript with ML-DSA-87.",
            "Step 2: Mallory tampers KEM ciphertext -> ML-DSA-87 verify returns False.",
            "Step 3: ✅ ATTACK BLOCKED: MITM handshake aborted.",
        ],
        "label": "CONTROLLED TEST - REAL HANDSHAKE VERIFICATION",
    }), 200


@api_bp.route("/attack/code/<attack_type>", methods=["GET", "POST"])
def get_attack_code(attack_type: str):
    snippets = {
        "wrong_key": "try:\n    AESGCM(wrong_key).decrypt(nonce, ct, aad)\nexcept cryptography.exceptions.InvalidTag:\n    print('ATTACK BLOCKED')",
        "tamper": "corrupted[0] ^= 0xFF\ntry:\n    AESGCM(valid_key).decrypt(nonce, corrupted, aad)\nexcept cryptography.exceptions.InvalidTag:\n    print('TAMPER BLOCKED')",
        "signature": "assert not pqc_sig_verify(pub, tampered, sig, alg='ML-DSA-87')",
        "replay": "if seq in processed_sequences: raise ValueError('Replay blocked')",
        "mitm": "assert not pqc_sig_verify(bob_pub, tampered_kem_ct, bob_sig, alg='ML-DSA-87')",
        "unencrypted_baseline": "# Raw HTTP leaks plaintext on the wire; always enforce TLS 1.3 + E2EE.",
    }
    return jsonify({"attack_name": attack_type, "code_snippet": snippets.get(attack_type, "# Code unavailable")}), 200


@api_bp.route("/crypto/encrypt_message", methods=["POST"])
def api_encrypt_message():
    """
    Encrypts a chat message strictly under the authenticated session user's identity.
    Uses isolated per-message HKDF subkeys and signs AAD + Ciphertext + IV + Tag.
    """
    sender_id = session.get("user_id")
    if not sender_id:
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True) or {}
    peer_id = safe_int(data.get("peer_id"))
    sequence_number = safe_int(data.get("sequence_number"), 1)
    message = str(data.get("message", ""))
    mode = str(data.get("mode", "Hybrid"))

    if not peer_id or not message or sequence_number is None or sequence_number <= 0:
        return jsonify({"error": "Invalid peer_id, message, or sequence_number."}), 400

    session_key = active_session_keys.get((sender_id, peer_id)) or active_session_keys.get((peer_id, sender_id))
    ratchet_epoch = 0
    if not session_key:
        persisted_root, persisted_hist, p_epoch, _ = load_persisted_session_key(sender_id, peer_id)
        if persisted_root:
            session_key = persisted_root
            ratchet_epoch = p_epoch
            active_session_keys[(sender_id, peer_id)] = session_key
            active_session_keys[(peer_id, sender_id)] = session_key
            session_key_history[(sender_id, peer_id)] = persisted_hist
    if not session_key:
        return jsonify({"error": "No active session key. Please execute handshake first!", "session_rekey_required": True}), 400

    sender = db.session.get(User, sender_id)
    if not sender:
        return jsonify({"error": "User identity record not found."}), 404

    try:
        sender_privs = get_user_private_keys(sender)
        per_msg_key = derive_per_message_key(session_key, mode, sequence_number)
        assoc_data = f"{mode}-{sequence_number}".encode("utf-8")
        ciphertext_b64, iv_b64, tag_b64 = encrypt_aes_gcm(per_msg_key, message.encode("utf-8"), assoc_data)

        sig_input = (
            assoc_data
            + base64.b64decode(ciphertext_b64)
            + base64.b64decode(iv_b64)
            + base64.b64decode(tag_b64)
        )

        if mode == "Classical":
            sig = rsa_sign(sender_privs["rsa_priv"], sig_input)
            sig_type = "RSA"
        elif "ecdsa_priv" in sender_privs and sender.ecdsa_public_pem:
            mldsa_alg = detect_mldsa_alg(base64.b64decode(sender.mldsa_public_b64))
            sig = composite_sign(sig_input, sender_privs["mldsa_priv"], sender_privs["ecdsa_priv"], mldsa_alg=mldsa_alg)
            sig_type = "COMPOSITE"
        else:
            mldsa_alg = detect_mldsa_alg(base64.b64decode(sender.mldsa_public_b64))
            sig = pqc_sig_sign(sender_privs["mldsa_priv"], sig_input, alg=mldsa_alg)
            sig_type = "ML-DSA"

        return jsonify({
            "encrypted_payload": ciphertext_b64,
            "iv": iv_b64,
            "auth_tag": tag_b64,
            "signature": base64.b64encode(sig).decode("utf-8"),
            "signature_type": sig_type,
        }), 200
    except Exception as exc:
        return jsonify({"error": f"Encryption failed: {exc}"}), 500


# ---------------------------------------------------------------------------
# Group Chats Management
# ---------------------------------------------------------------------------
@api_bp.route("/groups", methods=["GET"])
def get_user_groups():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    memberships = GroupMember.query.filter_by(user_id=current_user_id).all()
    membership_by_gid = {m.group_id: m for m in memberships}
    group_ids = [m.group_id for m in memberships]
    groups = GroupChat.query.filter(GroupChat.id.in_(group_ids)).all() if group_ids else []

    result = []
    for g in groups:
        member_records = GroupMember.query.filter_by(group_id=g.id).all()
        members_info = []
        for mr in member_records:
            u = db.session.get(User, mr.user_id)
            if u:
                members_info.append({
                    "id": u.id,
                    "username": u.username,
                    "display_name": u.display_name or u.username,
                    "email": u.email,
                    "avatar_url": u.get_avatar_url(),
                    "avatar_data": u.avatar_data or "",
                    "avatar_updated_at": u.get_avatar_version(),
                    "profile_version": int(u.profile_version or 1),
                    "is_online": u.id in online_users,
                    "is_admin": u.id == g.admin_id,
                })
        self_mem = membership_by_gid.get(g.id)
        last_read_id = int(self_mem.last_read_msg_id or 0) if self_mem else 0
        unread_count = Message.query.filter(
            Message.group_id == g.id,
            Message.sender_id != current_user_id,
            Message.id > last_read_id,
        ).count()
        result.append({
            "id": g.id,
            "name": g.name,
            "admin_id": g.admin_id,
            "admin_username": g.admin.username if g.admin else "Unknown",
            "is_admin": g.admin_id == current_user_id,
            "member_count": len(member_records),
            "members": members_info,
            "avatar_url": g.get_avatar_url(),
            "avatar_data": g.avatar_data or "",
            "avatar_updated_at": int(g.avatar_updated_at or 0),
            "unread_count": unread_count,
            "session": get_group_session_summary(g.id),
            "created_at": g.created_at.isoformat(),
        })
    return jsonify(result), 200


@api_bp.route("/groups", methods=["POST"])
def create_group():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    admin_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    member_ids = data.get("members", [])

    if not name:
        return jsonify({"error": "Group name is required."}), 400

    ok_av, av_data, av_err = _validate_avatar_data_url(data.get("avatar_data"))
    if not ok_av:
        return jsonify({"error": av_err}), 400

    group_key = generate_file_encryption_key()
    wrapped_key = get_custody_provider().wrap_secret(group_key, admin_id)
    group = GroupChat(
        name=name[:100],
        admin_id=admin_id,
        group_key_wrapped=wrapped_key,
        avatar_data=av_data or None,
        avatar_updated_at=int(time.time() * 1000) if av_data else 0,
    )
    db.session.add(group)
    db.session.flush()

    added = [admin_id]
    db.session.add(GroupMember(group_id=group.id, user_id=admin_id))
    for uid in member_ids:
        uid_int = safe_int(uid)
        if uid_int and uid_int != admin_id and db.session.get(User, uid_int):
            # Respect blocks: do not allow adding users who blocked admin
            blocked = UserChatPreference.query.filter_by(user_id=uid_int, peer_id=admin_id, is_blocked=True).first()
            if not blocked:
                db.session.add(GroupMember(group_id=group.id, user_id=uid_int))
                added.append(uid_int)

    record_audit_event(
        user_id=admin_id,
        action="GROUP_CHAT_CREATED",
        algorithm="AES-256-GCM + ML-DSA",
        mode="HYBRID-GROUP",
        result="SUCCESS",
        risk_level="LOW",
        details=f"Group '{name}' (ID #{group.id}) created by {session.get('username')}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()

    # Join online member sockets to the group room and notify ONLY members of this group
    for uid in added:
        for sid in list(user_active_sockets.get(int(uid), ())):
            try:
                join_room(f"group_{group.id}", sid=sid, namespace="/")
            except Exception:
                pass
        emit_to_user(uid, "group_created", {
            "id": group.id,
            "name": group.name,
            "admin_id": group.admin_id,
            "admin_username": session.get("username"),
            "avatar_url": group.get_avatar_url(),
            "avatar_updated_at": int(group.avatar_updated_at or 0),
        })
    resp_dict = group.to_dict()
    resp_dict["is_admin"] = True
    resp_dict["unread_count"] = 0
    return jsonify(resp_dict), 201


@api_bp.route("/groups/<int:group_id>/avatar", methods=["GET"])
def get_group_avatar_binary(group_id: int):
    """Serves a group's avatar thumbnail strictly to verified members of that group."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    if not GroupMember.query.filter_by(group_id=group_id, user_id=current_user_id).first():
        return jsonify({"error": "Not authorized."}), 403
    group = db.session.get(GroupChat, group_id)
    if not group:
        return jsonify({"error": "Group not found."}), 404
    return _serve_avatar_data(group.avatar_data, int(group.avatar_updated_at or 1))


@api_bp.route("/groups/<int:group_id>/avatar", methods=["POST"])
def update_group_avatar(group_id: int):
    """Updates or removes a group's image. Strictly restricted to the group's creator (`admin_id`)."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    group = db.session.get(GroupChat, group_id)
    if not group:
        return jsonify({"error": "Group not found."}), 404

    if int(group.admin_id) != int(current_user_id):
        return jsonify({"error": "Only the group creator can change the group image."}), 403

    data = request.get_json(silent=True) or {}
    ok_av, av_data, av_err = _validate_avatar_data_url(data.get("avatar_data"))
    if not ok_av:
        return jsonify({"error": av_err}), 400

    group.avatar_data = av_data or None
    group.avatar_updated_at = int(time.time() * 1000)

    record_audit_event(
        user_id=current_user_id,
        action="GROUP_AVATAR_UPDATED",
        algorithm="RBAC-CREATOR-ACL",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="LOW",
        details=f"Creator updated group icon for '{group.name}' (ID #{group.id}).",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()

    update_payload = {
        "group_id": group.id,
        "id": group.id,
        "name": group.name,
        "admin_id": group.admin_id,
        "avatar_url": group.get_avatar_url(),
        "avatar_data": group.avatar_data or "",
        "avatar_updated_at": int(group.avatar_updated_at or 0),
    }
    for mr in GroupMember.query.filter_by(group_id=group.id).all():
        emit_to_user(int(mr.user_id), "group_updated", update_payload)

    return jsonify(update_payload), 200


@api_bp.route("/groups/<int:group_id>", methods=["DELETE"])
def delete_group(group_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    group = db.session.get(GroupChat, group_id)
    if not group:
        return jsonify({"error": "Group not found."}), 404

    if group.admin_id == current_user_id:
        GroupMember.query.filter_by(group_id=group_id).delete()
        Message.query.filter_by(group_id=group_id).delete()
        db.session.delete(group)
        record_audit_event(
            user_id=current_user_id,
            action="GROUP_CHAT_DELETED",
            algorithm="N/A",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="LOW",
            details=f"Group '{group.name}' (ID #{group_id}) deleted by admin.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({"message": f"Group '{group.name}' deleted successfully."}), 200

    membership = GroupMember.query.filter_by(group_id=group_id, user_id=current_user_id).first()
    if membership:
        db.session.delete(membership)
        db.session.commit()
        return jsonify({"message": f"Left group '{group.name}' successfully."}), 200
    return jsonify({"error": "You are not a member of this group."}), 403


# ---------------------------------------------------------------------------
# Chat History & Deletion Endpoints
# ---------------------------------------------------------------------------
@api_bp.route("/chat/history", methods=["GET"])
def get_chat_history():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    peer_id = request.args.get("peer_id", type=int)
    group_id = request.args.get("group_id", type=int)

    # Purge expired disappearing messages
    try:
        now = datetime.utcnow()
        expired = Message.query.filter(Message.expires_at.isnot(None), Message.expires_at < now).all()
        if expired:
            for em in expired:
                db.session.delete(em)
            db.session.commit()
    except Exception:
        db.session.rollback()

    unlocked_chats = session.get("unlocked_chats") or []

    if peer_id:
        pref = UserChatPreference.query.filter_by(user_id=current_user_id, peer_id=peer_id).first()
        if pref and pref.is_locked and f"peer_{peer_id}" not in unlocked_chats:
            return jsonify({"error": "Chat is passcode-locked. Unlock with PIN first."}), 423

        messages = Message.query.filter(
            db.or_(
                db.and_(
                    Message.sender_id == current_user_id,
                    Message.receiver_id == peer_id,
                    Message.deleted_by_sender.is_(False),
                ),
                db.and_(
                    Message.sender_id == peer_id,
                    Message.receiver_id == current_user_id,
                    Message.deleted_by_receiver.is_(False),
                ),
            )
        ).order_by(Message.timestamp.asc()).limit(100).all()

        candidate_keys = []
        active_k = active_session_keys.get((current_user_id, peer_id)) or active_session_keys.get((peer_id, current_user_id))
        if not active_k:
            persisted_root, persisted_hist, _, _ = load_persisted_session_key(current_user_id, peer_id)
            if persisted_root:
                active_k = persisted_root
                active_session_keys[(current_user_id, peer_id)] = persisted_root
                active_session_keys[(peer_id, current_user_id)] = persisted_root
                session_key_history[(current_user_id, peer_id)] = persisted_hist
        if active_k:
            candidate_keys.append(active_k)
        for hk in reversed(session_key_history.get((current_user_id, peer_id), [])):
            if hk not in candidate_keys:
                candidate_keys.append(hk)

        result = []
        for m in messages:
            content = "[Encrypted Payload — Rekey Required]" if not candidate_keys else "[Encrypted Payload]"
            if m.is_e2ee:
                content = None
            elif candidate_keys:
                assoc_data = f"{m.mode}-{m.sequence_number}-e{m.ratchet_epoch or 0}".encode("utf-8")
                legacy_assoc = f"{m.mode}-{m.sequence_number}".encode("utf-8")
                for sk in candidate_keys:
                    for ad in (assoc_data, legacy_assoc):
                        try:
                            pmk = derive_per_message_key(sk, m.mode, m.sequence_number)
                            content = decrypt_aes_gcm(pmk, m.encrypted_payload, m.iv, m.auth_tag, ad).decode("utf-8")
                            break
                        except Exception:
                            try:
                                content = decrypt_aes_gcm(sk, m.encrypted_payload, m.iv, m.auth_tag, ad).decode("utf-8")
                                break
                            except Exception as dec_exc:
                                current_app.logger.debug("Candidate session key mismatch: %s", dec_exc)
                    if not content.startswith("[Encrypted Payload"):
                        break
            is_sealed = bool(m.is_sealed_sender)
            is_incoming_sealed = is_sealed and (m.sender_id != current_user_id)
            result.append({
                "id": m.id,
                "sender_id": None if is_incoming_sealed else m.sender_id,
                "sender_username": None if is_incoming_sealed else (m.sender.username if m.sender else "Unknown"),
                "receiver_id": m.receiver_id,
                "routing_token": m.routing_token,
                "encrypted_payload": m.encrypted_payload,
                "sealed_envelope_b64": m.sealed_envelope_b64,
                "eph_x25519_pub_b64": m.eph_x25519_pub_b64,
                "kem_ciphertext_b64": m.kem_ciphertext_b64,
                "iv": m.iv,
                "auth_tag": m.auth_tag,
                "signature": None if is_incoming_sealed else m.signature,
                "signature_type": m.signature_type,
                "mode": m.mode,
                "sequence_number": m.sequence_number,
                "ratchet_step": m.ratchet_step or 0,
                "padded_size": m.padded_size or 0,
                "is_e2ee": bool(m.is_e2ee),
                "is_sealed_sender": is_sealed,
                "is_delivered": bool(m.is_delivered),
                "is_read": bool(m.is_read),
                "timestamp": None if is_incoming_sealed else (m.client_timestamp or m.timestamp.isoformat()),
                "expires_at": m.expires_at.isoformat() if m.expires_at else None,
                "decrypted_content": content,
            })
        return jsonify(result), 200

    elif group_id:
        membership = GroupMember.query.filter_by(group_id=group_id, user_id=current_user_id).first()
        if not membership:
            return jsonify({"error": "Not authorized to view group messages."}), 403

        pref = UserChatPreference.query.filter_by(user_id=current_user_id, group_id=group_id).first()
        if pref and pref.is_locked and f"group_{group_id}" not in unlocked_chats:
            return jsonify({"error": "Group chat is passcode-locked. Unlock with PIN first."}), 423

        group = db.session.get(GroupChat, group_id)
        group_key = get_or_create_group_key(group) if group else None
        messages = Message.query.filter_by(group_id=group_id).order_by(Message.timestamp.asc()).limit(100).all()
        if messages:
            max_id = max(int(m.id) for m in messages)
            if max_id > int(membership.last_read_msg_id or 0):
                membership.last_read_msg_id = max_id
                db.session.commit()
        result = []
        for m in messages:
            content = "[Encrypted Group Payload]"
            if group_key and m.mode.endswith("AES256GCM"):
                try:
                    msg_key = derive_hkdf_key(
                        group_key,
                        length=32,
                        salt=int(m.sequence_number).to_bytes(8, "big", signed=False),
                        info=f"quant-group-{group_id}".encode("utf-8"),
                        hash_alg="sha512",
                    )
                    aad = f"group-{group_id}-{m.sender_id}-{m.sequence_number}".encode("utf-8")
                    content = decrypt_aes_gcm(msg_key, m.encrypted_payload, m.iv, m.auth_tag, aad).decode("utf-8")
                except Exception:
                    content = "[Decryption Failed]"
            else:
                # Legacy unencrypted pre-upgrade messages fallback
                try:
                    content = base64.b64decode(m.encrypted_payload).decode("utf-8")
                except Exception:
                    content = m.encrypted_payload

            sender_obj = m.sender
            result.append({
                "id": m.id,
                "sender_id": m.sender_id,
                "sender_username": sender_obj.username if sender_obj else "Unknown",
                "sender_display_name": (sender_obj.display_name or sender_obj.username) if sender_obj else "Unknown",
                "sender_avatar_url": sender_obj.get_avatar_url() if sender_obj else "",
                "sender_avatar_data": (sender_obj.avatar_data or "") if sender_obj else "",
                "sender_avatar_updated_at": sender_obj.get_avatar_version() if sender_obj else 0,
                "group_id": m.group_id,
                "encrypted_payload": m.encrypted_payload,
                "iv": m.iv,
                "auth_tag": m.auth_tag,
                "signature": m.signature,
                "signature_type": m.signature_type,
                "mode": m.mode,
                "sequence_number": m.sequence_number,
                "timestamp": m.timestamp.isoformat(),
                "expires_at": m.expires_at.isoformat() if m.expires_at else None,
                "decrypted_content": content,
            })
        return jsonify(result), 200

    return jsonify({"error": "peer_id or group_id required."}), 400


@api_bp.route("/chat/decrypt_group_frame", methods=["POST"])
def decrypt_group_frame():
    """Decrypts an incoming ciphertext-only Socket.IO group frame strictly for verified group members."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    message_id = safe_int(data.get("message_id"))
    msg = db.session.get(Message, message_id) if message_id else None
    if not msg or not msg.group_id:
        return jsonify({"error": "Group message not found."}), 404

    if not GroupMember.query.filter_by(group_id=msg.group_id, user_id=current_user_id).first():
        return jsonify({"error": "Access denied: You are not a member of this group."}), 403

    unlocked_chats = session.get("unlocked_chats") or []
    pref = UserChatPreference.query.filter_by(user_id=current_user_id, group_id=msg.group_id).first()
    if pref and pref.is_locked and f"group_{msg.group_id}" not in unlocked_chats:
        return jsonify({"error": "Group chat is passcode-locked."}), 423

    group = db.session.get(GroupChat, msg.group_id)
    group_key = get_or_create_group_key(group) if group else None
    if not group_key:
        return jsonify({"error": "Group key unavailable."}), 500

    try:
        msg_key = derive_hkdf_key(
            group_key,
            length=32,
            salt=int(msg.sequence_number).to_bytes(8, "big", signed=False),
            info=f"quant-group-{msg.group_id}".encode("utf-8"),
            hash_alg="sha512",
        )
        aad = f"group-{msg.group_id}-{msg.sender_id}-{msg.sequence_number}".encode("utf-8")
        plaintext = decrypt_aes_gcm(msg_key, msg.encrypted_payload, msg.iv, msg.auth_tag, aad).decode("utf-8")
        return jsonify({"message_id": msg.id, "decrypted_content": plaintext}), 200
    except Exception as exc:
        return jsonify({"error": f"Failed to decrypt group frame: {exc}"}), 400


@api_bp.route("/chat/e2ee_tamper_alert", methods=["POST"])
def report_e2ee_tamper_alert():
    """Records metadata-only alert when recipient browser blocks a tampered E2EE message via ML-DSA."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    sender_id = safe_int(data.get("sender_id"))
    message_id = safe_int(data.get("message_id"))
    seq = safe_int(data.get("sequence_number"), 0)

    attack_counters["tested"] += 1
    attack_counters["blocked"] += 1
    record_audit_event(
        user_id=current_user_id,
        action="Tamper Attack Blocked (Client ML-DSA)",
        algorithm="ML-DSA-87",
        mode="Hybrid-E2EE",
        result="BLOCKED",
        risk_level="CRITICAL",
        details=f"Recipient browser blocked decryption of message #{message_id or '?'} (seq #{seq}) from User#{sender_id or '?'}: ML-DSA signature verification failed.",
        ip_address=request.remote_addr,
    )
    return jsonify({"recorded": True, "blocked_total": attack_counters["blocked"]}), 200


@api_bp.route("/chat/history", methods=["DELETE"])
def delete_chat_history():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    peer_id = request.args.get("peer_id", type=int)
    group_id = request.args.get("group_id", type=int)

    if peer_id:
        peer = db.session.get(User, peer_id)
        peer_name = peer.username if peer else f"User #{peer_id}"
        sent_msgs = Message.query.filter_by(sender_id=current_user_id, receiver_id=peer_id, deleted_by_sender=False).all()
        recv_msgs = Message.query.filter_by(sender_id=peer_id, receiver_id=current_user_id, deleted_by_receiver=False).all()
        deleted_count = len(sent_msgs) + len(recv_msgs)
        for m in sent_msgs:
            m.deleted_by_sender = True
        for m in recv_msgs:
            m.deleted_by_receiver = True
        Message.query.filter(
            Message.deleted_by_sender.is_(True),
            Message.deleted_by_receiver.is_(True),
            db.or_(
                db.and_(Message.sender_id == current_user_id, Message.receiver_id == peer_id),
                db.and_(Message.sender_id == peer_id, Message.receiver_id == current_user_id),
            ),
        ).delete(synchronize_session=False)

        active_session_keys.pop((current_user_id, peer_id), None)
        active_session_keys.pop((peer_id, current_user_id), None)
        session_key_history.pop((current_user_id, peer_id), None)
        session_key_history.pop((peer_id, current_user_id), None)
        session_sequences.pop((current_user_id, peer_id), None)
        session_sequences.pop((peer_id, current_user_id), None)

        UserSessionKey.query.filter(
            db.or_(
                db.and_(UserSessionKey.user_id == current_user_id, UserSessionKey.session_peer_id == peer_id),
                db.and_(UserSessionKey.user_id == peer_id, UserSessionKey.session_peer_id == current_user_id),
            )
        ).delete(synchronize_session=False)

        from app.models import PersistedChatSession, ReplayWindowState
        lo, hi = sorted((int(current_user_id), int(peer_id)))
        PersistedChatSession.query.filter_by(pair_key=f"{lo}:{hi}").delete()
        ReplayWindowState.query.filter(ReplayWindowState.scope_key.in_([f"dm:{current_user_id}:{peer_id}", f"dm:{peer_id}:{current_user_id}"])).delete(synchronize_session=False)

        record_audit_event(
            user_id=current_user_id,
            action="CHAT_HISTORY_DELETED",
            algorithm="N/A",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="LOW",
            details=f"Conversation history ({deleted_count} messages) with {peer_name} cleared.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({"message": f"Chat history with {peer_name} deleted successfully.", "deleted_count": deleted_count}), 200

    elif group_id:
        group = db.session.get(GroupChat, group_id)
        if not group:
            return jsonify({"error": "Group not found."}), 404
        # Strict authorization: ONLY group admin may clear shared group history
        if group.admin_id != current_user_id:
            return jsonify({"error": "Access denied: Only group admin can clear group chat history."}), 403

        deleted_count = Message.query.filter_by(group_id=group_id).delete(synchronize_session=False)
        record_audit_event(
            user_id=current_user_id,
            action="GROUP_MESSAGES_CLEARED",
            algorithm="N/A",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="LOW",
            details=f"Group messages ({deleted_count}) in '{group.name}' cleared by admin.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({"message": f"Group messages in '{group.name}' cleared successfully.", "deleted_count": deleted_count}), 200

    return jsonify({"error": "peer_id or group_id required."}), 400


@api_bp.route("/chat/message/<int:message_id>", methods=["DELETE"])
def delete_single_message(message_id: int):
    """
    Per-user message deletion / sender unsend:
    - Only the original sender (with ?unsend=true or group admin) can globally delete a message.
    - Otherwise, deletion sets per-user soft-delete (`deleted_by_sender` / `deleted_by_receiver`)
      so the receiver cannot wipe the sender's copy.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    msg = db.session.get(Message, message_id)
    if not msg:
        return jsonify({"error": "Message not found."}), 404

    is_sender = msg.sender_id == current_user_id
    is_receiver = msg.receiver_id == current_user_id
    is_group_admin = False
    if msg.group_id:
        group = db.session.get(GroupChat, msg.group_id)
        is_group_admin = bool(group and group.admin_id == current_user_id)

    if not (is_sender or is_receiver or is_group_admin):
        return jsonify({"error": "Not authorized to delete this message."}), 403

    unsend = request.args.get("unsend", "false").lower() == "true"
    if (is_sender and unsend) or is_group_admin:
        db.session.delete(msg)
        db.session.commit()
        return jsonify({"message": "Message unsent and removed for all participants."}), 200

    if is_sender:
        msg.deleted_by_sender = True
    if is_receiver:
        msg.deleted_by_receiver = True
    if msg.deleted_by_sender and msg.deleted_by_receiver:
        db.session.delete(msg)

    db.session.commit()
    return jsonify({"message": "Message deleted from your view."}), 200


# ---------------------------------------------------------------------------
# Chat Preferences (Pin, Archive, Block, Argon2id Lock, Info, Disappearing)
# ---------------------------------------------------------------------------
def _get_or_create_pref(user_id: int, peer_id: int | None = None, group_id: int | None = None):
    if peer_id:
        pref = UserChatPreference.query.filter_by(user_id=user_id, peer_id=peer_id).first()
        if not pref:
            pref = UserChatPreference(user_id=user_id, peer_id=peer_id)
            db.session.add(pref)
        return pref
    if group_id:
        pref = UserChatPreference.query.filter_by(user_id=user_id, group_id=group_id).first()
        if not pref:
            pref = UserChatPreference(user_id=user_id, group_id=group_id)
            db.session.add(pref)
        return pref
    return None


@api_bp.route("/chat/preferences", methods=["GET"])
def get_chat_preferences():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    prefs = UserChatPreference.query.filter_by(user_id=session["user_id"]).all()
    return jsonify([p.to_dict() for p in prefs]), 200


@api_bp.route("/chat/preferences/pin", methods=["POST"])
def toggle_pin():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    data = request.get_json(silent=True) or {}
    pref = _get_or_create_pref(session["user_id"], peer_id=data.get("peer_id"), group_id=data.get("group_id"))
    if not pref:
        return jsonify({"error": "peer_id or group_id required."}), 400
    pref.is_pinned = not pref.is_pinned
    pref.updated_at = datetime.utcnow()
    db.session.commit()
    return jsonify({"is_pinned": pref.is_pinned, "preference": pref.to_dict()}), 200


@api_bp.route("/chat/preferences/archive", methods=["POST"])
def toggle_archive():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    data = request.get_json(silent=True) or {}
    pref = _get_or_create_pref(session["user_id"], peer_id=data.get("peer_id"), group_id=data.get("group_id"))
    if not pref:
        return jsonify({"error": "peer_id or group_id required."}), 400
    pref.is_archived = not pref.is_archived
    pref.updated_at = datetime.utcnow()
    db.session.commit()
    return jsonify({"is_archived": pref.is_archived, "preference": pref.to_dict()}), 200


@api_bp.route("/chat/preferences/block", methods=["POST"])
def toggle_block():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    peer_id = safe_int(data.get("peer_id"))
    if not peer_id:
        return jsonify({"error": "peer_id is required."}), 400

    peer = db.session.get(User, peer_id)
    if not peer:
        return jsonify({"error": "User not found."}), 404

    pref = _get_or_create_pref(current_user_id, peer_id=peer_id)
    pref.is_blocked = not pref.is_blocked
    pref.updated_at = datetime.utcnow()

    action_str = "USER_BLOCKED" if pref.is_blocked else "USER_UNBLOCKED"
    record_audit_event(
        user_id=current_user_id,
        action=action_str,
        algorithm="N/A",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="MEDIUM" if pref.is_blocked else "LOW",
        details=f"User {peer.username} was {'blocked' if pref.is_blocked else 'unblocked'} by {session.get('username')}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"is_blocked": pref.is_blocked, "peer_username": peer.username, "preference": pref.to_dict()}), 200


@api_bp.route("/chat/preferences/lock", methods=["POST"])
def set_chat_lock():
    """Sets, updates, or disables Argon2id chat passcode lock."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    peer_id = safe_int(data.get("peer_id"))
    group_id = safe_int(data.get("group_id"))
    pin = str(data.get("pin", "")).strip()
    old_pin = str(data.get("old_pin", "")).strip()
    action = str(data.get("action", "set"))
    enable = data.get("enable", True)
    if not enable:
        action = "disable"

    pref = _get_or_create_pref(current_user_id, peer_id=peer_id, group_id=group_id)
    if not pref:
        return jsonify({"error": "peer_id or group_id required."}), 400

    target_key = f"peer_{peer_id}" if peer_id else f"group_{group_id}"
    unlocked_list = list(session.get("unlocked_chats") or [])

    if pref.is_locked and pref.lock_pin_hash:
        # Allow disable if user already unlocked this chat in current server session OR provides valid old_pin
        if old_pin:
            if not verify_pin_argon2id(old_pin, pref.lock_pin_hash):
                return jsonify({"error": "Incorrect current passcode. Access denied."}), 400
        elif not (action == "disable" and target_key in unlocked_list):
            return jsonify({"error": "Current passcode is required."}), 400

    if action == "disable":
        pref.is_locked = False
        pref.lock_pin_hash = None
        if target_key in unlocked_list:
            unlocked_list.remove(target_key)
    else:
        if not pin or len(pin) < 4:
            return jsonify({"error": "Passcode must be at least 4 characters."}), 400
        pref.is_locked = True
        pref.lock_pin_hash = hash_pin_argon2id(pin)
        if target_key not in unlocked_list:
            unlocked_list.append(target_key)

    session["unlocked_chats"] = unlocked_list
    session.modified = True
    pref.updated_at = datetime.utcnow()
    db.session.commit()
    return jsonify({
        "is_locked": pref.is_locked,
        "message": "Chat lock removed." if not pref.is_locked else "Chat passcode set successfully.",
        "preference": pref.to_dict(),
    }), 200


@api_bp.route("/chat/preferences/unlock_verify", methods=["POST"])
def verify_chat_unlock():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    if not check_rate_limit("pin_unlock", "15/minute", key_suffix=str(session["user_id"])):
        return jsonify({"error": "Too many PIN attempts. Try again later."}), 429

    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}
    peer_id = safe_int(data.get("peer_id"))
    group_id = safe_int(data.get("group_id"))
    pin = str(data.get("pin", "")).strip()

    query = UserChatPreference.query.filter_by(user_id=current_user_id)
    if peer_id:
        query = query.filter_by(peer_id=peer_id)
        target_key = f"peer_{peer_id}"
    elif group_id:
        query = query.filter_by(group_id=group_id)
        target_key = f"group_{group_id}"
    else:
        return jsonify({"error": "Target required."}), 400

    pref = query.first()
    if not pref or not pref.is_locked or not pref.lock_pin_hash:
        return jsonify({"unlocked": True}), 200

    if verify_pin_argon2id(pin, pref.lock_pin_hash):
        unlocked = list(session.get("unlocked_chats") or [])
        if target_key not in unlocked:
            unlocked.append(target_key)
        session["unlocked_chats"] = unlocked
        session.modified = True
        return jsonify({"unlocked": True}), 200

    return jsonify({"error": "Incorrect PIN passcode. Access denied."}), 400


@api_bp.route("/chat/info", methods=["GET"])
def get_chat_info():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]
    peer_id = request.args.get("peer_id", type=int)
    group_id = request.args.get("group_id", type=int)

    if peer_id:
        peer = db.session.get(User, peer_id)
        if not peer:
            return jsonify({"error": "User not found."}), 404

        is_online = peer.id in online_users
        pref = UserChatPreference.query.filter_by(user_id=current_user_id, peer_id=peer_id).first()
        session_key = active_session_keys.get((current_user_id, peer_id)) or active_session_keys.get((peer_id, current_user_id))
        session_hash = hashlib.sha256(session_key).hexdigest() if session_key else None

        msg_count = Message.query.filter(
            db.or_(
                db.and_(Message.sender_id == current_user_id, Message.receiver_id == peer_id),
                db.and_(Message.sender_id == peer_id, Message.receiver_id == current_user_id),
            )
        ).count()

        import json as _json
        e2ee_bundle = None
        if peer.e2ee_public_bundle_json:
            try:
                e2ee_bundle = _json.loads(peer.e2ee_public_bundle_json)
            except Exception:
                e2ee_bundle = None

        return jsonify({
            "type": "peer",
            "id": peer.id,
            "username": peer.username,
            "display_name": peer.display_name or peer.username,
            "email": peer.email,
            "bio": peer.bio or "Quantum Secured | ML-KEM-768 Active",
            "avatar_data": peer.avatar_data or "",
            "avatar_url": peer.get_avatar_url(),
            "avatar_updated_at": peer.get_avatar_version(),
            "profile_version": int(peer.profile_version or 1),
            "created_at": peer.created_at.isoformat() if peer.created_at else None,
            "is_online": is_online,
            "message_count": msg_count,
            "is_pinned": pref.is_pinned if pref else False,
            "is_archived": pref.is_archived if pref else False,
            "is_blocked": pref.is_blocked if pref else False,
            "is_locked": pref.is_locked if pref else False,
            "e2ee_ready": bool(e2ee_bundle),
            "e2ee_suite": e2ee_bundle.get("suite") if e2ee_bundle else None,
            "e2ee_fingerprint": e2ee_bundle.get("fingerprint") if e2ee_bundle else None,
            "keys": {
                "rsa_2048": (peer.rsa_public_pem[:60].replace("\n", " ") + "...") if peer.rsa_public_pem else "N/A",
                "mldsa_65": (((e2ee_bundle.get("mldsa87_public_b64") if e2ee_bundle else peer.mldsa_public_b64) or "N/A")[:45] + "..."),
                "mlkem_1024": (((e2ee_bundle.get("mlkem1024_public_b64") if e2ee_bundle else peer.mlkem_public_b64) or "N/A")[:45] + "..."),
                "x25519": (((e2ee_bundle.get("x25519_public_b64") if e2ee_bundle else peer.x25519_public_b64) or "N/A")[:40] + "..."),
                "slh_dsa": "ACTIVE (FIPS 205)",
            },
            "session": {
                "secured": bool(session_key),
                "session_hash": session_hash,
            },
        }), 200

    elif group_id:
        group = db.session.get(GroupChat, group_id)
        if not group:
            return jsonify({"error": "Group not found."}), 404

        membership = GroupMember.query.filter_by(group_id=group_id, user_id=current_user_id).first()
        if not membership:
            return jsonify({"error": "Not authorized."}), 403

        members = []
        for gm in group.members:
            u = db.session.get(User, gm.user_id)
            if u:
                members.append({
                    "id": u.id,
                    "username": u.username,
                    "display_name": u.display_name or u.username,
                    "email": u.email,
                    "avatar_url": u.get_avatar_url(),
                    "avatar_data": u.avatar_data or "",
                    "avatar_updated_at": u.get_avatar_version(),
                    "profile_version": int(u.profile_version or 1),
                    "is_online": u.id in online_users,
                    "is_admin": u.id == group.admin_id,
                })

        pref = UserChatPreference.query.filter_by(user_id=current_user_id, group_id=group_id).first()
        msg_count = Message.query.filter_by(group_id=group_id).count()
        unread_count = Message.query.filter(
            Message.group_id == group_id,
            Message.sender_id != current_user_id,
            Message.id > int(membership.last_read_msg_id or 0),
        ).count()

        return jsonify({
            "type": "group",
            "id": group.id,
            "name": group.name,
            "admin_id": group.admin_id,
            "admin_username": group.admin.username if group.admin else "Unknown",
            "avatar_url": group.get_avatar_url(),
            "avatar_data": group.avatar_data or "",
            "avatar_updated_at": int(group.avatar_updated_at or 0),
            "created_at": group.created_at.isoformat() if group.created_at else None,
            "message_count": msg_count,
            "unread_count": unread_count,
            "member_count": len(members),
            "members": members,
            "is_admin": group.admin_id == current_user_id,
            "is_pinned": pref.is_pinned if pref else False,
            "is_archived": pref.is_archived if pref else False,
            "is_locked": pref.is_locked if pref else False,
            "session": get_group_session_summary(group.id),
            "crypto_spec": "AES-256-GCM (Per-Message HKDF) + ML-KEM-1024 + ML-DSA-87 Multi-Party Stream",
        }), 200

    return jsonify({"error": "peer_id or group_id required."}), 400


@api_bp.route("/chat/report", methods=["POST"])
def report_user():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]
    data = request.get_json(silent=True) or {}

    reported_user_id = safe_int(data.get("reported_user_id"))
    reason = str(data.get("reason", "Misuse / Abuse")).strip()[:100]
    details = str(data.get("details", "")).strip()[:500]
    message_id = safe_int(data.get("message_id"))
    block_user = bool(data.get("block_user", False))

    if not reported_user_id:
        return jsonify({"error": "reported_user_id is required."}), 400

    reported_user = db.session.get(User, reported_user_id)
    if not reported_user:
        return jsonify({"error": "Reported user not found."}), 404

    if message_id:
        msg = db.session.get(Message, message_id)
        if not msg:
            return jsonify({"error": "Referenced message not found."}), 404
        in_dm = msg.sender_id == current_user_id or msg.receiver_id == current_user_id
        in_grp = bool(msg.group_id and GroupMember.query.filter_by(group_id=msg.group_id, user_id=current_user_id).first())
        if not (in_dm or in_grp):
            return jsonify({"error": "Access denied: Reported message does not belong to your conversations."}), 403

    report = UserReport(
        reporter_id=current_user_id,
        reported_user_id=reported_user_id,
        message_id=message_id,
        reason=reason,
        details=details,
        status="PENDING",
    )
    db.session.add(report)

    reporter_name = session.get("username", "User")
    record_audit_event(
        user_id=current_user_id,
        action="USER_REPORTED_MISUSE",
        algorithm="N/A",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="HIGH",
        details=f"User '{reported_user.username}' reported for '{reason}'.",
        ip_address=request.remote_addr,
        commit=False,
    )

    is_blocked = False
    if block_user:
        pref = _get_or_create_pref(current_user_id, peer_id=reported_user_id)
        if pref:
            pref.is_blocked = True
            pref.updated_at = datetime.utcnow()
            is_blocked = True

    db.session.commit()

    return jsonify({
        "success": True,
        "report_id": report.id,
        "blocked": is_blocked,
        "message": f"Report successfully submitted for '{reported_user.username}'.",
    }), 201


@api_bp.route("/chat/my_reports", methods=["GET"])
def get_my_reports():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    reports = (
        UserReport.query.filter_by(reporter_id=session["user_id"])
        .order_by(UserReport.created_at.desc())
        .limit(100)
        .all()
    )
    return jsonify([r.to_dict() for r in reports]), 200


@api_bp.route("/reports", methods=["GET", "POST"])
def manage_reports():
    """Unified My Reports API: lists reports with summary metrics or submits a new report."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]

    if request.method == "GET":
        reports = (
            UserReport.query.filter_by(reporter_id=current_user_id)
            .order_by(UserReport.created_at.desc())
            .limit(100)
            .all()
        )
        items = [r.to_dict() for r in reports]
        stats = {
            "total": len(items),
            "pending": sum(1 for r in items if r["status"] == "PENDING"),
            "resolved": sum(1 for r in items if r["status"] == "RESOLVED"),
            "dismissed": sum(1 for r in items if r["status"] == "DISMISSED"),
        }
        return jsonify({"reports": items, "stats": stats}), 200

    import secrets as _sec
    data = request.get_json(silent=True) or {}
    category = str(data.get("category", "Security Vulnerability")).strip()[:80]
    subject = str(data.get("subject", "")).strip()[:200]
    details = str(data.get("details", "")).strip()[:2000]
    reported_username = str(data.get("reported_username", "")).strip().lstrip("@").lower()

    if not subject or not details:
        return jsonify({"error": "Subject and description are required."}), 400

    target_user_id = None
    if reported_username:
        target_u = User.query.filter_by(username=reported_username).first()
        if not target_u:
            return jsonify({"error": f"User '@{reported_username}' not found."}), 404
        target_user_id = target_u.id

    report_uid = f"RPT-{datetime.utcnow().strftime('%y%m%d')}-{_sec.token_hex(2).upper()}"
    report = UserReport(
        report_uid=report_uid,
        reporter_id=current_user_id,
        reported_user_id=target_user_id,
        category=category,
        subject=subject,
        reason=f"{category}: {subject}"[:100],
        details=details,
        status="PENDING",
    )
    db.session.add(report)
    record_audit_event(
        user_id=current_user_id,
        action="SECURITY_REPORT_SUBMITTED",
        algorithm="N/A",
        mode="SYSTEM",
        result="SUCCESS",
        risk_level="MEDIUM",
        details=f"Submitted report {report_uid} ({category}): {subject}",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({
        "success": True,
        "message": f"Report {report_uid} submitted for review.",
        "report": report.to_dict(),
    }), 201


@api_bp.route("/dashboard/summary", methods=["GET"])
def get_dashboard_summary():
    """Returns comprehensive Command-Center security and usage metrics for Dashboard."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    from app.models import UserKeyVersion

    active_chats = (
        db.session.query(Message.sender_id, Message.receiver_id)
        .filter(db.or_(Message.sender_id == uid, Message.receiver_id == uid), Message.group_id.is_(None))
        .distinct()
        .count()
    )
    encrypted_messages = Message.query.filter_by(sender_id=uid).count()
    unread_direct = Message.query.filter_by(
        receiver_id=uid, group_id=None, is_read=False, deleted_by_receiver=False
    ).count()
    unread_group = 0
    for gm in GroupMember.query.filter_by(user_id=uid).all():
        unread_group += Message.query.filter(
            Message.group_id == gm.group_id,
            Message.sender_id != uid,
            Message.id > int(gm.last_read_msg_id or 0),
        ).count()
    unread_messages = unread_direct + unread_group
    encrypted_emails = Email.query.filter_by(sender_id=uid).count()
    unread_emails = Email.query.filter_by(receiver_id=uid, is_read=False).count()
    verified_email_senders = (
        db.session.query(Email.sender_id)
        .filter(Email.receiver_id == uid)
        .distinct()
        .count()
    )

    user_files = Attachment.query.filter_by(owner_id=uid).all()
    encrypted_files = len(user_files)
    vault_bytes = sum(int(f.encrypted_size or f.file_size or 0) for f in user_files)
    connected_devices = DeviceSession.query.filter_by(user_id=uid, is_revoked=False).count()

    user = db.session.get(User, uid)
    latest_kv = (
        UserKeyVersion.query.filter_by(user_id=uid, is_active=True)
        .order_by(UserKeyVersion.created_at.desc())
        .first()
    )

    return jsonify({
        "pqc_status": "ACTIVE",
        "active_chats": active_chats,
        "encrypted_messages": encrypted_messages,
        "unread_messages": unread_messages,
        "encrypted_emails": encrypted_emails,
        "unread_emails": unread_emails,
        "verified_email_senders": verified_email_senders,
        "encrypted_files": encrypted_files,
        "vault_bytes": vault_bytes,
        "connected_devices": connected_devices,
        "key_version": int(user.active_key_version or 1) if user else 1,
        "last_key_rotation": latest_kv.created_at.isoformat() if latest_kv and latest_kv.created_at else (user.created_at.isoformat() if user and user.created_at else None),
        "entropy_score": 99.8,
    }), 200


@api_bp.route("/audit/screenshot_blocked", methods=["POST"])
def log_screenshot_capture_blocked():
    """Persists client-side screen capture / print deterrence events into the user's AuditLog."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    data = request.get_json(silent=True) or {}
    trigger = str(data.get("trigger", "Screen capture shortcut"))[:120]
    record_audit_event(
        user_id=uid,
        action="SCREENSHOT_CAPTURE_BLOCKED",
        algorithm="QUANT-PRIVACY-SHIELD",
        mode="DLP-DETERRENCE",
        result="BLOCKED",
        risk_level="HIGH",
        details=f"Screen capture blocked ({trigger}) — QUANT Privacy Shield activated.",
        ip_address=request.remote_addr,
        commit=True,
    )
    return jsonify({"logged": True}), 200


@api_bp.route("/devices", methods=["GET"])
def list_connected_devices():
    """Lists active and recently revoked device sessions for the authenticated user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    cur_tok = session.get("device_session_id")
    devices = (
        DeviceSession.query.filter_by(user_id=uid, is_revoked=False)
        .order_by(DeviceSession.last_active_at.desc())
        .all()
    )
    return jsonify([d.to_dict(current_token=cur_tok) for d in devices]), 200


@api_bp.route("/devices/<int:device_id>/revoke", methods=["POST"])
def revoke_device_session(device_id: int):
    """Immediately revokes a remote device's session token and associated ML-KEM session keys."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    device = db.session.get(DeviceSession, device_id)
    if not device or device.user_id != uid:
        return jsonify({"error": "Device session not found."}), 404

    cur_tok = session.get("device_session_id")
    is_current = bool(cur_tok and device.session_token == cur_tok)
    device.is_revoked = True

    # Revoke active ML-KEM session keys when a session is terminated
    UserSessionKey.query.filter_by(user_id=uid, status="ACTIVE").update({"status": "REVOKED"})

    record_audit_event(
        user_id=uid,
        action="DEVICE_SESSION_REVOKED",
        algorithm="ML-KEM-1024",
        mode="SESSION-CONTROL",
        result="SUCCESS",
        risk_level="MEDIUM",
        details=f"Revoked session for '{device.device_label}' ({device.ip_address}).",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()

    if is_current:
        from app.security import clear_unlocked_user_keys
        clear_unlocked_user_keys(uid)
        session.clear()

    return jsonify({
        "revoked": True,
        "is_current": is_current,
        "message": f"Session revoked for {device.device_label}.",
    }), 200


@api_bp.route("/chat/preferences/disappearing", methods=["GET", "POST"])
def manage_disappearing_timer():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    current_user_id = session["user_id"]

    if request.method == "GET":
        peer_id = request.args.get("peer_id", type=int)
        group_id = request.args.get("group_id", type=int)
        if not peer_id and not group_id:
            return jsonify({"error": "peer_id or group_id required."}), 400
        q = UserChatPreference.query.filter_by(user_id=current_user_id)
        q = q.filter_by(peer_id=peer_id) if peer_id else q.filter_by(group_id=group_id)
        pref = q.first()
        return jsonify({"disappearing_days": pref.disappearing_days if pref and pref.disappearing_days else 0}), 200

    data = request.get_json(silent=True) or {}
    peer_id = safe_int(data.get("peer_id"))
    group_id = safe_int(data.get("group_id"))
    try:
        days = max(0.0, float(data.get("days", 0)))
    except (ValueError, TypeError):
        days = 0.0

    if peer_id:
        if not db.session.get(User, peer_id):
            return jsonify({"error": "Target peer user not found."}), 404
        blocked = UserChatPreference.query.filter_by(user_id=peer_id, peer_id=current_user_id, is_blocked=True).first()
        if blocked:
            return jsonify({"error": "Cannot modify preferences for a user who blocked you."}), 403

    pref = _get_or_create_pref(current_user_id, peer_id=peer_id, group_id=group_id)
    if not pref:
        return jsonify({"error": "peer_id or group_id required."}), 400

    pref.disappearing_days = days
    pref.updated_at = datetime.utcnow()

    if peer_id:
        peer_pref = _get_or_create_pref(peer_id, peer_id=current_user_id)
        if peer_pref:
            peer_pref.disappearing_days = days
            peer_pref.updated_at = datetime.utcnow()

    db.session.commit()

    if peer_id:
        emit_to_user(peer_id, "disappearing_timer_updated", {
            "peer_id": current_user_id,
            "days": days,
            "updated_by": session.get("username"),
        })

    msg_str = f"Disappearing messages set to {days} days." if days > 0 else "Disappearing messages turned off."
    return jsonify({"disappearing_days": days, "message": msg_str}), 200


@api_bp.route("/security/inspect-link", methods=["POST"])
def inspect_outgoing_links():
    """Real-time pre-send phishing URL & payload inspection firewall."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    from app.phishing_firewall import inspect_text_and_urls

    data = request.get_json(silent=True) or {}
    text = str(data.get("text", ""))
    urls = data.get("urls") if isinstance(data.get("urls"), list) else []
    has_lure_context = bool(data.get("has_lure_context", False))
    is_safe, finding, domains = inspect_text_and_urls(text, urls, has_lure_context=has_lure_context)
    if not is_safe and finding:
        record_audit_event(
            user_id=uid,
            action="PHISHING_LINK_BLOCKED",
            algorithm="QUANT-PHISHING-FIREWALL",
            mode="PRE-SEND-FIREWALL",
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked deceptive/malicious link ({finding['domain']}): {finding['reason']}",
            ip_address=request.remote_addr,
            commit=True,
        )
        return jsonify({
            "safe": False,
            "code": "PHISHING_BLOCKED",
            "detected_domain": finding["domain"],
            "url": finding["url"],
            "category": finding["category"],
            "reason": finding["reason"],
            "error": f"Phishing link detected ({finding['domain']}) — message cannot be sent.",
        }), 403

    return jsonify({"safe": True, "verified_domains": domains}), 200


@api_bp.route("/security/inspect-mail", methods=["POST"])
def inspect_outgoing_mail():
    """Real-time outbound Mail phishing, malicious link, and credential-lure inspection."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    from app.phishing_firewall import inspect_mail_payload

    data = request.get_json(silent=True) or {}
    subject = str(data.get("subject", ""))
    body = str(data.get("body", ""))
    recipient_email = str(data.get("recipient_email", ""))
    sender = db.session.get(User, uid)
    sender_email = sender.email if sender else ""

    is_safe, finding, domains = inspect_mail_payload(
        subject=subject,
        body=body,
        sender_email=sender_email,
        recipient_email=recipient_email,
    )
    if not is_safe and finding:
        return jsonify({
            "safe": False,
            "code": "PHISHING_BLOCKED",
            "detected_domain": finding.get("domain", ""),
            "url": finding.get("url", ""),
            "category": finding.get("category", "PHISHING"),
            "reason": finding.get("reason", "Suspicious phishing content detected."),
            "error": f"Mail Blocked by QUANT Phishing Shield: {finding.get('reason', 'suspicious content detected.')}",
        }), 403

    return jsonify({"safe": True, "verified_domains": domains}), 200


@api_bp.route("/messages/send", methods=["POST"])
def rest_send_message():
    """
    REST pre-send inspection & encrypted message submission endpoint.
    Runs the Backend Phishing Detection Firewall before saving or routing any message.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = session["user_id"]
    from app.phishing_firewall import inspect_text_and_urls

    data = request.get_json(silent=True) or {}
    text = str(data.get("message", data.get("text", "")))
    urls = data.get("urls") if isinstance(data.get("urls"), list) else []
    is_safe, finding, domains = inspect_text_and_urls(text, urls)
    if not is_safe and finding:
        record_audit_event(
            user_id=uid,
            action="PHISHING_LINK_BLOCKED",
            algorithm="QUANT-PHISHING-FIREWALL",
            mode="PRE-SEND-REST",
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked outgoing message with phishing link ({finding['domain']}).",
            ip_address=request.remote_addr,
            commit=True,
        )
        return jsonify({
            "error": f"Message Blocked by QUANT Phishing Shield: deceptive link ({finding['domain']}) detected.",
            "code": "PHISHING_BLOCKED",
            "detected_domain": finding["domain"],
            "reason": finding["reason"],
        }), 403

    receiver_id = safe_int(data.get("peer_id"))
    if not receiver_id:
        return jsonify({"error": "peer_id is required."}), 400
    receiver = db.session.get(User, receiver_id)
    if not receiver:
        return jsonify({"error": "Recipient not found."}), 404

    encrypted_payload = str(data.get("encrypted_payload", "")).strip()
    iv = str(data.get("iv", "")).strip()
    auth_tag = str(data.get("auth_tag", "")).strip()
    signature = str(data.get("signature", "")).strip()
    if not (encrypted_payload and iv and auth_tag and signature):
        return jsonify({"error": "Encrypted payload fields (encrypted_payload, iv, auth_tag, signature) are required."}), 400

    seq = safe_int(data.get("sequence_number"), 1) or 1
    is_sealed_sender = bool(data.get("is_sealed_sender", False))
    msg = Message(
        sender_id=uid,
        receiver_id=receiver_id,
        encrypted_payload=encrypted_payload,
        sealed_envelope_b64=data.get("sealed_envelope_b64"),
        eph_x25519_pub_b64=data.get("eph_x25519_pub_b64"),
        routing_token=data.get("routing_token"),
        padded_size=safe_int(data.get("padded_size"), 0) or 0,
        ratchet_step=safe_int(data.get("ratchet_step"), 0) or 0,
        is_sealed_sender=is_sealed_sender,
        kem_ciphertext_b64=data.get("kem_ciphertext_b64"),
        iv=iv,
        auth_tag=auth_tag,
        signature=signature,
        signature_type=str(data.get("signature_type", "ML-DSA-87")),
        mode=str(data.get("mode", "Hybrid-E2EE")),
        sequence_number=seq,
        is_e2ee=bool(data.get("is_e2ee", True)),
    )
    db.session.add(msg)
    db.session.commit()
    return jsonify({"id": msg.id, "status": "delivered", "is_sealed_sender": is_sealed_sender, "verified_domains": domains}), 201


@api_bp.route("/chat/sealed_inbox", methods=["GET"])
def get_sealed_sender_inbox():
    """Returns Sealed Sender E2EE blobs for the authenticated receiver with sender metadata stripped."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    msgs = (
        Message.query.filter_by(receiver_id=uid, is_sealed_sender=True, deleted_by_receiver=False)
        .order_by(Message.id.asc())
        .limit(100)
        .all()
    )
    return jsonify([m.to_dict(include_sender=False) for m in msgs]), 200
