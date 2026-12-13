"""
Cryptographic Key Management, Versioned Rotation Archive, E2EE Prekey Directory, Shamir Recovery & ZKP Routes.
Security properties:
- Key rotation archives old keypairs inside `UserKeyVersion` instead of overwriting them,
  preserving decryptability of historical `hybrid-mail-v2` and `hybrid-file-v2` data.
- Strictly requires `user_kek` (`ENC:v2:dual:` KMS + Argon2id); never emits single-layer `ENC:v2:kms:`.
- Supports lazy re-encryption of historical emails/vault items to the active key version on read/access.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime
from flask import Blueprint, jsonify, request, session

from app.crypto.advanced import (
    reconstruct_secret_shamir,
    split_secret_shamir,
    zkp_prove_key_possession,
    zkp_verify_key_possession,
)
from app.crypto.classical import generate_ecdsa_p384_keys, generate_rsa_keys
from app.crypto.pqc import (
    generate_pqc_kem_keypair,
    generate_pqc_sig_keypair,
    generate_slh_dsa_keypair,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import OneTimePreKey, User, UserKeyVersion, UserPreKeyBundle, UserSessionKey, db
from app.security import (
    cache_unlocked_user_keys,
    get_cached_user_kek,
    get_user_private_keys,
    record_audit_event,
    wrap_user_secrets_dual,
)

key_bp = Blueprint("keys", __name__)


def _safety_number(u: User) -> str:
    """Computes a Signal-style SHA3-256 fingerprint over all active user public keys."""
    e2ee_bundle = {}
    if u.e2ee_public_bundle_json:
        try:
            e2ee_bundle = json.loads(u.e2ee_public_bundle_json)
        except Exception:
            e2ee_bundle = {}
    material = "|".join([
        u.username or "",
        e2ee_bundle.get("mldsa87_public_b64") or u.mldsa_public_b64 or "",
        e2ee_bundle.get("mlkem1024_public_b64") or u.mlkem_public_b64 or "",
        e2ee_bundle.get("x25519_public_b64") or u.x25519_public_b64 or "",
        u.ecdsa_public_pem or "",
    ]).encode("utf-8")
    digest = hashlib.sha3_256(material).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, 32, 4))


_FORBIDDEN_PRIVATE_KEYS = {
    "private", "privatekey", "priv", "secret", "secretkey", "d",
    "mlkemsecret", "mldsasecret", "x25519private", "sk", "seed", "mnemonic",
}


def _contains_private_key_field(obj) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            norm = str(k).lower().replace("_", "").replace("-", "")
            if norm in _FORBIDDEN_PRIVATE_KEYS or "private" in norm or "secret" in norm:
                return True
            if _contains_private_key_field(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_private_key_field(item):
                return True
    return False


def validate_e2ee_public_bundle(bundle: dict) -> tuple[bool, str | None]:
    """Validates that an uploaded E2EE directory bundle contains ONLY valid public keys."""
    if not isinstance(bundle, dict) or not bundle:
        return False, "Valid e2ee_public_bundle object required."
    if _contains_private_key_field(bundle):
        return False, "Private key material must never be uploaded to server."

    expected_sizes = {
        "x25519_public_b64": 32,
        "mlkem1024_public_b64": 1568,
        "mldsa87_public_b64": 2592,
    }
    for field, expected_len in expected_sizes.items():
        val = bundle.get(field)
        if val is not None:
            if not isinstance(val, str) or not val:
                return False, f"Invalid {field} encoding."
            try:
                raw = base64.b64decode(val, validate=True)
            except Exception:
                return False, f"Malformed base64 in {field}."
            if len(raw) != expected_len:
                return False, f"Invalid {field} length ({len(raw)} bytes, expected {expected_len})."

    return True, None


@key_bp.route("/directory", methods=["GET"])
def get_key_directory():
    """Returns directory of public keys, key versions, safety numbers, and E2EE bundles."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    users = User.query.all()
    key_list = []
    for u in users:
        e2ee_bundle = None
        if u.e2ee_public_bundle_json:
            try:
                e2ee_bundle = json.loads(u.e2ee_public_bundle_json)
            except Exception:
                e2ee_bundle = None
        key_list.append({
            "user_id": u.id,
            "username": u.username,
            "email": u.email,
            "active_key_version": u.active_key_version or 1,
            "safety_number": _safety_number(u),
            "rsa_public_preview": (u.rsa_public_pem[:60] + "...") if u.rsa_public_pem else "N/A",
            "mldsa_public_preview": ((e2ee_bundle.get("mldsa87_public_b64") if e2ee_bundle else u.mldsa_public_b64) or "N/A")[:40] + "...",
            "mlkem_public_preview": ((e2ee_bundle.get("mlkem1024_public_b64") if e2ee_bundle else u.mlkem_public_b64) or "N/A")[:40] + "...",
            "slhdsa_public_preview": (u.slhdsa_public_b64[:40] + "...") if u.slhdsa_public_b64 else "N/A",
            "x25519_public_preview": ((e2ee_bundle.get("x25519_public_b64") if e2ee_bundle else u.x25519_public_b64) or "N/A")[:40] + "...",
            "has_e2ee_bundle": bool(e2ee_bundle),
            "e2ee_suite": e2ee_bundle.get("suite") if e2ee_bundle else None,
            "e2ee_fingerprint": e2ee_bundle.get("fingerprint") if e2ee_bundle else None,
            "created_at": u.created_at.isoformat(),
        })
    return jsonify(key_list), 200


@key_bp.route("/versions", methods=["GET"])
def get_my_key_versions():
    """Lists active and archived cryptographic key versions for the current user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    versions = (
        UserKeyVersion.query.filter_by(user_id=session["user_id"])
        .order_by(UserKeyVersion.key_version.desc())
        .all()
    )
    return jsonify([
        {
            "key_version": v.key_version,
            "key_id": v.key_id,
            "custody_mode": v.custody_mode,
            "is_active": v.is_active,
            "created_at": v.created_at.isoformat() if v.created_at else None,
            "retired_at": v.retired_at.isoformat() if v.retired_at else None,
        }
        for v in versions
    ]), 200


@key_bp.route("/rotate", methods=["POST"])
def rotate_keys():
    """
    Rotates identity key suite without losing access to older encrypted data:
    1. Archives current active keypair in `UserKeyVersion` (never overwrites).
    2. Strictly requires unlocked Argon2id `user_kek` so new keys remain `ENC:v2:dual:`.
    3. Increments `active_key_version` and records `UserKeyVersion` entry.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    user_kek = get_cached_user_kek(user_id)
    if not user_kek:
        return jsonify({"error": "Dual-custody KEK locked. Please re-authenticate before rotating keys."}), 403

    try:
        current_ver = int(user.active_key_version or 1)
        existing_v = UserKeyVersion.query.filter_by(user_id=user.id, key_version=current_ver).first()
        if not existing_v:
            # Snapshot pre-rotation active keys before creating next version
            existing_v = UserKeyVersion(
                user_id=user.id,
                key_version=current_ver,
                key_id=f"kv{current_ver}-{uuid.uuid4().hex[:12]}",
                rsa_private_pem=user.rsa_private_pem,
                rsa_public_pem=user.rsa_public_pem,
                mldsa_private_b64=user.mldsa_private_b64,
                mldsa_public_b64=user.mldsa_public_b64,
                x25519_private_b64=user.x25519_private_b64,
                x25519_public_b64=user.x25519_public_b64,
                slhdsa_private_b64=user.slhdsa_private_b64,
                slhdsa_public_b64=user.slhdsa_public_b64,
                mlkem_private_b64=user.mlkem_private_b64,
                mlkem_public_b64=user.mlkem_public_b64,
                ecdsa_private_pem=user.ecdsa_private_pem,
                ecdsa_public_pem=user.ecdsa_public_pem,
                custody_mode="dual" if (user.mlkem_private_b64 or "").startswith("ENC:v2:dual:") else "kms",
                is_active=False,
                retired_at=datetime.utcnow(),
            )
            db.session.add(existing_v)
        else:
            existing_v.is_active = False
            existing_v.retired_at = datetime.utcnow()

        rsa_priv, rsa_pub = generate_rsa_keys()
        ecdsa_priv, ecdsa_pub = generate_ecdsa_p384_keys()
        mldsa_pub, mldsa_priv = generate_pqc_sig_keypair(alg="ML-DSA-87")
        mlkem_pub, mlkem_priv = generate_pqc_kem_keypair(alg="ML-KEM-1024")
        slhdsa_pub, slhdsa_priv = generate_slh_dsa_keypair()
        x25519_priv, x25519_pub = generate_x25519_keypair()

        wrapped = wrap_user_secrets_dual(
            {
                "rsa": rsa_priv,
                "ecdsa": ecdsa_priv,
                "mldsa": mldsa_priv,
                "mlkem": mlkem_priv,
                "slhdsa": slhdsa_priv,
                "x25519": x25519_priv,
            },
            user.id,
            user_kek=user_kek,
        )

        new_ver = current_ver + 1
        new_key_id = f"kv{new_ver}-{uuid.uuid4().hex[:12]}"

        user.rsa_private_pem = wrapped["rsa"]
        user.rsa_public_pem = rsa_pub.decode("utf-8")
        user.ecdsa_private_pem = wrapped["ecdsa"]
        user.ecdsa_public_pem = ecdsa_pub.decode("utf-8")
        user.mldsa_private_b64 = wrapped["mldsa"]
        user.mldsa_public_b64 = base64.b64encode(mldsa_pub).decode("utf-8")
        user.mlkem_private_b64 = wrapped["mlkem"]
        user.mlkem_public_b64 = base64.b64encode(mlkem_pub).decode("utf-8")
        user.slhdsa_private_b64 = wrapped["slhdsa"]
        user.slhdsa_public_b64 = base64.b64encode(slhdsa_pub).decode("utf-8")
        user.x25519_private_b64 = wrapped["x25519"]
        user.x25519_public_b64 = base64.b64encode(x25519_pub).decode("utf-8")
        user.active_key_version = new_ver

        db.session.add(UserKeyVersion(
            user_id=user.id,
            key_version=new_ver,
            key_id=new_key_id,
            rsa_private_pem=user.rsa_private_pem,
            rsa_public_pem=user.rsa_public_pem,
            mldsa_private_b64=user.mldsa_private_b64,
            mldsa_public_b64=user.mldsa_public_b64,
            x25519_private_b64=user.x25519_private_b64,
            x25519_public_b64=user.x25519_public_b64,
            slhdsa_private_b64=user.slhdsa_private_b64,
            slhdsa_public_b64=user.slhdsa_public_b64,
            mlkem_private_b64=user.mlkem_private_b64,
            mlkem_public_b64=user.mlkem_public_b64,
            ecdsa_private_pem=user.ecdsa_private_pem,
            ecdsa_public_pem=user.ecdsa_public_pem,
            custody_mode="dual",
            is_active=True,
        ))

        UserSessionKey.query.filter_by(user_id=user_id).update({"status": "REVOKED"})
        record_audit_event(
            user_id=user_id,
            action="KEY_ROTATION",
            algorithm="ML-KEM-1024 / ML-DSA-87 / SLH-DSA / ECDSA-P384 / X25519",
            mode="SYSTEM",
            result="SUCCESS",
            risk_level="MEDIUM",
            details=f"User {user.username} rotated keys to v{new_ver} ({new_key_id}) under ENC:v2:dual; v{current_ver} archived.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        cache_unlocked_user_keys(user, user_kek=user_kek)
        return jsonify({
            "message": f"Identity key suite rotated to version {new_ver}. Older versions archived for seamless historical decryption.",
            "key_version": new_ver,
            "key_id": new_key_id,
            "custody_mode": "ENC:v2:dual",
            "safety_number": _safety_number(user),
        }), 200
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Key rotation failed: {exc}"}), 500


@key_bp.route("/sessions", methods=["GET"])
def get_sessions():
    """Lists recorded active and revoked session keys for the current user."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    sessions_list = (
        UserSessionKey.query.filter_by(user_id=session["user_id"])
        .order_by(UserSessionKey.created_at.desc())
        .all()
    )
    return jsonify([
        {
            "id": s.id,
            "peer": s.peer.username if s.peer else "Unknown",
            "mode": s.mode,
            "shared_secret_hash": s.shared_secret_hash,
            "status": s.status,
            "created_at": s.created_at.isoformat(),
        }
        for s in sessions_list
    ]), 200


@key_bp.route("/e2ee_bundle", methods=["GET", "POST"])
def manage_e2ee_bundle():
    """
    Zero-Knowledge Browser E2EE Prekey Bundle Endpoint:
    Clients upload ONLY browser-generated public keys (X25519 + ML-KEM-1024 + ML-DSA-87)
    while private keys stay strictly inside browser memory / encrypted IndexedDB.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    if request.method == "GET":
        target_id = request.args.get("user_id", type=int) or session["user_id"]
        target = db.session.get(User, target_id)
        if not target:
            return jsonify({"error": "User not found."}), 404
        bundle = None
        if target.e2ee_public_bundle_json:
            try:
                bundle = json.loads(target.e2ee_public_bundle_json)
            except Exception:
                bundle = None
        return jsonify({
            "user_id": target.id,
            "username": target.username,
            "active_key_version": target.active_key_version or 1,
            "safety_number": _safety_number(target),
            "e2ee_public_bundle": bundle,
        }), 200

    user = db.session.get(User, session["user_id"])
    data = request.get_json(silent=True) or {}
    bundle = data.get("e2ee_public_bundle")
    ok, err = validate_e2ee_public_bundle(bundle)
    if not ok:
        return jsonify({"error": err}), 400

    user.e2ee_public_bundle_json = json.dumps(bundle)
    record_audit_event(
        user_id=user.id,
        action="E2EE_PUBLIC_KEYS_PUBLISHED",
        algorithm="X25519 / ML-KEM-1024 / ML-DSA-87",
        mode="CLIENT-E2EE",
        result="SUCCESS",
        risk_level="LOW",
        details=f"User {user.username} published client-generated public keys to directory (zero private keys transmitted).",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({
        "message": "Browser zero-knowledge E2EE public key bundle published.",
        "safety_number": _safety_number(user),
    }), 200


@key_bp.route("/shamir_backup", methods=["POST"])
def shamir_recovery_split():
    """Splits a user's recovery key seed into t-of-n Shamir threshold shares."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    data = request.get_json(silent=True) or {}
    threshold = int(data.get("threshold", 3))
    total = int(data.get("total", 5))
    user = db.session.get(User, session["user_id"])
    privs = get_user_private_keys(user)
    seed_material = privs.get("x25519_priv") or b"ephemeral-recovery-seed"
    try:
        shares = split_secret_shamir(seed_material[:32], threshold=threshold, total_shares=total)
        reconstructed = reconstruct_secret_shamir(shares[:threshold])
        verified = reconstructed == seed_material[:32]
        return jsonify({
            "threshold": threshold,
            "total_shares": total,
            "shares_preview": [s[:24] + "..." for s in shares],
            "reconstruction_verified": verified,
        }), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@key_bp.route("/zkp_verify", methods=["POST"])
def verify_zkp_identity():
    """Demonstrates Zero-Knowledge Proof of P-384 identity key possession without revealing private scalar."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user = db.session.get(User, session["user_id"])
    if not user or not user.ecdsa_public_pem:
        return jsonify({"error": "ECDSA P-384 key missing for user."}), 400

    privs = get_user_private_keys(user)
    proof = zkp_prove_key_possession(privs["ecdsa_priv"], challenge_context=user.username.encode("utf-8"))
    verified = zkp_verify_key_possession(
        user.ecdsa_public_pem.encode("utf-8"),
        proof,
        challenge_context=user.username.encode("utf-8"),
    )
    return jsonify({"verified": verified, "curve": "NIST P-384", "proof_R": proof["R_b64"][:32] + "..."}), 200


def _routing_token_for_user(user: User) -> str:
    return hashlib.sha3_256(f"quant-route-v1:{user.id}:{user.username}".encode("utf-8")).hexdigest()[:32]


def _check_b64_bytes(val: str, expected_len: int, label: str) -> tuple[bool, str | None]:
    if not isinstance(val, str) or not val:
        return False, f"Missing or invalid {label}."
    try:
        raw = base64.b64decode(val, validate=True)
    except Exception:
        return False, f"Malformed base64 in {label}."
    if len(raw) != expected_len:
        return False, f"Invalid {label} length ({len(raw)} bytes, expected {expected_len})."
    return True, None


@key_bp.route("/prekey_bundle", methods=["POST"])
def publish_x3dh_prekey_bundle():
    """
    Uploads ONLY public Identity Keys + Signed Pre-Key + batch of One-Time Pre-Keys (OTPKs)
    for asynchronous X3DH PQC key agreement. Private keys remain strictly client-side.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True) or {}
    if _contains_private_key_field(data):
        return jsonify({"error": "Private key material must never be uploaded to server."}), 400

    ik_x = str(data.get("identity_x25519_pub_b64", "")).strip()
    ik_kem = str(data.get("identity_mlkem_pub_b64", "")).strip()
    ik_dsa = str(data.get("identity_mldsa_pub_b64", "")).strip()
    spk_id = int(data.get("signed_prekey_id") or 1)
    spk_x = str(data.get("spk_x25519_pub_b64", "")).strip()
    spk_kem = str(data.get("spk_mlkem_pub_b64", "")).strip()
    spk_sig = str(data.get("spk_signature_b64", "")).strip()
    otpk_list = data.get("one_time_prekeys") or []

    for val, exp, lbl in [
        (ik_x, 32, "identity_x25519_pub_b64"),
        (ik_kem, 1568, "identity_mlkem_pub_b64"),
        (ik_dsa, 2592, "identity_mldsa_pub_b64"),
        (spk_x, 32, "spk_x25519_pub_b64"),
        (spk_kem, 1568, "spk_mlkem_pub_b64"),
        (spk_sig, 4627, "spk_signature_b64"),
    ]:
        ok, err = _check_b64_bytes(val, exp, lbl)
        if not ok:
            return jsonify({"error": err}), 400

    if not isinstance(otpk_list, list) or len(otpk_list) > 50:
        return jsonify({"error": "one_time_prekeys must be a list of up to 50 public pre-keys."}), 400

    for item in otpk_list:
        if not isinstance(item, dict) or _contains_private_key_field(item):
            return jsonify({"error": "Invalid OTPK entry or forbidden private field."}), 400
        ok_x, err_x = _check_b64_bytes(str(item.get("opk_x25519_pub_b64", "")).strip(), 32, "opk_x25519_pub_b64")
        if not ok_x:
            return jsonify({"error": err_x}), 400
        ok_k, err_k = _check_b64_bytes(str(item.get("opk_mlkem_pub_b64", "")).strip(), 1568, "opk_mlkem_pub_b64")
        if not ok_k:
            return jsonify({"error": err_k}), 400

    user = db.session.get(User, session["user_id"])
    route_tok = _routing_token_for_user(user)
    rec = UserPreKeyBundle.query.filter_by(user_id=user.id).first()
    if not rec:
        rec = UserPreKeyBundle(
            user_id=user.id,
            routing_token=route_tok,
            identity_x25519_pub_b64=ik_x,
            identity_mlkem_pub_b64=ik_kem,
            identity_mldsa_pub_b64=ik_dsa,
            signed_prekey_id=spk_id,
            spk_x25519_pub_b64=spk_x,
            spk_mlkem_pub_b64=spk_kem,
            spk_signature_b64=spk_sig,
            spk_created_at=datetime.utcnow(),
        )
        db.session.add(rec)
    else:
        rec.routing_token = route_tok
        rec.identity_x25519_pub_b64 = ik_x
        rec.identity_mlkem_pub_b64 = ik_kem
        rec.identity_mldsa_pub_b64 = ik_dsa
        rec.signed_prekey_id = spk_id
        rec.spk_x25519_pub_b64 = spk_x
        rec.spk_mlkem_pub_b64 = spk_kem
        rec.spk_signature_b64 = spk_sig
        rec.spk_created_at = datetime.utcnow()

    # Sync public identity bundle for directory parity (still zero private keys)
    user.e2ee_public_bundle_json = json.dumps({
        "suite": "X3DH-X25519-MLKEM1024-MLDSA87",
        "x25519_public_b64": ik_x,
        "mlkem1024_public_b64": ik_kem,
        "mldsa87_public_b64": ik_dsa,
        "routing_token": route_tok,
        "fingerprint": hashlib.sha3_256(f"{ik_x}|{ik_kem}|{ik_dsa}".encode("utf-8")).hexdigest().upper()[:24],
    })

    # Check ALL historical OTPK IDs for this user so a consumed OTPK can never be re-activated
    existing_ids = {
        r.opk_id
        for r in OneTimePreKey.query.filter_by(user_id=user.id).all()
    }
    added_otpks = 0
    for item in otpk_list:
        opk_id = str(item.get("opk_id") or uuid.uuid4().hex[:16])[:64]
        if opk_id in existing_ids:
            continue
        existing_ids.add(opk_id)
        db.session.add(OneTimePreKey(
            user_id=user.id,
            opk_id=opk_id,
            opk_x25519_pub_b64=str(item["opk_x25519_pub_b64"]).strip(),
            opk_mlkem_pub_b64=str(item["opk_mlkem_pub_b64"]).strip(),
            is_consumed=False,
        ))
        added_otpks += 1

    record_audit_event(
        user_id=user.id,
        action="X3DH_PREKEY_BUNDLE_PUBLISHED",
        algorithm="X25519 + ML-KEM-1024 + ML-DSA-87",
        mode="CLIENT-X3DH",
        result="SUCCESS",
        risk_level="LOW",
        details=f"Published X3DH SPK #{spk_id} and {added_otpks} public OTPKs (zero private keys uploaded).",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    unused_cnt = OneTimePreKey.query.filter_by(user_id=user.id, is_consumed=False).count()
    return jsonify({
        "message": "PQC X3DH Pre-Key Bundle published.",
        "routing_token": route_tok,
        "signed_prekey_id": spk_id,
        "added_otpks": added_otpks,
        "unused_otpk_count": unused_cnt,
    }), 200


@key_bp.route("/prekey_bundle/<int:target_user_id>", methods=["GET"])
def fetch_peer_x3dh_prekey_bundle(target_user_id: int):
    """
    Fetches peer's public Pre-Key Bundle for asynchronous session initiation (even while offline)
    and atomically consumes 1 unused One-Time Pre-Key when available.
    """
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    target = db.session.get(User, target_user_id)
    if not target:
        return jsonify({"error": "Target user not found."}), 404

    rec = UserPreKeyBundle.query.filter_by(user_id=target_user_id).first()
    if not rec:
        # Graceful fallback to e2ee_public_bundle_json if peer hasn't upgraded to SPK/OTPK yet
        fallback_bundle = None
        if target.e2ee_public_bundle_json:
            try:
                fallback_bundle = json.loads(target.e2ee_public_bundle_json)
            except Exception:
                fallback_bundle = None
        return jsonify({
            "user_id": target.id,
            "username": target.username,
            "routing_token": _routing_token_for_user(target),
            "has_x3dh_bundle": False,
            "fallback_bundle": fallback_bundle,
            "one_time_prekey": None,
        }), 200

    consume = str(request.args.get("consume", "1")).strip().lower() not in ("0", "false", "no")
    otpk_payload = None
    otpk_row = (
        OneTimePreKey.query.filter_by(user_id=target_user_id, is_consumed=False)
        .order_by(OneTimePreKey.id.asc())
        .first()
    )
    if otpk_row:
        otpk_payload = {
            "opk_id": otpk_row.opk_id,
            "opk_x25519_pub_b64": otpk_row.opk_x25519_pub_b64,
            "opk_mlkem_pub_b64": otpk_row.opk_mlkem_pub_b64,
        }
        if consume and target_user_id != int(session["user_id"]):
            otpk_row.is_consumed = True
            otpk_row.consumed_at = datetime.utcnow()
            db.session.commit()

    return jsonify({
        "user_id": target.id,
        "username": target.username,
        "routing_token": rec.routing_token,
        "has_x3dh_bundle": True,
        "identity_x25519_pub_b64": rec.identity_x25519_pub_b64,
        "identity_mlkem_pub_b64": rec.identity_mlkem_pub_b64,
        "identity_mldsa_pub_b64": rec.identity_mldsa_pub_b64,
        "signed_prekey_id": rec.signed_prekey_id,
        "spk_x25519_pub_b64": rec.spk_x25519_pub_b64,
        "spk_mlkem_pub_b64": rec.spk_mlkem_pub_b64,
        "spk_signature_b64": rec.spk_signature_b64,
        "one_time_prekey": otpk_payload,
    }), 200


@key_bp.route("/prekey_inventory", methods=["GET"])
def get_my_prekey_inventory():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    user = db.session.get(User, uid)
    rec = UserPreKeyBundle.query.filter_by(user_id=uid).first()
    unused_cnt = OneTimePreKey.query.filter_by(user_id=uid, is_consumed=False).count()
    return jsonify({
        "unused_otpk_count": unused_cnt,
        "signed_prekey_id": rec.signed_prekey_id if rec else 0,
        "routing_token": rec.routing_token if rec else _routing_token_for_user(user),
    }), 200
