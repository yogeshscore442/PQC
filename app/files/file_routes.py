"""
Encrypted File Vault Routes:
- Per-user ownership enforcement (`owner_id` ACL on list, download, delete)
- Strict file-extension ALLOWLIST (blocks .html, .svg, .js, .exe, .sh, etc.) + sanitized MIME type
- Unique `uuid4` blob storage inside `current_app.instance_path/uploads` with atomic write (`os.replace`)
  so identical filenames/contents never collide, overwrite, or cross-delete
- Versioned Hybrid KEM wrapping (`key_version`) with archived `UserKeyVersion` decryption & lazy re-wrap
- In-memory streaming downloads via io.BytesIO with strict CSP sandbox headers
"""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import uuid
from flask import Blueprint, current_app, jsonify, request, send_file, session
from werkzeug.utils import secure_filename

from app.crypto.classical import generate_ecdh_p384_keypair, p384_point_from_pem
from app.crypto.entropy import constant_time_compare
from app.crypto.hybrid import (
    hybrid_x25519_mlkem_decapsulate,
    hybrid_x25519_mlkem_encapsulate,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.key_derivation import derive_hkdf_key
from app.crypto.symmetric import (
    decrypt_aes_gcm,
    decrypt_dual_aead,
    encrypt_aes_gcm,
    encrypt_dual_aead,
    generate_file_encryption_key,
    sha3_256_hash,
    sha3_512_hash,
    shake_256_hash,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import Attachment, GroupMember, User, VaultShareGrant, db
from app.security import get_user_private_keys, record_audit_event, record_security_anomaly
from app.waf import scan_upload_for_malware

files_bp = Blueprint("files", __name__)

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

# Explicit extension ALLOWLIST (blocks HTML, SVG, JS, executables, scripts by default)
ALLOWED_EXTENSIONS = {
    "txt", "md", "csv", "json", "pdf", "png", "jpg", "jpeg", "gif", "webp", "bmp",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "bin", "dat", "tar", "gz", "tgz", "log",
    "mp3", "wav", "mp4", "webm", "mov", "ogg", "aac",
}

_SAFE_MIME_BY_EXT = {
    "txt": "text/plain; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "bmp": "image/bmp",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "zip": "application/zip",
}


def allowed_file(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def sanitize_mime_type(filename: str) -> str:
    ext = filename.rsplit(".", 1)[1].lower() if "." in filename else ""
    return _SAFE_MIME_BY_EXT.get(ext, "application/octet-stream")


def _derive_user_vault_kek(owner_id: int) -> bytes:
    secret = current_app.config["SECRET_KEY"]
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    return derive_hkdf_key(
        secret_bytes + f":vault-owner:{owner_id}".encode("utf-8"),
        length=32,
        info=b"quant-user-file-kek-v2",
        hash_alg="sha512",
    )


def _legacy_vault_master() -> bytes:
    secret = current_app.config.get("SECRET_KEY", "")
    vault_seed = f"platform-vault-{secret}".encode("utf-8")
    return derive_hkdf_key(vault_seed, length=32, info=b"pqc-file-key-wrap")


def _wrap_file_dek(user: User, file_key: bytes, assoc_data: bytes) -> tuple[str, int]:
    key_ver = int(user.active_key_version or 1)
    if user.mlkem_public_b64 and user.x25519_public_b64 and user.ecdsa_public_pem:
        eph_x_priv, eph_x_pub = generate_x25519_keypair()
        eph_p_priv, eph_p_pub = generate_ecdh_p384_keypair()
        kem_ct, wrap_key = max_hybrid_encapsulate(
            eph_x_priv,
            base64.b64decode(user.x25519_public_b64),
            eph_p_priv,
            p384_point_from_pem(user.ecdsa_public_pem),
            base64.b64decode(user.mlkem_public_b64),
            extra_context=assoc_data,
        )
        fk_ct, fk_iv, fk_tag = encrypt_dual_aead(wrap_key, file_key, b"file-key-wrap-v3")
        wrapped = json.dumps({
            "v": "max-dual-file-v3",
            "key_version": key_ver,
            "eph_x25519": base64.b64encode(eph_x_pub).decode("ascii"),
            "eph_p384": base64.b64encode(eph_p_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "fk_ct": fk_ct,
            "fk_iv": fk_iv,
            "fk_tag": fk_tag,
        })
        return wrapped, key_ver
    if user.mlkem_public_b64 and user.x25519_public_b64:
        eph_priv, eph_pub = generate_x25519_keypair()
        kem_ct, wrap_key = hybrid_x25519_mlkem_encapsulate(
            eph_priv,
            base64.b64decode(user.x25519_public_b64),
            base64.b64decode(user.mlkem_public_b64),
            kem_alg="ML-KEM-1024",
            extra_context=assoc_data,
        )
        fk_ct, fk_iv, fk_tag = encrypt_aes_gcm(wrap_key, file_key, b"file-key-wrap-v2")
        wrapped = json.dumps({
            "v": "hybrid-file-v2",
            "key_version": key_ver,
            "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "fk_ct": fk_ct,
            "fk_iv": fk_iv,
            "fk_tag": fk_tag,
        })
        return wrapped, key_ver

    user_kek = _derive_user_vault_kek(user.id)
    fk_enc, fk_iv, fk_tag = encrypt_aes_gcm(user_kek, file_key, b"file-key-wrap")
    return f"{fk_enc}:{fk_iv}:{fk_tag}", key_ver


def _atomic_write_blob(uploads_dir: str, blob_bytes: bytes) -> str:
    """Writes encrypted ciphertext atomically under a unique UUID4 filename."""
    os.makedirs(uploads_dir, exist_ok=True)
    final_path = os.path.join(uploads_dir, f"{uuid.uuid4().hex}.enc")
    fd, tmp_path = tempfile.mkstemp(dir=uploads_dir, prefix=".tmp_", suffix=".enc")
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(blob_bytes)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, final_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    return final_path


@files_bp.route("/upload", methods=["POST"])
def upload_file():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    if "file" not in request.files:
        return jsonify({"error": "No file provided in request."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No file selected."}), 400

    custom_name = str(request.form.get("custom_filename", "")).strip()
    if custom_name:
        if "." not in custom_name and "." in file.filename:
            orig_ext = file.filename.rsplit(".", 1)[-1]
            custom_name = f"{custom_name}.{orig_ext}"
        raw_target_name = custom_name
    else:
        raw_target_name = file.filename

    filename = secure_filename(raw_target_name)
    if not filename or not allowed_file(filename):
        ext = raw_target_name.rsplit(".", 1)[-1].upper() if "." in raw_target_name else "UNKNOWN"
        return jsonify({"error": f'File type ".{ext}" is not in the security allowlist.'}), 400

    raw_bytes = file.read(MAX_FILE_SIZE + 1)
    if len(raw_bytes) > MAX_FILE_SIZE:
        return jsonify({"error": f"File exceeds maximum size limit of {MAX_FILE_SIZE // (1024 * 1024)} MB."}), 400

    is_client_e2ee = str(request.form.get("client_e2ee", "")).strip().lower() in ("1", "true", "yes")
    if is_client_e2ee:
        encrypted_file_key = str(request.form.get("encrypted_file_key", "")).strip()
        iv_b64 = str(request.form.get("iv", "")).strip()
        auth_tag_b64 = str(request.form.get("auth_tag", "")).strip()
        sha3_digest = str(request.form.get("sha3_digest", "")).strip() or f"SHA256:{sha3_256_hash(raw_bytes)}"
        cipher_suite = str(request.form.get("cipher_suite", "ML-KEM-1024 + AES-256-GCM")).strip()[:80]
        try:
            orig_size = int(request.form.get("original_size") or len(raw_bytes))
        except (TypeError, ValueError):
            orig_size = len(raw_bytes)

        if not raw_bytes or not encrypted_file_key or not iv_b64 or not auth_tag_b64:
            return jsonify({"error": "Incomplete client-side E2EE file metadata."}), 400

        uploads_dir = os.path.join(current_app.instance_path, "uploads")
        storage_path = _atomic_write_blob(uploads_dir, raw_bytes)
        attachment = Attachment(
            owner_id=user_id,
            filename=filename,
            file_type=sanitize_mime_type(filename),
            file_size=orig_size,
            encrypted_size=len(raw_bytes),
            is_client_e2ee=True,
            cipher_suite=cipher_suite,
            storage_path=storage_path,
            encrypted_file_key=encrypted_file_key,
            key_version=int(user.active_key_version or 1),
            iv=iv_b64,
            auth_tag=auth_tag_b64,
            sha3_digest=sha3_digest,
        )
        db.session.add(attachment)
        db.session.flush()
        record_audit_event(
            user_id=user_id,
            action="FILE_E2EE_UPLOAD",
            algorithm=cipher_suite,
            mode="CLIENT-E2EE-VAULT",
            result="SUCCESS",
            risk_level="LOW",
            details=f"File '{filename}' ({orig_size} bytes -> {len(raw_bytes)} encrypted bytes) stored zero-knowledge.",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({
            "message": "File encrypted client-side and stored securely.",
            "attachment": attachment.to_dict(),
        }), 201

    strict_magic = (not current_app.config.get("TESTING")) or bool(current_app.config.get("STRICT_MAGIC_HEADERS", False))
    malware_err = scan_upload_for_malware(filename, raw_bytes, strict_magic=strict_magic)
    if malware_err:
        record_security_anomaly(request.remote_addr, "malware_upload", weight=10)
        record_audit_event(
            user_id=user_id,
            action="MALWARE_UPLOAD_BLOCKED",
            algorithm="Magic-Byte + Polyglot Scanner",
            mode="WAF-SHIELD",
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked upload '{filename}': {malware_err}",
            ip_address=request.remote_addr,
        )
        return jsonify({"error": malware_err}), 400

    file_key = generate_file_encryption_key()
    hash_algo = request.form.get("hash_algo", "sha3_512").lower().strip()

    if hash_algo in ("sha3_256", "sha3-256", "256"):
        sha3_digest = sha3_256_hash(raw_bytes)
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHA3-256"
    elif hash_algo in ("shake_256", "shake-256", "shake"):
        sha3_digest = f"SHAKE-256:{shake_256_hash(raw_bytes, 64)}"
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHAKE-256"
    else:
        sha3_digest = f"SHA3-512:{sha3_512_hash(raw_bytes)}"
        algo_name = "Dual-AEAD (ChaCha20+AES-256-GCM) / SHA3-512"

    assoc_data = f"file-{user_id}-{filename}-{sha3_digest[:16]}".encode("utf-8")
    ciphertext_b64, iv_b64, tag_b64 = encrypt_dual_aead(file_key, raw_bytes, assoc_data)

    uploads_dir = os.path.join(current_app.instance_path, "uploads")
    storage_path = _atomic_write_blob(uploads_dir, base64.b64decode(ciphertext_b64))
    wrapped_file_key, key_ver = _wrap_file_dek(user, file_key, assoc_data)

    attachment = Attachment(
        owner_id=user_id,
        filename=filename,
        file_type=sanitize_mime_type(filename),
        file_size=len(raw_bytes),
        storage_path=storage_path,
        encrypted_file_key=wrapped_file_key,
        key_version=key_ver,
        iv=iv_b64,
        auth_tag=tag_b64,
        sha3_digest=sha3_digest,
    )
    db.session.add(attachment)
    db.session.flush()

    record_audit_event(
        user_id=user_id,
        action="FILE_ENCRYPT_UPLOAD",
        algorithm=algo_name,
        mode="HYBRID-VAULT",
        result="SUCCESS",
        risk_level="LOW",
        details=f"File '{filename}' ({len(raw_bytes)} bytes, kv{key_ver}) encrypted and stored atomically.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()

    return jsonify({
        "message": "File uploaded and encrypted successfully.",
        "attachment": attachment.to_dict(),
    }), 201


@files_bp.route("/list", methods=["GET"])
def list_files():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    user_id = session["user_id"]
    if session.get("role") == "admin":
        files = Attachment.query.order_by(Attachment.timestamp.desc()).all()
    else:
        files = Attachment.query.filter_by(owner_id=user_id).order_by(Attachment.timestamp.desc()).all()
    return jsonify([f.to_dict() for f in files]), 200


def _verified_vault_blob_path(storage_path: str) -> str:
    """Strictly validates vault blob path stays inside `instance/uploads` (blocks path/symlink traversal)."""
    uploads_dir = os.path.realpath(os.path.join(current_app.instance_path, "uploads"))
    target = os.path.realpath(storage_path or "")
    if os.path.commonpath([uploads_dir, target]) != uploads_dir or not target.endswith(".enc"):
        raise PermissionError("Vault storage path escaped authorized directory.")
    return target


def _user_can_access_attachment(attachment: Attachment, user_id: int, role: str | None = None) -> VaultShareGrant | bool:
    """Owner/admin OR explicit peer/group VaultShareGrant holder can access encrypted blob."""
    if not attachment:
        return False
    if attachment.owner_id == user_id or role == "admin":
        return True
    peer_grant = VaultShareGrant.query.filter_by(attachment_id=attachment.id, peer_id=user_id).first()
    if peer_grant:
        return peer_grant
    memberships = GroupMember.query.filter_by(user_id=user_id).all()
    gids = [m.group_id for m in memberships]
    if gids:
        grp_grant = VaultShareGrant.query.filter(
            VaultShareGrant.attachment_id == attachment.id,
            VaultShareGrant.group_id.in_(gids),
        ).first()
        if grp_grant:
            return grp_grant
    return False


def _unwrap_attachment_dek(attachment: Attachment, owner_id: int, user_privs_user: User | None = None) -> tuple[bytes | None, bool]:
    aad_name = attachment.aad_filename or attachment.filename
    assoc_data = f"file-{owner_id}-{aad_name}-{attachment.sha3_digest[:16]}".encode("utf-8")
    is_dual_payload = False
    file_key = None
    if attachment.encrypted_file_key.startswith("{"):
        wrap_obj = json.loads(attachment.encrypted_file_key)
        owner = user_privs_user or db.session.get(User, owner_id)
        wrap_kv = int(wrap_obj.get("key_version") or attachment.key_version or 1)
        owner_privs = get_user_private_keys(owner, key_version=wrap_kv)
        if wrap_obj.get("v") == "max-dual-file-v3":
            is_dual_payload = True
            wrap_key = max_hybrid_decapsulate(
                owner_privs["x25519_priv"],
                base64.b64decode(wrap_obj["eph_x25519"]),
                owner_privs["ecdsa_priv"],
                base64.b64decode(wrap_obj["eph_p384"]),
                base64.b64decode(wrap_obj["kem_ct"]),
                owner_privs["mlkem_priv"],
                extra_context=assoc_data,
            )
            file_key = decrypt_dual_aead(wrap_key, wrap_obj["fk_ct"], wrap_obj["fk_iv"], wrap_obj["fk_tag"], b"file-key-wrap-v3")
        else:
            wrap_key = hybrid_x25519_mlkem_decapsulate(
                owner_privs["x25519_priv"],
                base64.b64decode(wrap_obj["eph_x25519"]),
                base64.b64decode(wrap_obj["kem_ct"]),
                owner_privs["mlkem_priv"],
                kem_alg="ML-KEM-1024",
                extra_context=assoc_data,
            )
            file_key = decrypt_aes_gcm(wrap_key, wrap_obj["fk_ct"], wrap_obj["fk_iv"], wrap_obj["fk_tag"], b"file-key-wrap-v2")
    else:
        fk_enc, fk_iv, fk_tag = attachment.encrypted_file_key.split(":")
        for candidate_kek in (_derive_user_vault_kek(owner_id), _legacy_vault_master()):
            try:
                file_key = decrypt_aes_gcm(candidate_kek, fk_enc, fk_iv, fk_tag, b"file-key-wrap")
                break
            except Exception as unwrap_exc:
                current_app.logger.debug("Candidate vault KEK skipped: %s", unwrap_exc)
    return file_key, is_dual_payload


@files_bp.route("/share", methods=["POST"])
def share_vault_file():
    """Authorizes a vaulted encrypted file for a specific peer or group in chat (vault-first sharing)."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    owner_id = int(session["user_id"])
    data = request.get_json(silent=True) or {}
    file_id = data.get("file_id")
    peer_id = data.get("peer_id")
    group_id = data.get("group_id")
    if not file_id or (not peer_id and not group_id):
        return jsonify({"error": "file_id and either peer_id or group_id are required."}), 400

    attachment = db.session.get(Attachment, int(file_id))
    if not attachment:
        return jsonify({"error": "Vault file not found."}), 404
    if attachment.owner_id != owner_id and session.get("role") != "admin":
        return jsonify({"error": "Only the vault owner can share this file."}), 403

    if group_id:
        mem = GroupMember.query.filter_by(group_id=int(group_id), user_id=owner_id).first()
        if not mem:
            return jsonify({"error": "You are not a member of the target group."}), 403

    wrapped_share_json = None
    if not attachment.is_client_e2ee:
        try:
            file_key, is_dual_payload = _unwrap_attachment_dek(attachment, attachment.owner_id or owner_id)
            if not file_key:
                return jsonify({"error": "Unable to unwrap vault DEK for sharing."}), 500
            share_kek = _derive_user_vault_kek(0)
            ct, iv_b64, tag_b64 = encrypt_aes_gcm(share_kek, file_key, f"share-{attachment.id}".encode("utf-8"))
            wrapped_share_json = json.dumps({"ct": ct, "iv": iv_b64, "tag": tag_b64, "dual": is_dual_payload})
        except PermissionError:
            return jsonify({"error": "Sign in again to unlock your vault keys before sharing."}), 403

    existing = VaultShareGrant.query.filter_by(
        attachment_id=attachment.id,
        peer_id=int(peer_id) if peer_id else None,
        group_id=int(group_id) if group_id else None,
    ).first()
    if existing:
        if wrapped_share_json:
            existing.wrapped_key_for_share = wrapped_share_json
    else:
        grant = VaultShareGrant(
            attachment_id=attachment.id,
            owner_id=owner_id,
            peer_id=int(peer_id) if peer_id else None,
            group_id=int(group_id) if group_id else None,
            wrapped_key_for_share=wrapped_share_json,
        )
        db.session.add(grant)

    record_audit_event(
        user_id=owner_id,
        action="FILE_SHARED_FROM_VAULT",
        algorithm=attachment.cipher_suite or "ML-KEM-1024 + AES-256-GCM",
        mode="VAULT-CHAT-SHARE",
        result="SUCCESS",
        risk_level="LOW",
        details=f"Shared vaulted file '{attachment.filename}' (#{attachment.id}) to {'group #' + str(group_id) if group_id else 'peer #' + str(peer_id)}.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({"shared": True, "attachment": attachment.to_dict()}), 200


@files_bp.route("/e2ee_meta/<int:file_id>", methods=["GET"])
def get_e2ee_file_meta(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404
    access_grant = _user_can_access_attachment(attachment, uid, session.get("role"))
    if not access_grant:
        return jsonify({"error": "Access denied: You do not own this file."}), 403
    meta = attachment.to_dict()
    if (
        attachment.owner_id != uid
        and isinstance(access_grant, VaultShareGrant)
        and access_grant.wrapped_key_for_share
    ):
        meta["encrypted_file_key"] = access_grant.wrapped_key_for_share
    else:
        meta["encrypted_file_key"] = attachment.encrypted_file_key
    return jsonify(meta), 200


@files_bp.route("/download/<int:file_id>", methods=["GET"])
def download_file(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = int(session["user_id"])
    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404

    access_grant = _user_can_access_attachment(attachment, user_id, session.get("role"))
    if not access_grant:
        return jsonify({"error": "Access denied: You do not own this file."}), 403

    try:
        safe_path = _verified_vault_blob_path(attachment.storage_path)
    except PermissionError:
        return jsonify({"error": "Invalid storage path reference blocked."}), 403

    if not os.path.exists(safe_path):
        return jsonify({"error": "Encrypted file blob missing on storage."}), 404

    if attachment.is_client_e2ee:
        with open(safe_path, "rb") as f:
            raw_ct = f.read()
        resp = send_file(
            io.BytesIO(raw_ct),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"{attachment.filename}.enc",
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return resp

    try:
        with open(safe_path, "rb") as f:
            ciphertext_b64 = base64.b64encode(f.read()).decode("utf-8")

        owner_id = attachment.owner_id or user_id
        aad_name = attachment.aad_filename or attachment.filename
        assoc_data = f"file-{owner_id}-{aad_name}-{attachment.sha3_digest[:16]}".encode("utf-8")
        legacy_assoc = f"file-{aad_name}-{attachment.sha3_digest[:16]}".encode("utf-8")

        file_key = None
        is_dual_payload = False
        if isinstance(access_grant, VaultShareGrant) and access_grant.wrapped_key_for_share:
            sg = json.loads(access_grant.wrapped_key_for_share)
            share_kek = _derive_user_vault_kek(0)
            file_key = decrypt_aes_gcm(share_kek, sg["ct"], sg["iv"], sg["tag"], f"share-{attachment.id}".encode("utf-8"))
            is_dual_payload = bool(sg.get("dual"))
        else:
            file_key, is_dual_payload = _unwrap_attachment_dek(attachment, owner_id)
            if attachment.encrypted_file_key.startswith("{"):
                wrap_obj = json.loads(attachment.encrypted_file_key)
                owner = db.session.get(User, owner_id)
                wrap_kv = int(wrap_obj.get("key_version") or attachment.key_version or 1)
                if owner and wrap_kv < int(owner.active_key_version or 1):
                    new_wrap, new_ver = _wrap_file_dek(owner, file_key, assoc_data)
                    attachment.encrypted_file_key = new_wrap
                    attachment.key_version = new_ver
                    db.session.commit()

        if not file_key:
            return jsonify({"error": "Failed to unwrap file encryption key."}), 500

        if is_dual_payload:
            decrypted_raw = decrypt_dual_aead(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, assoc_data)
        else:
            try:
                decrypted_raw = decrypt_aes_gcm(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, assoc_data)
            except Exception:
                decrypted_raw = decrypt_aes_gcm(file_key, ciphertext_b64, attachment.iv, attachment.auth_tag, legacy_assoc)

        if attachment.sha3_digest.startswith("SHA3-512:"):
            expected = attachment.sha3_digest.split(":", 1)[1]
            if not constant_time_compare(sha3_512_hash(decrypted_raw), expected):
                return jsonify({"error": "SHA3-512 integrity check failed!"}), 400
        elif attachment.sha3_digest.startswith("SHAKE-256:"):
            expected = attachment.sha3_digest.split(":", 1)[1]
            if not constant_time_compare(shake_256_hash(decrypted_raw, 64), expected):
                return jsonify({"error": "SHAKE-256 integrity check failed!"}), 400
        else:
            if not constant_time_compare(sha3_256_hash(decrypted_raw), attachment.sha3_digest):
                return jsonify({"error": "SHA3-256 integrity check failed!"}), 400

        resp = send_file(
            io.BytesIO(decrypted_raw),
            mimetype=sanitize_mime_type(attachment.filename),
            as_attachment=True,
            download_name=attachment.filename,
        )
        # Neutralize active content execution even if saved/opened cleanly
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return resp
    except Exception as exc:
        return jsonify({"error": f"Failed to decrypt and download file: {exc}"}), 500


@files_bp.route("/delete/<int:file_id>", methods=["DELETE", "POST"])
def delete_file(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404

    if attachment.owner_id != session["user_id"] and session.get("role") != "admin":
        return jsonify({"error": "Access denied: You do not own this file."}), 403

    try:
        safe_path = _verified_vault_blob_path(attachment.storage_path)
        if os.path.exists(safe_path):
            os.remove(safe_path)
    except Exception as exc:
        current_app.logger.debug("Vault file cleanup note: %s", exc)

    VaultShareGrant.query.filter_by(attachment_id=attachment.id).delete()
    db.session.delete(attachment)
    db.session.commit()
    return jsonify({"message": "File deleted successfully."}), 200


@files_bp.route("/rename/<int:file_id>", methods=["PATCH", "POST"])
def rename_file(file_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    attachment = db.session.get(Attachment, file_id)
    if not attachment:
        return jsonify({"error": "File not found."}), 404

    uid = int(session["user_id"])
    if attachment.owner_id != uid and session.get("role") != "admin":
        return jsonify({"error": "Access denied: You do not own this file."}), 403

    data = request.get_json(silent=True) or {}
    raw_name = str(data.get("filename", "")).strip()
    if not raw_name:
        return jsonify({"error": "New filename cannot be empty."}), 400

    # Sanitize basename while preserving valid multi-word / dotted names
    sanitized = os.path.basename(raw_name.replace("\\", "/")).strip()
    if not sanitized or sanitized in (".", ".."):
        return jsonify({"error": "Invalid filename."}), 400
    if len(sanitized) > 180:
        sanitized = sanitized[:180]

    # Preserve existing extension if user edited only the stem
    if "." not in sanitized and "." in attachment.filename:
        ext = attachment.filename.rsplit(".", 1)[1]
        sanitized = f"{sanitized}.{ext}"

    if not allowed_file(sanitized):
        return jsonify({"error": "File extension not permitted in Encrypted File Wallet."}), 400

    old_name = attachment.filename
    if not attachment.aad_filename:
        attachment.aad_filename = old_name
    attachment.filename = sanitized

    record_audit_event(
        user_id=uid,
        action="FILE_RENAMED",
        algorithm=attachment.cipher_suite or "ML-KEM-1024 + AES-256-GCM",
        mode="HYBRID-VAULT",
        result="SUCCESS",
        risk_level="LOW",
        details=f"Renamed vault file #{attachment.id} from '{old_name}' to '{sanitized}'.",
        ip_address=request.remote_addr,
        commit=False,
    )
    db.session.commit()
    return jsonify({
        "renamed": True,
        "message": f"Renamed to '{sanitized}'.",
        "attachment": attachment.to_dict(),
    }), 200
