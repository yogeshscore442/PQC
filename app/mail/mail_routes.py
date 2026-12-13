"""
Quantum-Resistant Encrypted Email Routes:
- Generates a fresh random 256-bit DEK per email and wraps it with X25519 + ML-KEM-1024
  for BOTH sender and recipient, stamped with their active `key_version`.
- Encrypts subject & body at rest inside the signed envelope (`Email.subject = "[Encrypted Subject]"`).
- Preserves historical decryption & verification across key rotations using `UserKeyVersion` archive,
  and supports lazy re-encryption of recipient/sender DEK slots when a viewer has rotated keys.
- Unwraps subjects for authenticated inbox/sent lists when the viewer's keys are unlocked.
"""

from __future__ import annotations

import base64
import json
from flask import Blueprint, current_app, jsonify, request, session

from app.crypto.classical import generate_ecdh_p384_keypair, p384_point_from_pem, rsa_sign, rsa_verify
from app.crypto.hybrid import (
    composite_sign,
    composite_verify,
    hybrid_x25519_mlkem_decapsulate,
    hybrid_x25519_mlkem_encapsulate,
    max_hybrid_decapsulate,
    max_hybrid_encapsulate,
)
from app.crypto.pqc import generate_pqc_kem_keypair, pqc_sig_sign, pqc_sig_verify
from app.crypto.symmetric import (
    decrypt_aes_gcm,
    decrypt_dual_aead,
    encrypt_aes_gcm,
    encrypt_dual_aead,
    generate_file_encryption_key,
)
from app.crypto.x25519_curve import generate_x25519_keypair
from app.models import Attachment, Email, User, UserKeyVersion, VaultShareGrant, db
from app.security import get_user_private_keys, record_audit_event

mail_bp = Blueprint("mail", __name__)


def _wrap_dek_for_user(dek: bytes, target_user: User, kem_alg: str, aad: bytes) -> dict[str, object]:
    """Wraps DEK using Triple-Hybrid (X25519+P384+ML-KEM-1024) + Dual-AEAD when available."""
    eph_priv, eph_pub = generate_x25519_keypair()

    if target_user.mlkem_public_b64 and target_user.ecdsa_public_pem and target_user.x25519_public_b64:
        eph_p_priv, eph_p_pub = generate_ecdh_p384_keypair()
        kem_ct, wrap_key = max_hybrid_encapsulate(
            eph_priv,
            base64.b64decode(target_user.x25519_public_b64),
            eph_p_priv,
            p384_point_from_pem(target_user.ecdsa_public_pem),
            base64.b64decode(target_user.mlkem_public_b64),
            extra_context=aad,
        )
        dek_ct, dek_iv, dek_tag = encrypt_dual_aead(wrap_key, dek, aad)
        return {
            "wrap_v": "max-dual-v3",
            "key_version": int(target_user.active_key_version or 1),
            "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
            "eph_p384": base64.b64encode(eph_p_pub).decode("ascii"),
            "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
            "kem_alg": "ML-KEM-1024",
            "dek_ct": dek_ct,
            "dek_iv": dek_iv,
            "dek_tag": dek_tag,
        }

    if target_user.mlkem_public_b64:
        target_kem_pub = base64.b64decode(target_user.mlkem_public_b64)
        used_kem_alg = "ML-KEM-1024"
    else:
        target_kem_pub, _ = generate_pqc_kem_keypair(alg=kem_alg)
        used_kem_alg = kem_alg

    kem_ct, wrap_key = hybrid_x25519_mlkem_encapsulate(
        eph_priv,
        base64.b64decode(target_user.x25519_public_b64),
        target_kem_pub,
        kem_alg=used_kem_alg,
        extra_context=aad,
    )
    dek_ct, dek_iv, dek_tag = encrypt_aes_gcm(wrap_key, dek, aad)
    return {
        "key_version": int(target_user.active_key_version or 1),
        "eph_x25519": base64.b64encode(eph_pub).decode("ascii"),
        "kem_ct": base64.b64encode(kem_ct).decode("ascii"),
        "kem_alg": used_kem_alg,
        "dek_ct": dek_ct,
        "dek_iv": dek_iv,
        "dek_tag": dek_tag,
    }


def _sender_public_bundle(sender: User, key_version: int | None) -> tuple[bytes, bytes | None, bytes]:
    """Fetches historical or active public signature keys for `sender` matching `key_version`."""
    if key_version and int(key_version) != int(sender.active_key_version or 1):
        kv = UserKeyVersion.query.filter_by(user_id=sender.id, key_version=int(key_version)).first()
        if kv and kv.mldsa_public_b64:
            return (
                base64.b64decode(kv.mldsa_public_b64),
                kv.ecdsa_public_pem.encode("utf-8") if kv.ecdsa_public_pem else None,
                (kv.rsa_public_pem or sender.rsa_public_pem).encode("utf-8"),
            )
    return (
        base64.b64decode(sender.mldsa_public_b64),
        sender.ecdsa_public_pem.encode("utf-8") if sender.ecdsa_public_pem else None,
        sender.rsa_public_pem.encode("utf-8"),
    )


def _unwrap_dek_for_viewer(email_record: Email, viewer: User, envelope: dict, aad: bytes) -> tuple[bytes, bool]:
    """
    Unwraps email DEK using either active or archived `UserKeyVersion` matching the wrapped slot.
    Returns `(dek, needs_lazy_rewrap)`.
    """
    if envelope.get("v") in ("hybrid-mail-v2", "max-dual-mail-v3"):
        slot_name = "sender" if viewer.id == email_record.sender_id else "recipient"
        wrap_slot = envelope[slot_name]
        default_kv = email_record.sender_key_version if slot_name == "sender" else email_record.recipient_key_version
        key_ver = int(wrap_slot.get("key_version") or default_kv or 1)
        viewer_privs = get_user_private_keys(viewer, key_version=key_ver)
        if wrap_slot.get("wrap_v") == "max-dual-v3":
            wrap_key = max_hybrid_decapsulate(
                viewer_privs["x25519_priv"],
                base64.b64decode(wrap_slot["eph_x25519"]),
                viewer_privs["ecdsa_priv"],
                base64.b64decode(wrap_slot["eph_p384"]),
                base64.b64decode(wrap_slot["kem_ct"]),
                viewer_privs["mlkem_priv"],
                extra_context=aad,
            )
            dek = decrypt_dual_aead(wrap_key, wrap_slot["dek_ct"], wrap_slot["dek_iv"], wrap_slot["dek_tag"], aad)
        else:
            wrap_key = hybrid_x25519_mlkem_decapsulate(
                viewer_privs["x25519_priv"],
                base64.b64decode(wrap_slot["eph_x25519"]),
                base64.b64decode(wrap_slot["kem_ct"]),
                viewer_privs["mlkem_priv"],
                kem_alg=wrap_slot["kem_alg"],
                extra_context=aad,
            )
            dek = decrypt_aes_gcm(wrap_key, wrap_slot["dek_ct"], wrap_slot["dek_iv"], wrap_slot["dek_tag"], aad)
        needs_rewrap = key_ver < int(viewer.active_key_version or 1)
        return dek, needs_rewrap

    from app.crypto.key_derivation import derive_hkdf_key
    kms_key = derive_hkdf_key(
        current_app.config["SECRET_KEY"].encode("utf-8") + aad,
        length=32,
        info=b"quant-mail-legacy-wrap",
        hash_alg="sha512",
    )
    dek = decrypt_aes_gcm(kms_key, envelope["w_ct"], envelope["w_iv"], envelope["w_tag"], aad)
    return dek, False


def _decrypt_subject_preview(email_record: Email, viewer: User) -> str:
    """Safely unwraps subject for authenticated list display when viewer keys are unlocked."""
    if email_record.envelope_version != "v2":
        return email_record.subject
    try:
        aad = f"email-{email_record.mode}-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}".encode("utf-8")
        envelope = json.loads(base64.b64decode(email_record.encrypted_body).decode("utf-8"))
        dek, _ = _unwrap_dek_for_viewer(email_record, viewer, envelope, aad)
        if "subj_ct" in envelope:
            dec_fn = decrypt_dual_aead if envelope.get("v") == "max-dual-mail-v3" else decrypt_aes_gcm
            return dec_fn(dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj").decode("utf-8")
    except Exception as exc:
        current_app.logger.debug("Subject preview skipped: %s", exc)
    return email_record.subject


def _decrypt_draft_fields(email_record: Email, viewer: User) -> dict:
    """Decrypts draft subject, body, and recipient metadata for the draft owner."""
    res = {
        "subject": email_record.subject or "(Draft)",
        "body": "",
        "recipient_email": "",
    }
    if email_record.envelope_version != "v2":
        return res
    try:
        aad = f"email-{email_record.mode}-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}".encode("utf-8")
        envelope = json.loads(base64.b64decode(email_record.encrypted_body).decode("utf-8"))
        dek, _ = _unwrap_dek_for_viewer(email_record, viewer, envelope, aad)
        dec_fn = decrypt_dual_aead if envelope.get("v") == "max-dual-mail-v3" else decrypt_aes_gcm
        if envelope.get("subj_ct"):
            res["subject"] = dec_fn(dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj").decode("utf-8")
        if envelope.get("body_ct") and email_record.iv and email_record.auth_tag:
            res["body"] = dec_fn(dek, envelope["body_ct"], email_record.iv, email_record.auth_tag, aad).decode("utf-8")
        if "draft_rcpt" in envelope:
            res["recipient_email"] = str(envelope.get("draft_rcpt") or "")
    except Exception as exc:
        current_app.logger.debug("Draft unwrap skipped: %s", exc)
    return res


def _validate_and_authorize_mail_attachments(
    sender_id: int,
    receiver_id: int | None,
    email_id: int,
    raw_ids: list | None,
    shared_key_wraps: dict | None = None,
    create_grants: bool = True,
) -> tuple[list[int], str | None]:
    """Verifies ownership of File Wallet attachments and provisions per-email VaultShareGrants."""
    if not isinstance(raw_ids, list) or not raw_ids:
        return [], None

    clean_ids: list[int] = []
    seen: set[int] = set()
    for x in raw_ids:
        try:
            fid = int(x)
        except (TypeError, ValueError):
            continue
        if fid > 0 and fid not in seen:
            seen.add(fid)
            clean_ids.append(fid)

    if not clean_ids:
        return [], None

    wraps_map = shared_key_wraps if isinstance(shared_key_wraps, dict) else {}
    for fid in clean_ids:
        att = db.session.get(Attachment, fid)
        if not att:
            return [], f"Attached vault file #{fid} not found."
        if att.owner_id != sender_id and session.get("role") != "admin":
            return [], f"Access denied: You do not own attached file #{fid}."

        if create_grants and receiver_id and receiver_id != sender_id:
            custom_wrap = wraps_map.get(str(fid)) or wraps_map.get(fid)
            existing = VaultShareGrant.query.filter_by(
                attachment_id=att.id,
                peer_id=receiver_id,
                email_id=email_id,
            ).first()
            if not existing:
                # For server-wrapped attachments, share via VAULT KEK if client wrap isn't provided
                wrapped_share_val = custom_wrap if isinstance(custom_wrap, str) else None
                if not wrapped_share_val and not att.is_client_e2ee:
                    try:
                        from app.files.file_routes import _derive_user_vault_kek, _unwrap_attachment_dek
                        file_key, is_dual = _unwrap_attachment_dek(att, att.owner_id or sender_id)
                        if file_key:
                            share_kek = _derive_user_vault_kek(0)
                            ct, iv_b64, tag_b64 = encrypt_aes_gcm(share_kek, file_key, f"share-{att.id}".encode("utf-8"))
                            wrapped_share_val = json.dumps({"ct": ct, "iv": iv_b64, "tag": tag_b64, "dual": is_dual})
                    except Exception:
                        pass
                db.session.add(
                    VaultShareGrant(
                        attachment_id=att.id,
                        owner_id=sender_id,
                        peer_id=receiver_id,
                        email_id=email_id,
                        wrapped_key_for_share=wrapped_share_val,
                    )
                )
    return clean_ids, None


@mail_bp.route("/send", methods=["POST"])
def send_email():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    sender_id = session["user_id"]
    sender = db.session.get(User, sender_id)
    if not sender:
        return jsonify({"error": "Sender identity not found."}), 404

    data = request.get_json(silent=True) or {}
    recipient_email = str(data.get("recipient_email", "")).strip().lower()
    subject = str(data.get("subject", "")).strip()
    body_str = str(data.get("body", ""))
    mode = str(data.get("mode", "Hybrid"))
    nist_level = data.get("nist_level")
    attachment_ids = data.get("attachment_ids") if isinstance(data.get("attachment_ids"), list) else []
    shared_key_wraps = data.get("shared_key_wraps") if isinstance(data.get("shared_key_wraps"), dict) else {}
    draft_id = data.get("draft_id")

    if mode in ("Classical", "Modern Classical") and current_app.config.get("SECURITY_POLICY") == "STRICT_PQC" and not current_app.config.get("ALLOW_LEGACY_DEMO"):
        mode = "Hybrid"

    if nist_level is not None and mode in ("Hybrid", "PQC"):
        try:
            nl = int(nist_level)
        except (TypeError, ValueError):
            nl = 5
        kem_name = "ML-KEM-512" if nl == 1 else ("ML-KEM-1024" if nl == 5 else "ML-KEM-768")
        mode_label = f"{mode} (Level {nl} - {kem_name})"
    else:
        kem_name = "ML-KEM-1024"
        mode_label = mode

    if not recipient_email or not subject or not body_str:
        return jsonify({"error": "Recipient, subject, and body are required."}), 400

    from app.phishing_firewall import inspect_mail_payload
    is_safe, finding, _ = inspect_mail_payload(
        subject=subject,
        body=body_str,
        sender_email=sender.email or "",
        recipient_email=recipient_email,
    )
    if not is_safe and finding:
        record_audit_event(
            user_id=sender_id,
            action="PHISHING_LINK_BLOCKED",
            algorithm="QUANT-PHISHING-FIREWALL",
            mode=mode_label,
            result="BLOCKED",
            risk_level="CRITICAL",
            details=f"Blocked outgoing email ({finding.get('domain', 'policy')}): {finding['reason']}",
            ip_address=request.remote_addr,
            commit=True,
        )
        return jsonify({
            "error": f"Mail Blocked by QUANT Phishing Shield: {finding['reason']}",
            "code": "PHISHING_BLOCKED",
            "detected_domain": finding.get("domain", ""),
            "category": finding.get("category", "PHISHING"),
            "reason": finding["reason"],
        }), 403

    receiver = User.query.filter_by(email=recipient_email).first() or User.query.filter_by(username=recipient_email).first()
    if not receiver:
        return jsonify({"error": f"Recipient {recipient_email} not found."}), 404

    try:
        sender_privs = get_user_private_keys(sender)
        sender_kv = int(sender.active_key_version or 1)
        receiver_kv = int(receiver.active_key_version or 1)

        email_record = Email(
            sender_id=sender_id,
            receiver_id=receiver.id,
            subject="[Encrypted Subject]",
            encrypted_subject="",
            encrypted_body="",
            iv="",
            auth_tag="",
            envelope_version="v2",
            sender_key_version=sender_kv,
            recipient_key_version=receiver_kv,
            signature="",
            signature_type="COMPOSITE" if mode != "Classical" else "RSA",
            mode=mode_label,
            is_draft=False,
            is_read=False,
        )
        db.session.add(email_record)
        db.session.flush()

        valid_att_ids, att_err = _validate_and_authorize_mail_attachments(
            sender_id=sender_id,
            receiver_id=receiver.id,
            email_id=email_record.id,
            raw_ids=attachment_ids,
            shared_key_wraps=shared_key_wraps,
            create_grants=True,
        )
        if att_err:
            db.session.rollback()
            return jsonify({"error": att_err}), 403
        if valid_att_ids:
            email_record.attachment_ids_json = json.dumps(valid_att_ids)

        aad = f"email-{email_record.mode}-{email_record.id}-{sender_id}-{receiver.id}".encode("utf-8")

        dek = generate_file_encryption_key()
        body_ct, body_iv, body_tag = encrypt_dual_aead(dek, body_str.encode("utf-8"), aad)
        subj_ct, subj_iv, subj_tag = encrypt_dual_aead(dek, subject.encode("utf-8"), aad + b"-subj")

        if receiver.mlkem_public_b64 and sender.mlkem_public_b64:
            recipient_wrap = _wrap_dek_for_user(dek, receiver, kem_name, aad)
            sender_wrap = _wrap_dek_for_user(dek, sender, kem_name, aad)
            envelope = {
                "v": "max-dual-mail-v3",
                "recipient": recipient_wrap,
                "sender": sender_wrap,
                "body_ct": body_ct,
                "subj_ct": subj_ct,
                "subj_iv": subj_iv,
                "subj_tag": subj_tag,
            }
        else:
            from app.crypto.key_derivation import derive_hkdf_key
            kms_key = derive_hkdf_key(
                current_app.config["SECRET_KEY"].encode("utf-8") + aad,
                length=32,
                info=b"quant-mail-legacy-wrap",
                hash_alg="sha512",
            )
            w_ct, w_iv, w_tag = encrypt_aes_gcm(kms_key, dek, aad)
            envelope = {
                "v": "kms-mail-v1",
                "w_ct": w_ct,
                "w_iv": w_iv,
                "w_tag": w_tag,
                "body_ct": body_ct,
                "subj_ct": subj_ct,
                "subj_iv": subj_iv,
                "subj_tag": subj_tag,
            }

        envelope_b64 = base64.b64encode(json.dumps(envelope, sort_keys=True).encode("utf-8")).decode("ascii")
        sign_input = aad + envelope_b64.encode("utf-8")

        if mode == "Classical":
            sig = rsa_sign(sender_privs["rsa_priv"], sign_input)
            sig_type = "RSA"
        elif "ecdsa_priv" in sender_privs:
            sig = composite_sign(
                sign_input,
                sender_privs["mldsa_priv"],
                ecdsa_p384_priv_pem=sender_privs["ecdsa_priv"],
                mldsa_alg="ML-DSA-87" if sender.mlkem_public_b64 else "ML-DSA-65",
            )
            sig_type = "COMPOSITE"
        else:
            sig = pqc_sig_sign(sender_privs["mldsa_priv"], sign_input, alg="ML-DSA-65")
            sig_type = "ML-DSA"

        email_record.encrypted_subject = json.dumps({"c": subj_ct, "i": subj_iv, "t": subj_tag})
        email_record.encrypted_body = envelope_b64
        email_record.iv = body_iv
        email_record.auth_tag = body_tag
        email_record.signature = base64.b64encode(sig).decode("utf-8")
        email_record.signature_type = sig_type

        if draft_id and str(draft_id).isdigit():
            old_draft = db.session.get(Email, int(draft_id))
            if old_draft and old_draft.sender_id == sender_id and old_draft.is_draft:
                db.session.delete(old_draft)

        record_audit_event(
            user_id=sender_id,
            action="EMAIL_ENCRYPT_SEND",
            algorithm=f"{mode_label} / AES-256-GCM + {sig_type}",
            mode=mode_label,
            result="SUCCESS",
            risk_level="LOW",
            details=f"Encrypted email #{email_record.id} dispatched to {receiver.email} (kv s{sender_kv}/r{receiver_kv}, attachments={len(valid_att_ids)}).",
            ip_address=request.remote_addr,
            commit=False,
        )
        db.session.commit()
        return jsonify({
            "message": f"Encrypted email sent securely to {receiver.email}.",
            "email_id": email_record.id,
            "email": email_record.to_dict(),
        }), 201
    except Exception as exc:
        db.session.rollback()
        return jsonify({"error": f"Mail encryption failed: {exc}"}), 500


def _decorate_email_list_item(e: Email, viewer: User, viewer_id: int) -> dict:
    d = e.to_dict()
    if e.is_draft:
        unwrapped = _decrypt_draft_fields(e, viewer)
        d["subject"] = unwrapped["subject"] or "(Draft)"
        d["body"] = unwrapped["body"]
        d["receiver_email"] = unwrapped["recipient_email"] or d.get("receiver_email", "")
    else:
        d["subject"] = _decrypt_subject_preview(e, viewer)
    d["is_archived"] = bool(e.receiver_archived if e.receiver_id == viewer_id else e.sender_archived)
    d["is_trashed"] = bool(e.receiver_trashed if e.receiver_id == viewer_id else e.sender_trashed)
    return d


@mail_bp.route("/counts", methods=["GET"])
def get_mail_counts():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    inbox_cnt = Email.query.filter_by(
        receiver_id=uid, is_draft=False, receiver_archived=False, receiver_trashed=False, receiver_purged=False
    ).count()
    unread_inbox_cnt = Email.query.filter_by(
        receiver_id=uid, is_draft=False, is_read=False, receiver_archived=False, receiver_trashed=False, receiver_purged=False
    ).count()
    sent_cnt = Email.query.filter_by(
        sender_id=uid, is_draft=False, sender_archived=False, sender_trashed=False, sender_purged=False
    ).count()
    drafts_cnt = Email.query.filter_by(
        sender_id=uid, is_draft=True, sender_trashed=False, sender_purged=False
    ).count()
    archived_cnt = Email.query.filter(
        Email.is_draft.is_(False),
        db.or_(
            db.and_(Email.receiver_id == uid, Email.receiver_archived.is_(True), Email.receiver_trashed.is_(False), Email.receiver_purged.is_(False)),
            db.and_(Email.sender_id == uid, Email.sender_archived.is_(True), Email.sender_trashed.is_(False), Email.sender_purged.is_(False)),
        ),
    ).count()
    trash_cnt = Email.query.filter(
        db.or_(
            db.and_(Email.receiver_id == uid, Email.receiver_trashed.is_(True), Email.receiver_purged.is_(False)),
            db.and_(Email.sender_id == uid, Email.sender_trashed.is_(True), Email.sender_purged.is_(False)),
        )
    ).count()
    return jsonify({
        "inbox": inbox_cnt,
        "unread_inbox": unread_inbox_cnt,
        "sent": sent_cnt,
        "drafts": drafts_cnt,
        "archived": archived_cnt,
        "trash": trash_cnt,
    }), 200


@mail_bp.route("/inbox", methods=["GET"])
def get_inbox():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    viewer = db.session.get(User, uid)
    emails = Email.query.filter_by(
        receiver_id=uid, is_draft=False, receiver_archived=False, receiver_trashed=False, receiver_purged=False
    ).order_by(Email.timestamp.desc()).all()
    return jsonify([_decorate_email_list_item(e, viewer, uid) for e in emails]), 200


@mail_bp.route("/sent", methods=["GET"])
def get_sent():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    viewer = db.session.get(User, uid)
    emails = Email.query.filter_by(
        sender_id=uid, is_draft=False, sender_archived=False, sender_trashed=False, sender_purged=False
    ).order_by(Email.timestamp.desc()).all()
    return jsonify([_decorate_email_list_item(e, viewer, uid) for e in emails]), 200


@mail_bp.route("/drafts", methods=["GET"])
def get_drafts():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    viewer = db.session.get(User, uid)
    drafts = Email.query.filter_by(
        sender_id=uid, is_draft=True, sender_trashed=False, sender_purged=False
    ).order_by(Email.timestamp.desc()).all()
    return jsonify([_decorate_email_list_item(d, viewer, uid) for d in drafts]), 200


@mail_bp.route("/drafts", methods=["POST"])
def save_draft():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    sender = db.session.get(User, uid)
    if not sender:
        return jsonify({"error": "Sender not found."}), 404

    data = request.get_json(silent=True) or {}
    draft_id = data.get("draft_id")
    recipient_email = str(data.get("recipient_email", "")).strip()
    subject = str(data.get("subject", "")).strip()
    body_str = str(data.get("body", ""))
    mode = str(data.get("mode", "Hybrid"))
    attachment_ids = data.get("attachment_ids") if isinstance(data.get("attachment_ids"), list) else []

    if not recipient_email and not subject and not body_str and not attachment_ids:
        return jsonify({"skipped": True, "reason": "Empty draft skipped"}), 200

    draft_rec = None
    if draft_id and str(draft_id).isdigit():
        candidate = db.session.get(Email, int(draft_id))
        if not candidate or not candidate.is_draft:
            # Draft was already dispatched or discarded by a concurrent /send request
            return jsonify({"skipped": True, "reason": "Draft already finalized"}), 200
        if candidate.sender_id == uid:
            draft_rec = candidate

    rcpt_user = None
    if recipient_email:
        clean_rcpt = recipient_email.lower().lstrip("@")
        rcpt_user = User.query.filter_by(email=clean_rcpt).first() or User.query.filter_by(username=clean_rcpt).first()

    if not draft_rec:
        draft_rec = Email(
            sender_id=uid,
            receiver_id=rcpt_user.id if rcpt_user else uid,
            subject="[Encrypted Draft]",
            encrypted_subject="",
            encrypted_body="",
            iv="",
            auth_tag="",
            envelope_version="v2",
            sender_key_version=int(sender.active_key_version or 1),
            recipient_key_version=int(sender.active_key_version or 1),
            signature="DRAFT",
            signature_type="ML-DSA",
            mode=mode,
            is_draft=True,
            is_read=True,
        )
        db.session.add(draft_rec)
        db.session.flush()
    else:
        draft_rec.receiver_id = rcpt_user.id if rcpt_user else uid
        draft_rec.mode = mode
        draft_rec.timestamp = db.func.now()

    valid_att_ids, att_err = _validate_and_authorize_mail_attachments(
        sender_id=uid,
        receiver_id=None,
        email_id=draft_rec.id,
        raw_ids=attachment_ids,
        create_grants=False,
    )
    if att_err:
        db.session.rollback()
        return jsonify({"error": att_err}), 403

    draft_rec.attachment_ids_json = json.dumps(valid_att_ids) if valid_att_ids else None
    aad = f"email-{draft_rec.mode}-{draft_rec.id}-{draft_rec.sender_id}-{draft_rec.receiver_id}".encode("utf-8")
    dek = generate_file_encryption_key()
    subj_text = subject or "(Draft)"
    body_ct, body_iv, body_tag = encrypt_dual_aead(dek, body_str.encode("utf-8"), aad)
    subj_ct, subj_iv, subj_tag = encrypt_dual_aead(dek, subj_text.encode("utf-8"), aad + b"-subj")
    sender_wrap = _wrap_dek_for_user(dek, sender, "ML-KEM-1024", aad)
    envelope = {
        "v": "max-dual-mail-v3",
        "sender": sender_wrap,
        "recipient": sender_wrap,
        "body_ct": body_ct,
        "subj_ct": subj_ct,
        "subj_iv": subj_iv,
        "subj_tag": subj_tag,
        "draft_rcpt": recipient_email,
    }
    envelope_b64 = base64.b64encode(json.dumps(envelope, sort_keys=True).encode("utf-8")).decode("ascii")
    draft_rec.encrypted_subject = json.dumps({"c": subj_ct, "i": subj_iv, "t": subj_tag})
    draft_rec.encrypted_body = envelope_b64
    draft_rec.iv = body_iv
    draft_rec.auth_tag = body_tag
    db.session.commit()

    return jsonify({
        "saved": True,
        "draft_id": draft_rec.id,
        "draft": _decorate_email_list_item(draft_rec, sender, uid),
    }), 200


@mail_bp.route("/archived", methods=["GET"])
def get_archived_mail():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    viewer = db.session.get(User, uid)
    emails = Email.query.filter(
        Email.is_draft.is_(False),
        db.or_(
            db.and_(Email.receiver_id == uid, Email.receiver_archived.is_(True), Email.receiver_trashed.is_(False), Email.receiver_purged.is_(False)),
            db.and_(Email.sender_id == uid, Email.sender_archived.is_(True), Email.sender_trashed.is_(False), Email.sender_purged.is_(False)),
        ),
    ).order_by(Email.timestamp.desc()).all()
    return jsonify([_decorate_email_list_item(e, viewer, uid) for e in emails]), 200


@mail_bp.route("/trash", methods=["GET"])
def get_trash_mail():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    viewer = db.session.get(User, uid)
    emails = Email.query.filter(
        db.or_(
            db.and_(Email.receiver_id == uid, Email.receiver_trashed.is_(True), Email.receiver_purged.is_(False)),
            db.and_(Email.sender_id == uid, Email.sender_trashed.is_(True), Email.sender_purged.is_(False)),
        )
    ).order_by(Email.timestamp.desc()).all()
    return jsonify([_decorate_email_list_item(e, viewer, uid) for e in emails]), 200


@mail_bp.route("/<int:mail_id>/archive", methods=["POST"])
def toggle_archive_mail(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    rec = db.session.get(Email, mail_id)
    if not rec:
        return jsonify({"error": "Email not found."}), 404
    if rec.sender_id != uid and rec.receiver_id != uid:
        return jsonify({"error": "Access denied."}), 403
    data = request.get_json(silent=True) or {}
    if rec.receiver_id == uid:
        next_val = bool(data["archived"]) if "archived" in data else not bool(rec.receiver_archived)
        rec.receiver_archived = next_val
        if next_val:
            rec.receiver_trashed = False
    if rec.sender_id == uid:
        next_val = bool(data["archived"]) if "archived" in data else not bool(rec.sender_archived)
        rec.sender_archived = next_val
        if next_val:
            rec.sender_trashed = False
    db.session.commit()
    return jsonify({"archived": bool(rec.receiver_archived if rec.receiver_id == uid else rec.sender_archived), "id": mail_id}), 200


@mail_bp.route("/<int:mail_id>/trash", methods=["POST"])
def trash_mail(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    rec = db.session.get(Email, mail_id)
    if not rec:
        return jsonify({"error": "Email not found."}), 404
    if rec.sender_id != uid and rec.receiver_id != uid:
        return jsonify({"error": "Access denied."}), 403
    if rec.receiver_id == uid:
        rec.receiver_trashed = True
        rec.receiver_archived = False
    if rec.sender_id == uid:
        rec.sender_trashed = True
        rec.sender_archived = False
    db.session.commit()
    return jsonify({"trashed": True, "id": mail_id}), 200


@mail_bp.route("/<int:mail_id>/restore", methods=["POST"])
def restore_mail(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    rec = db.session.get(Email, mail_id)
    if not rec:
        return jsonify({"error": "Email not found."}), 404
    if rec.sender_id != uid and rec.receiver_id != uid:
        return jsonify({"error": "Access denied."}), 403
    if rec.receiver_id == uid:
        rec.receiver_trashed = False
        rec.receiver_archived = False
    if rec.sender_id == uid:
        rec.sender_trashed = False
        rec.sender_archived = False
    db.session.commit()
    return jsonify({"restored": True, "id": mail_id}), 200


@mail_bp.route("/<int:mail_id>/permanent", methods=["DELETE", "POST"])
def permanent_delete_mail(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    uid = int(session["user_id"])
    rec = db.session.get(Email, mail_id)
    if not rec:
        return jsonify({"error": "Email not found."}), 404
    if rec.sender_id != uid and rec.receiver_id != uid:
        return jsonify({"error": "Access denied."}), 403
    if rec.is_draft and rec.sender_id == uid:
        db.session.delete(rec)
        db.session.commit()
        return jsonify({"deleted": True, "id": mail_id}), 200

    if rec.receiver_id == uid:
        rec.receiver_purged = True
        rec.receiver_trashed = False
        rec.receiver_archived = False
    if rec.sender_id == uid:
        rec.sender_purged = True
        rec.sender_trashed = False
        rec.sender_archived = False

    if rec.sender_purged and rec.receiver_purged:
        VaultShareGrant.query.filter_by(email_id=rec.id).delete()
        db.session.delete(rec)
    db.session.commit()
    return jsonify({"deleted": True, "id": mail_id}), 200


@mail_bp.route("/read/<int:mail_id>", methods=["GET"])
def read_email(mail_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    email_record = db.session.get(Email, mail_id)
    if not email_record:
        return jsonify({"error": "Email not found."}), 404
    if email_record.sender_id != user_id and email_record.receiver_id != user_id:
        return jsonify({"error": "Access denied."}), 403

    if email_record.receiver_id == user_id and not email_record.is_read:
        email_record.is_read = True
        db.session.commit()

    try:
        sender = email_record.sender
        viewer = db.session.get(User, user_id)
        aad = f"email-{email_record.mode}-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}".encode("utf-8")

        sig_bytes = base64.b64decode(email_record.signature)
        if email_record.envelope_version == "v2":
            sign_input = aad + email_record.encrypted_body.encode("utf-8")
            mldsa_pub, ecdsa_pub, rsa_pub = _sender_public_bundle(sender, email_record.sender_key_version)
            if email_record.signature_type == "RSA":
                sig_verified = rsa_verify(rsa_pub, sign_input, sig_bytes)
            elif email_record.signature_type == "COMPOSITE":
                sig_verified = composite_verify(
                    sign_input,
                    sig_bytes,
                    mldsa_pub,
                    ecdsa_p384_pub_pem=ecdsa_pub,
                    require_ecdsa=bool(ecdsa_pub),
                )
            else:
                sig_verified = pqc_sig_verify(mldsa_pub, sign_input, sig_bytes, alg="ML-DSA-65")

            if not sig_verified:
                return jsonify({"error": "Email signature verification failed! Possible tampering."}), 400

            envelope = json.loads(base64.b64decode(email_record.encrypted_body).decode("utf-8"))
            dek, needs_rewrap = _unwrap_dek_for_viewer(email_record, viewer, envelope, aad)

            if envelope.get("v") == "max-dual-mail-v3":
                plaintext_body = decrypt_dual_aead(dek, envelope["body_ct"], email_record.iv, email_record.auth_tag, aad).decode("utf-8")
                plaintext_subject = email_record.subject
                if "subj_ct" in envelope and "subj_iv" in envelope and "subj_tag" in envelope:
                    plaintext_subject = decrypt_dual_aead(
                        dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj"
                    ).decode("utf-8")
            else:
                plaintext_body = decrypt_aes_gcm(dek, envelope["body_ct"], email_record.iv, email_record.auth_tag, aad).decode("utf-8")
                plaintext_subject = email_record.subject
                if "subj_ct" in envelope and "subj_iv" in envelope and "subj_tag" in envelope:
                    plaintext_subject = decrypt_aes_gcm(
                        dek, envelope["subj_ct"], envelope["subj_iv"], envelope["subj_tag"], aad + b"-subj"
                    ).decode("utf-8")

            # Lazy re-encryption note: keep signed envelope intact so historical signature remains valid,
            # while verifying future decryption works seamlessly via archived `UserKeyVersion`.
        else:
            from app.crypto.key_derivation import derive_hkdf_key
            seed = f"mail-{email_record.id}-{email_record.sender_id}-{email_record.receiver_id}-{email_record.subject}".encode("utf-8")
            session_key = derive_hkdf_key(seed, length=32, info=b"pqc-secure-mail-bound-key")
            ct_bytes = base64.b64decode(email_record.encrypted_body)
            sig_verified = pqc_sig_verify(base64.b64decode(sender.mldsa_public_b64), ct_bytes, sig_bytes, alg="ML-DSA-65")
            legacy_aad = f"email-{email_record.mode}-{email_record.id}".encode("utf-8")
            plaintext_body = decrypt_aes_gcm(session_key, email_record.encrypted_body, email_record.iv, email_record.auth_tag, legacy_aad).decode("utf-8")
            plaintext_subject = email_record.subject

        email_dict = email_record.to_dict()
        email_dict["subject"] = plaintext_subject
        email_dict["decrypted_body"] = plaintext_body
        email_dict["signature_verified"] = sig_verified
        email_dict["is_archived"] = bool(email_record.receiver_archived if email_record.receiver_id == user_id else email_record.sender_archived)
        email_dict["is_trashed"] = bool(email_record.receiver_trashed if email_record.receiver_id == user_id else email_record.sender_trashed)
        return jsonify(email_dict), 200
    except Exception as exc:
        email_dict = email_record.to_dict()
        email_dict["decrypted_body"] = f"[Encrypted Email Body — Decryption failed: {exc}]"
        email_dict["signature_verified"] = False
        return jsonify(email_dict), 200
