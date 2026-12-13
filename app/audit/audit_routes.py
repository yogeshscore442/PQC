"""
Security Audit Log, Tamper-Evident Hash Chain Verification, & Merkle Root Anchoring Routes.
Enforces strict user-scoped access control (admins see all logs; users see only their own).
"""

from __future__ import annotations

from flask import Blueprint, jsonify, session
from app.models import AuditLog
from app.security import compute_audit_merkle_root, get_threat_radar_snapshot, verify_audit_chain

audit_bp = Blueprint("audit", __name__)


@audit_bp.route("/logs", methods=["GET"])
def get_audit_logs():
    """Fetches security audit logs scoped strictly to the authenticated user (or all for admin)."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    role = session.get("role", "user")

    query = AuditLog.query
    if role != "admin":
        query = query.filter_by(user_id=user_id)

    logs = query.order_by(AuditLog.timestamp.desc()).limit(150).all()
    results = []
    for entry in logs:
        d = entry.to_dict()
        if role != "admin":
            d.pop("ip_address", None)
        results.append(d)
    return jsonify(results), 200


@audit_bp.route("/verify", methods=["GET"])
def verify_audit_log_integrity():
    """Verifies strict `prev_hash` continuity, SHA3-256 chain hashes, and HMAC signatures."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    valid, verified_count = verify_audit_chain()
    return jsonify({
        "chain_intact": valid,
        "verified_entries": verified_count,
    }), 200 if valid else 500


@audit_bp.route("/merkle", methods=["GET"])
def get_audit_merkle_anchor():
    """Exports the SHA3-256 Merkle tree root of AuditLog entries for external WORM anchoring."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    valid, verified_count = verify_audit_chain()
    merkle = compute_audit_merkle_root()
    return jsonify({
        "chain_intact": valid,
        "verified_entries": verified_count,
        **merkle,
    }), 200 if valid else 500


@audit_bp.route("/threat_radar", methods=["GET"])
def get_threat_radar():
    """Returns real-time intrusion anomaly metrics, quarantined IPs, and audit chain integrity."""
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401
    valid, verified_count = verify_audit_chain()
    return jsonify({
        "chain_intact": valid,
        "verified_entries": verified_count,
        **get_threat_radar_snapshot(),
    }), 200
