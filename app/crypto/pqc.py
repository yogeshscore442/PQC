"""
Post-Quantum Cryptography Engine (liboqs C backend):
- ML-KEM (NIST FIPS 203): 512 (Cat 1), 768 (Cat 3), 1024 (Cat 5 - Maximum Default)
- ML-DSA (NIST FIPS 204): 44 (Cat 1), 65 (Cat 3), 87 (Cat 5 - Maximum Default)
- SLH-DSA (NIST FIPS 205): Stateless Hash-Based Signatures (256F Cat 5 / 128S / 128F)
"""

from __future__ import annotations

import oqs

from app.crypto.entropy import best_effort_zeroize

# Maximum-strength defaults (NIST Category 5: 256-bit post-quantum target)
KEM_ALG = "ML-KEM-1024"
SIG_ALG = "ML-DSA-87"
SLH_DSA_ALG = "SLH_DSA_PURE_SHA2_256F"

NIST_KEM_LEVELS = {
    1: "ML-KEM-512",
    3: "ML-KEM-768",
    5: "ML-KEM-1024",
    "1": "ML-KEM-512",
    "3": "ML-KEM-768",
    "5": "ML-KEM-1024",
    "level1": "ML-KEM-512",
    "level3": "ML-KEM-768",
    "level5": "ML-KEM-1024",
    "ML-KEM-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
}

NIST_SIG_LEVELS = {
    1: "ML-DSA-44",
    3: "ML-DSA-65",
    5: "ML-DSA-87",
    "1": "ML-DSA-44",
    "3": "ML-DSA-65",
    "5": "ML-DSA-87",
    "level1": "ML-DSA-44",
    "level3": "ML-DSA-65",
    "level5": "ML-DSA-87",
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
}

NIST_SLH_LEVELS = {
    1: "SLH_DSA_PURE_SHA2_128S",
    3: "SLH_DSA_PURE_SHA2_192F",
    5: "SLH_DSA_PURE_SHA2_256F",
    "1": "SLH_DSA_PURE_SHA2_128S",
    "3": "SLH_DSA_PURE_SHA2_192F",
    "5": "SLH_DSA_PURE_SHA2_256F",
    "SLH_DSA_PURE_SHA2_128S": "SLH_DSA_PURE_SHA2_128S",
    "SLH_DSA_PURE_SHA2_128F": "SLH_DSA_PURE_SHA2_128F",
    "SLH_DSA_PURE_SHA2_192F": "SLH_DSA_PURE_SHA2_192F",
    "SLH_DSA_PURE_SHA2_256F": "SLH_DSA_PURE_SHA2_256F",
}


def resolve_kem_alg(alg_or_level=None) -> str:
    """Resolves NIST level or algorithm name to valid KEM algorithm string."""
    if alg_or_level is None:
        return KEM_ALG
    return NIST_KEM_LEVELS.get(alg_or_level, str(alg_or_level))


def resolve_sig_alg(alg_or_level=None) -> str:
    """Resolves NIST level or algorithm name to valid ML-DSA signature algorithm string."""
    if alg_or_level is None:
        return SIG_ALG
    return NIST_SIG_LEVELS.get(alg_or_level, str(alg_or_level))


def resolve_slh_alg(alg_or_level=None) -> str:
    """Resolves NIST level or algorithm name to valid SLH-DSA algorithm string."""
    if alg_or_level is None:
        return SLH_DSA_ALG
    return NIST_SLH_LEVELS.get(alg_or_level, str(alg_or_level))


def generate_pqc_kem_keypair(alg: str | int | None = None) -> tuple[bytes, bytes]:
    """Generates an ML-KEM key pair (Level 1: 512, Level 3: 768, Level 5: 1024)."""
    target_alg = resolve_kem_alg(alg)
    with oqs.KeyEncapsulation(target_alg) as kem:
        public_key = kem.generate_keypair()
        secret_buf = bytearray(kem.export_secret_key())
        secret_key = bytes(secret_buf)
        best_effort_zeroize(secret_buf)
        return public_key, secret_key


def pqc_kem_encapsulate(public_key: bytes, alg: str | int | None = None) -> tuple[bytes, bytes]:
    """Encapsulates a shared secret using the recipient's ML-KEM public key."""
    target_alg = resolve_kem_alg(alg)
    with oqs.KeyEncapsulation(target_alg) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret


def pqc_kem_decapsulate(ciphertext: bytes, secret_key: bytes, alg: str | int | None = None) -> bytes:
    """Decapsulates ciphertext using the recipient's ML-KEM secret key."""
    target_alg = resolve_kem_alg(alg)
    with oqs.KeyEncapsulation(target_alg, secret_key=secret_key) as kem:
        return kem.decap_secret(ciphertext)


def generate_pqc_sig_keypair(alg: str | int | None = None) -> tuple[bytes, bytes]:
    """Generates an ML-DSA key pair (Level 1: 44, Level 3: 65, Level 5: 87)."""
    target_alg = resolve_sig_alg(alg)
    with oqs.Signature(target_alg) as sig:
        public_key = sig.generate_keypair()
        secret_buf = bytearray(sig.export_secret_key())
        secret_key = bytes(secret_buf)
        best_effort_zeroize(secret_buf)
        return public_key, secret_key


def pqc_sig_sign(secret_key: bytes, message: bytes, alg: str | int | None = None) -> bytes:
    """Signs a message using ML-DSA secret key."""
    target_alg = resolve_sig_alg(alg)
    with oqs.Signature(target_alg, secret_key=secret_key) as sig:
        return sig.sign(message)


def pqc_sig_verify(public_key: bytes, message: bytes, signature: bytes, alg: str | int | None = None) -> bool:
    """Verifies an ML-DSA signature."""
    target_alg = resolve_sig_alg(alg)
    try:
        with oqs.Signature(target_alg) as sig:
            return bool(sig.verify(message, signature, public_key))
    except Exception:
        return False


def generate_slh_dsa_keypair(alg: str | int | None = None) -> tuple[bytes, bytes]:
    """Generates an SLH-DSA (SPHINCS+) stateless hash-based signature key pair."""
    target_alg = resolve_slh_alg(alg)
    with oqs.Signature(target_alg) as sig:
        public_key = sig.generate_keypair()
        secret_buf = bytearray(sig.export_secret_key())
        secret_key = bytes(secret_buf)
        best_effort_zeroize(secret_buf)
        return public_key, secret_key


def slh_dsa_sign(secret_key: bytes, message: bytes, alg: str | int | None = None) -> bytes:
    """Signs a message using SLH-DSA secret key."""
    target_alg = resolve_slh_alg(alg)
    with oqs.Signature(target_alg, secret_key=secret_key) as sig:
        return sig.sign(message)


def slh_dsa_verify(public_key: bytes, message: bytes, signature: bytes, alg: str | int | None = None) -> bool:
    """Verifies an SLH-DSA signature."""
    target_alg = resolve_slh_alg(alg)
    try:
        with oqs.Signature(target_alg) as sig:
            return bool(sig.verify(message, signature, public_key))
    except Exception:
        return False
