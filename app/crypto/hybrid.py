"""
Multi-Layer Post-Quantum + Classical Hybrid Cryptography Combiners:
1. Standard Hybrid: X25519 + ML-KEM-768/1024 (IETF RFC 9954 / RFC 10024 aligned)
2. Maximum-Strength Triple-Layer Hybrid: X25519 + ECDH-P384 + ML-KEM-1024 -> 512-bit master key
3. Composite Multi-Layer Signatures: ECDSA-P384 + ML-DSA-87 (+ optional SLH-DSA)
   Breaking one cryptographic assumption (ECC or Lattice) is insufficient to forge or decrypt.
"""

from __future__ import annotations

import base64
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

from app.crypto.classical import (
    ecdh_p384_exchange,
    ecdsa_p384_sign,
    ecdsa_p384_verify,
    rsa_decrypt_session_key,
    rsa_encrypt_session_key,
)
from app.crypto.key_derivation import derive_hkdf_key
from app.crypto.pqc import (
    pqc_kem_decapsulate,
    pqc_kem_encapsulate,
    pqc_sig_sign,
    pqc_sig_verify,
    slh_dsa_sign,
    slh_dsa_verify,
)
from app.crypto.x25519_curve import x25519_exchange


def _sha512_digest(data: bytes) -> bytes:
    d = hashes.Hash(hashes.SHA512())
    d.update(data)
    return d.finalize()


def _x25519_pub_from_priv(priv_bytes: bytes) -> bytes:
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def derive_hybrid_key(
    classical_secret: bytes,
    pqc_secret: bytes,
    transcript_context: bytes = b"",
    length: int = 32,
) -> bytes:
    """
    Combines classical secret(s) and PQC ML-KEM secret using HKDF-SHA-384/512.
    When `transcript_context` is supplied, public shares and protocol metadata are
    bound into HKDF salt and IKM per IETF RFC 9954/10024 to block key substitution.
    """
    if transcript_context:
        salt = _sha512_digest(transcript_context)
        combined = pqc_secret + classical_secret + transcript_context
        return derive_hkdf_key(
            combined,
            length=length,
            salt=salt,
            info=b"quant-hybrid-transcript-v2",
            hash_alg="sha512",
        )

    combined_secrets = classical_secret + pqc_secret
    return derive_hkdf_key(
        combined_secrets,
        length=length,
        info=b"pqc-secure-platform-hybrid-v1",
        hash_alg="sha384",
    )


def hybrid_x25519_mlkem_encapsulate(
    ephemeral_x25519_priv: bytes,
    peer_x25519_pub: bytes,
    peer_kem_pub: bytes,
    kem_alg: str | None = None,
    extra_context: bytes = b"",
) -> tuple[bytes, bytes]:
    """
    Transcript-bound X25519 + ML-KEM hybrid encapsulation.
    Binds sorted X25519 public shares + KEM ciphertext into HKDF transcript.
    """
    my_x_pub = _x25519_pub_from_priv(ephemeral_x25519_priv)
    x25519_secret = x25519_exchange(ephemeral_x25519_priv, peer_x25519_pub)
    kem_ciphertext, kem_secret = pqc_kem_encapsulate(peer_kem_pub, alg=kem_alg)

    sorted_x_pubs = b"".join(sorted([my_x_pub, peer_x25519_pub]))
    transcript = sorted_x_pubs + kem_ciphertext + extra_context
    derived_key = derive_hybrid_key(x25519_secret, kem_secret, transcript_context=transcript)
    return kem_ciphertext, derived_key


def hybrid_x25519_mlkem_decapsulate(
    ephemeral_x25519_priv: bytes,
    peer_x25519_pub: bytes,
    kem_ciphertext: bytes,
    kem_secret_key: bytes,
    kem_alg: str | None = None,
    extra_context: bytes = b"",
) -> bytes:
    """
    Transcript-bound X25519 + ML-KEM hybrid decapsulation.
    Produces identical symmetric key only when both secrets AND public shares match.
    """
    my_x_pub = _x25519_pub_from_priv(ephemeral_x25519_priv)
    x25519_secret = x25519_exchange(ephemeral_x25519_priv, peer_x25519_pub)
    kem_secret = pqc_kem_decapsulate(kem_ciphertext, kem_secret_key, alg=kem_alg)

    sorted_x_pubs = b"".join(sorted([my_x_pub, peer_x25519_pub]))
    transcript = sorted_x_pubs + kem_ciphertext + extra_context
    return derive_hybrid_key(x25519_secret, kem_secret, transcript_context=transcript)


def max_hybrid_encapsulate(
    my_x25519_priv: bytes,
    peer_x25519_pub: bytes,
    my_p384_priv_pem: bytes,
    peer_p384_pub: bytes,
    peer_kem1024_pub: bytes,
    extra_context: bytes = b"",
) -> tuple[bytes, bytes]:
    """
    Maximum-Strength Triple-Layer Hybrid Key Establishment (NIST Category 5):
      Layer 1: X25519 (Curve25519 ECDH)
      Layer 2: ECDH P-384 (SECP384R1)
      Layer 3: ML-KEM-1024 (Module-LWE NIST FIPS 203 Category 5)
    Returns (kem_ciphertext, 64-byte master secret for dual AEAD + ratchet).
    """
    x_ss = x25519_exchange(my_x25519_priv, peer_x25519_pub)
    p384_ss = ecdh_p384_exchange(my_p384_priv_pem, peer_p384_pub)
    kem_ct, kem_ss = pqc_kem_encapsulate(peer_kem1024_pub, alg="ML-KEM-1024")

    my_x_pub = _x25519_pub_from_priv(my_x25519_priv)
    transcript = (
        b"".join(sorted([my_x_pub, peer_x25519_pub]))
        + kem_ct
        + b"max-l5-triple-hybrid"
        + extra_context
    )
    master_64 = derive_hybrid_key(
        x_ss + p384_ss,
        kem_ss,
        transcript_context=transcript,
        length=64,
    )
    return kem_ct, master_64


def max_hybrid_decapsulate(
    my_x25519_priv: bytes,
    peer_x25519_pub: bytes,
    my_p384_priv_pem: bytes,
    peer_p384_pub: bytes,
    kem_ct: bytes,
    kem1024_secret_key: bytes,
    extra_context: bytes = b"",
) -> bytes:
    """Decapsulates Triple-Layer Hybrid (X25519 + ECDH-P384 + ML-KEM-1024) 64-byte master secret."""
    x_ss = x25519_exchange(my_x25519_priv, peer_x25519_pub)
    p384_ss = ecdh_p384_exchange(my_p384_priv_pem, peer_p384_pub)
    kem_ss = pqc_kem_decapsulate(kem_ct, kem1024_secret_key, alg="ML-KEM-1024")

    my_x_pub = _x25519_pub_from_priv(my_x25519_priv)
    transcript = (
        b"".join(sorted([my_x_pub, peer_x25519_pub]))
        + kem_ct
        + b"max-l5-triple-hybrid"
        + extra_context
    )
    return derive_hybrid_key(
        x_ss + p384_ss,
        kem_ss,
        transcript_context=transcript,
        length=64,
    )


def composite_sign(
    data: bytes,
    mldsa_priv: bytes,
    ecdsa_p384_priv_pem: bytes | None = None,
    slh_priv: bytes | None = None,
    mldsa_alg: str = "ML-DSA-87",
    slh_alg: str = "SLH_DSA_PURE_SHA2_256F",
) -> bytes:
    """
    Composite multi-layer digital signature.
    Combines ML-DSA (lattice) + ECDSA-P384 (elliptic curve) + optional SLH-DSA (stateless hash).
    """
    envelope: dict[str, str] = {
        "v": "composite-v2",
        "mldsa_alg": mldsa_alg,
        "mldsa": base64.b64encode(pqc_sig_sign(mldsa_priv, data, alg=mldsa_alg)).decode("ascii"),
    }
    if ecdsa_p384_priv_pem:
        envelope["ecdsa"] = base64.b64encode(ecdsa_p384_sign(ecdsa_p384_priv_pem, data)).decode("ascii")
    if slh_priv:
        envelope["slh_alg"] = slh_alg
        envelope["slh"] = base64.b64encode(slh_dsa_sign(slh_priv, data, alg=slh_alg)).decode("ascii")
    return json.dumps(envelope, sort_keys=True).encode("utf-8")


def composite_verify(
    data: bytes,
    composite_sig_bytes: bytes,
    mldsa_pub: bytes,
    ecdsa_p384_pub_pem: bytes | None = None,
    slh_pub: bytes | None = None,
    require_ecdsa: bool = False,
    require_slh: bool = False,
) -> bool:
    """
    Verifies EVERY required signature layer in a composite signature envelope.
    Returns False if ANY required signature fails or is missing.
    """
    try:
        env = json.loads(composite_sig_bytes.decode("utf-8"))
        if env.get("v") != "composite-v2":
            return False
        mldsa_sig = base64.b64decode(env["mldsa"])
        mldsa_alg = env.get("mldsa_alg", "ML-DSA-87")
        if not pqc_sig_verify(mldsa_pub, data, mldsa_sig, alg=mldsa_alg):
            return False

        if require_ecdsa or ("ecdsa" in env and ecdsa_p384_pub_pem):
            if not ecdsa_p384_pub_pem or "ecdsa" not in env:
                return False
            if not ecdsa_p384_verify(ecdsa_p384_pub_pem, data, base64.b64decode(env["ecdsa"])):
                return False

        if require_slh or ("slh" in env and slh_pub):
            if not slh_pub or "slh" not in env:
                return False
            slh_alg = env.get("slh_alg", "SLH_DSA_PURE_SHA2_256F")
            if not slh_dsa_verify(slh_pub, data, base64.b64decode(env["slh"]), alg=slh_alg):
                return False

        return True
    except Exception:
        return False


def hybrid_encapsulate(rsa_public_pem: bytes, kem_public_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Legacy RSA + ML-KEM encapsulation helper for backward compatibility."""
    rsa_ciphertext, rsa_secret = rsa_encrypt_session_key(rsa_public_pem)
    kem_ciphertext, kem_secret = pqc_kem_encapsulate(kem_public_key)
    derived_key = derive_hybrid_key(rsa_secret, kem_secret)
    return rsa_ciphertext, kem_ciphertext, derived_key


def hybrid_decapsulate(
    rsa_ciphertext: bytes,
    rsa_private_pem: bytes,
    kem_ciphertext: bytes,
    kem_secret_key: bytes,
) -> bytes:
    """Legacy RSA + ML-KEM decapsulation helper for backward compatibility."""
    rsa_secret = rsa_decrypt_session_key(rsa_private_pem, rsa_ciphertext)
    kem_secret = pqc_kem_decapsulate(kem_ciphertext, kem_secret_key)
    return derive_hybrid_key(rsa_secret, kem_secret)
