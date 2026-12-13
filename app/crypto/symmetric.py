"""
Symmetric Authenticated Encryption (AEAD) & Quantum-Resistant Hashing Engine:
- AES-256-GCM (NIST SP 800-38D)
- ChaCha20-Poly1305 (RFC 8439)
- Dual-Layer Cascade AEAD: ChaCha20-Poly1305 wrapped inside AES-256-GCM (64-byte split key)
- Ascon-128a (NIST LWC / SP 800-232) with verified built-in pure-Python fallback
- SHA3-256, SHA3-384, SHA3-512, SHAKE-256
"""

from __future__ import annotations

import base64
import hashlib
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from app.crypto import ascon_engine
from app.crypto.entropy import secure_random_bytes
from app.crypto.key_derivation import derive_hkdf_key


def generate_file_encryption_key() -> bytes:
    """Generates a high-entropy 32-byte (256-bit) random key for per-file encryption."""
    return secure_random_bytes(32, context=b"file-dek-256")


def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[str, str, str]:
    """Encrypts plaintext using AES-256-GCM. Returns (ciphertext_b64, iv_b64, tag_b64)."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes.")

    iv = secure_random_bytes(12, context=b"aes-gcm-iv")
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, associated_data)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    return (
        base64.b64encode(ciphertext).decode("utf-8"),
        base64.b64encode(iv).decode("utf-8"),
        base64.b64encode(tag).decode("utf-8"),
    )


def decrypt_aes_gcm(
    key: bytes,
    ciphertext_b64: str,
    iv_b64: str,
    tag_b64: str,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypts AES-256-GCM ciphertext; raises InvalidTag if tampered or wrong key."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes.")

    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    tag = base64.b64decode(tag_b64)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext + tag, associated_data)


def encrypt_chacha20_poly1305(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[str, str, str]:
    """Encrypts plaintext using ChaCha20-Poly1305. Returns (ciphertext_b64, nonce_b64, tag_b64)."""
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 key must be exactly 32 bytes.")

    nonce = secure_random_bytes(12, context=b"chacha20-nonce")
    chacha = ChaCha20Poly1305(key)
    ciphertext_with_tag = chacha.encrypt(nonce, plaintext, associated_data)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    return (
        base64.b64encode(ciphertext).decode("utf-8"),
        base64.b64encode(nonce).decode("utf-8"),
        base64.b64encode(tag).decode("utf-8"),
    )


def decrypt_chacha20_poly1305(
    key: bytes,
    ciphertext_b64: str,
    nonce_b64: str,
    tag_b64: str,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypts ChaCha20-Poly1305 ciphertext and verifies Poly1305 tag."""
    if len(key) != 32:
        raise ValueError("ChaCha20-Poly1305 key must be exactly 32 bytes.")

    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    chacha = ChaCha20Poly1305(key)
    return chacha.decrypt(nonce, ciphertext + tag, associated_data)


def encrypt_dual_aead(master_key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[str, str, str]:
    """
    Cascade Dual-Layer AEAD (Defense-in-Depth):
      Inner layer: ChaCha20-Poly1305 with domain-derived K_inner
      Outer layer: AES-256-GCM with domain-derived K_outer
    Breaking one symmetric cipher leaves the other intact.
    """
    if len(master_key) < 32:
        raise ValueError("Dual AEAD master key must be at least 32 bytes.")
    k_inner = derive_hkdf_key(master_key, length=32, info=b"quant-dual-chacha-inner-v2", hash_alg="sha512")
    k_outer = derive_hkdf_key(master_key, length=32, info=b"quant-dual-aesgcm-outer-v2", hash_alg="sha512")

    inner_ct, inner_n, inner_tag = encrypt_chacha20_poly1305(k_inner, plaintext, associated_data)
    inner_blob = json.dumps({"c": inner_ct, "n": inner_n, "t": inner_tag}).encode("utf-8")
    return encrypt_aes_gcm(k_outer, inner_blob, associated_data)


def decrypt_dual_aead(
    master_key: bytes,
    ciphertext_b64: str,
    iv_b64: str,
    tag_b64: str,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypts Cascade Dual-Layer AEAD (AES-256-GCM outer -> ChaCha20-Poly1305 inner)."""
    if len(master_key) < 32:
        raise ValueError("Dual AEAD master key must be at least 32 bytes.")
    k_inner = derive_hkdf_key(master_key, length=32, info=b"quant-dual-chacha-inner-v2", hash_alg="sha512")
    k_outer = derive_hkdf_key(master_key, length=32, info=b"quant-dual-aesgcm-outer-v2", hash_alg="sha512")

    inner_blob = decrypt_aes_gcm(k_outer, ciphertext_b64, iv_b64, tag_b64, associated_data)
    inner_obj = json.loads(inner_blob.decode("utf-8"))
    return decrypt_chacha20_poly1305(k_inner, inner_obj["c"], inner_obj["n"], inner_obj["t"], associated_data)


def sha3_256_hash(data: bytes) -> str:
    """Computes SHA3-256 hex digest of data."""
    digest = hashes.Hash(hashes.SHA3_256())
    digest.update(data)
    return digest.finalize().hex()


def sha3_384_hash(data: bytes) -> str:
    """Computes SHA3-384 hex digest of data."""
    digest = hashes.Hash(hashes.SHA3_384())
    digest.update(data)
    return digest.finalize().hex()


def sha3_512_hash(data: bytes) -> str:
    """Computes SHA3-512 hex digest of data (256-bit quantum collision resistance)."""
    digest = hashes.Hash(hashes.SHA3_512())
    digest.update(data)
    return digest.finalize().hex()


def shake_256_hash(data: bytes, length: int = 64) -> str:
    """Computes SHAKE-256 extendable output hex digest (default 64 bytes = 512 bits)."""
    return hashlib.shake_256(data).hexdigest(length)


def _get_ascon_backend():
    import os
    try:
        import ascon  # type: ignore
        return ascon
    except ImportError as exc:
        env = os.environ.get("FLASK_ENV", "development").lower()
        allow_py = os.environ.get("ALLOW_PYTHON_ASCON_FALLBACK", "false" if env == "production" else "true").lower() == "true"
        if not allow_py:
            raise RuntimeError(
                "Native C `ascon` package is required in production because pure-Python `ascon_engine` is not constant-time."
            ) from exc
        return ascon_engine


def encrypt_ascon_128a(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> tuple[str, str, str]:
    """
    Encrypts plaintext using Ascon-128a Lightweight AEAD.
    Uses `ascon` package when installed or verified pure-Python `ascon_engine`.
    """
    if len(key) != 16:
        raise ValueError("Ascon-128a key must be exactly 16 bytes (128 bits).")
    backend = _get_ascon_backend()
    nonce = secure_random_bytes(16, context=b"ascon-128a-nonce")
    ad = associated_data or b""
    ciphertext_with_tag = backend.encrypt(key, nonce, ad, plaintext, variant="Ascon-128a")
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    return (
        base64.b64encode(ciphertext).decode("utf-8"),
        base64.b64encode(nonce).decode("utf-8"),
        base64.b64encode(tag).decode("utf-8"),
    )


def decrypt_ascon_128a(
    key: bytes,
    ciphertext_b64: str,
    nonce_b64: str,
    tag_b64: str,
    associated_data: bytes | None = None,
) -> bytes:
    """Decrypts Ascon-128a ciphertext and verifies 128-bit authentication tag."""
    if len(key) != 16:
        raise ValueError("Ascon-128a key must be exactly 16 bytes (128 bits).")
    backend = _get_ascon_backend()
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    ad = associated_data or b""
    plaintext = backend.decrypt(key, nonce, ad, ciphertext + tag, variant="Ascon-128a")
    if plaintext is None:
        raise ValueError("Ascon-128a authentication tag verification failed. Ciphertext or tag tampered.")
    return plaintext
