"""
Key Derivation & Forward-Secret Ratcheting Engine:
- HKDF-SHA-384 / HKDF-SHA-512 (RFC 5869, NIST SP 800-56C)
- Argon2id (RFC 9106 memory-hard KDF for passwords, PINs, and user key vaults)
- Symmetric Per-Message Forward-Secret Ratchet
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.crypto.entropy import secure_random_bytes


def derive_hkdf_key(
    secret_material: bytes,
    length: int = 32,
    info: bytes = b"pqc-secure-platform-hkdf-v1",
    salt: bytes | None = None,
    hash_alg: str = "sha384",
) -> bytes:
    """
    Derives a symmetric key using HKDF-SHA-384 (default) or HKDF-SHA-512.
    """
    algo = hashes.SHA512() if hash_alg.lower() in ("sha512", "sha-512") else hashes.SHA384()
    hkdf = HKDF(
        algorithm=algo,
        length=length,
        salt=salt,
        info=info,
    )
    return hkdf.derive(secret_material)


def derive_argon2id_key(
    secret: str | bytes,
    salt: bytes,
    length: int = 32,
    iterations: int = 3,
    memory_cost: int = 65536,
    lanes: int = 4,
) -> bytes:
    """
    Memory-hard password/PIN key derivation using Argon2id (64 MiB default).
    Resistant to GPU/ASIC brute-forcing and classical/quantum speedups on low-entropy secrets.
    """
    if isinstance(secret, str):
        secret_bytes = secret.encode("utf-8")
    else:
        secret_bytes = secret

    kdf = Argon2id(
        salt=salt,
        length=length,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    )
    return kdf.derive(secret_bytes)


def hash_pin_argon2id(pin: str) -> str:
    """Creates a salted Argon2id verifier string for chat PIN locks."""
    salt = secure_random_bytes(16, context=b"argon2id-pin-salt")
    # 16 MiB keeps interactive UI fast while still strongly memory-hard for PINs
    digest = derive_argon2id_key(pin, salt, length=32, iterations=2, memory_cost=16384, lanes=2)
    return f"argon2id$2$16384$2${base64.b64encode(salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_pin_argon2id(pin: str, encoded_hash: str) -> bool:
    """Verifies a PIN against a stored Argon2id (or legacy SHA-256) verifier in constant time."""
    if not encoded_hash:
        return False
    if encoded_hash.startswith("argon2id$"):
        parts = encoded_hash.split("$")
        if len(parts) != 6:
            return False
        _, iters_s, mem_s, lanes_s, salt_b64, expected_b64 = parts
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(expected_b64)
        actual = derive_argon2id_key(
            pin,
            salt,
            length=len(expected),
            iterations=int(iters_s),
            memory_cost=int(mem_s),
            lanes=int(lanes_s),
        )
        return hmac.compare_digest(actual, expected)

    # Legacy fallback for existing DB chat locks created before v3 upgrade
    legacy_hash = hashlib.sha256(f"pqc-lock-{pin}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash.encode("ascii"), encoded_hash.encode("ascii"))


def hash_password_hybrid(password: str, pepper: bytes) -> str:
    """
    Hashes user passwords with memory-hard Argon2id + HMAC-SHA3-512 server pepper.
    Returns `ARGON2P$2$16384$2$<salt_b64>$<tag_b64>`.
    """
    salt = secure_random_bytes(16, context=b"pw-argon2id-salt")
    pw_peppered = hmac.new(pepper, b"quant-pw-v2|" + password.encode("utf-8"), hashlib.sha3_512).digest()
    derived = derive_argon2id_key(pw_peppered, salt, length=32, iterations=2, memory_cost=16384, lanes=2)
    return f"ARGON2P$2$16384$2${base64.b64encode(salt).decode('ascii')}${base64.b64encode(derived).decode('ascii')}"


def verify_password_hybrid(password: str, stored_hash: str, pepper: bytes) -> bool:
    """Constant-time verification for `ARGON2P$...` password verifiers."""
    if not stored_hash or not stored_hash.startswith("ARGON2P$"):
        return False
    try:
        _, iters_s, mem_s, lanes_s, salt_b64, expected_b64 = stored_hash.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(expected_b64)
        pw_peppered = hmac.new(pepper, b"quant-pw-v2|" + password.encode("utf-8"), hashlib.sha3_512).digest()
        actual = derive_argon2id_key(
            pw_peppered,
            salt,
            length=len(expected),
            iterations=int(iters_s),
            memory_cost=int(mem_s),
            lanes=int(lanes_s),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def ratchet_step(chain_key: bytes, sequence_number: int, context: bytes = b"") -> tuple[bytes, bytes]:
    """
    Advances the forward-secret symmetric ratchet for one message:
      - `msg_key`: 64-byte key material (32 B primary + 32 B secondary/dual-AEAD key)
      - `next_chain_key`: replaces previous chain key so past message keys cannot be recomputed
    """
    if len(chain_key) < 32:
        raise ValueError("Chain key must be at least 32 bytes.")
    seq_bytes = int(sequence_number).to_bytes(8, "big", signed=False)
    msg_material = derive_hkdf_key(
        chain_key,
        length=64,
        salt=seq_bytes,
        info=b"quant-ratchet-msg-v2" + context,
        hash_alg="sha512",
    )
    next_chain_key = derive_hkdf_key(
        chain_key,
        length=32,
        salt=seq_bytes,
        info=b"quant-ratchet-chain-v2" + context,
        hash_alg="sha512",
    )
    return next_chain_key, msg_material
