"""
Classical Cryptographic Primitives:
- Modern Classical: ECDSA P-384 (SECP384R1 + SHA-384), ECDH P-384, Ed25519
- Legacy Baseline (for comparison/backward compatibility only): RSA-2048 OAEP/PSS
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from app.crypto.entropy import secure_random_bytes


def generate_rsa_keys() -> tuple[bytes, bytes]:
    """
    Generates a 2048-bit RSA private and public key pair (legacy baseline only).
    Returns (private_pem, public_pem) in PEM bytes format.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def rsa_encrypt_session_key(public_pem: bytes) -> tuple[bytes, bytes]:
    """Encapsulates a new random 256-bit session key using RSA-OAEP (SHA-256)."""
    public_key = serialization.load_pem_public_key(public_pem)
    session_key = secure_random_bytes(32, context=b"rsa-oaep-session-key")
    ciphertext = public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext, session_key


def rsa_decrypt_session_key(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Decapsulates a session key using RSA-OAEP (SHA-256)."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_sign(private_pem: bytes, data: bytes) -> bytes:
    """Signs data using RSA-PSS (SHA-256)."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def rsa_verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verifies an RSA-PSS signature."""
    try:
        public_key = serialization.load_pem_public_key(public_pem)
        public_key.verify(
            signature,
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def generate_ecdsa_p384_keys() -> tuple[bytes, bytes]:
    """Generates a NIST P-384 (SECP384R1, 192-bit classical) ECDSA key pair."""
    private_key = ec.generate_private_key(ec.SECP384R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def ecdsa_p384_sign(private_pem: bytes, data: bytes) -> bytes:
    """Signs data using ECDSA P-384 with SHA-384."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.sign(data, ec.ECDSA(hashes.SHA384()))


def ecdsa_p384_verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verifies an ECDSA P-384 signature."""
    try:
        public_key = serialization.load_pem_public_key(public_pem)
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA384()))
        return True
    except Exception:
        return False


def generate_ecdh_p384_keypair() -> tuple[bytes, bytes]:
    """Generates an ephemeral ECDH P-384 keypair (PEM-encoded private, uncompressed X9.62 public)."""
    private_key = ec.generate_private_key(ec.SECP384R1())
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return priv_pem, pub_bytes


def ecdh_p384_exchange(private_pem: bytes, peer_public_bytes: bytes) -> bytes:
    """Performs ECDH P-384 shared secret computation."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    peer_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), peer_public_bytes)
    return private_key.exchange(ec.ECDH(), peer_key)


def p384_point_from_pem(public_pem: bytes | str) -> bytes:
    """Extracts uncompressed X9.62 P-384 point bytes from a PEM public key."""
    pem_bytes = public_pem.encode("utf-8") if isinstance(public_pem, str) else public_pem
    pub_obj = serialization.load_pem_public_key(pem_bytes)
    return pub_obj.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )


def generate_ed25519_keys() -> tuple[bytes, bytes]:
    """Generates raw Ed25519 signing keys (32 B private, 32 B public)."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return (
        priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()),
        pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
    )


def ed25519_sign(private_raw: bytes, data: bytes) -> bytes:
    return ed25519.Ed25519PrivateKey.from_private_bytes(private_raw).sign(data)


def ed25519_verify(public_raw: bytes, data: bytes, signature: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, data)
        return True
    except Exception:
        return False
