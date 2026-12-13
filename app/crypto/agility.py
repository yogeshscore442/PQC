"""
Crypto-Agility Suite Registry & Security Policy Enforcement.
Allows swapping, deprecating, or enforcing minimum cryptographic suites
in one place without rewriting protocol handlers.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CryptoSuite:
    suite_id: str
    display_name: str
    kem_alg: str
    classical_kx: str
    sig_alg: str
    classical_sig: str
    backup_sig: str | None
    aead_alg: str
    kdf_alg: str
    nist_category: int
    classical_bits: int
    quantum_bits: int
    quantum_safe: bool
    deprecated: bool = False


SUITE_REGISTRY: dict[str, CryptoSuite] = {
    "QUANT-MAX-L5-HYBRID": CryptoSuite(
        suite_id="QUANT-MAX-L5-HYBRID",
        display_name="Maximum Triple-Layer Hybrid (X25519 + P-384 + ML-KEM-1024)",
        kem_alg="ML-KEM-1024",
        classical_kx="X25519+ECDH-P384",
        sig_alg="ML-DSA-87",
        classical_sig="ECDSA-P384",
        backup_sig="SLH_DSA_PURE_SHA2_256F",
        aead_alg="AES-256-GCM+ChaCha20-Poly1305",
        kdf_alg="HKDF-SHA-512",
        nist_category=5,
        classical_bits=256,
        quantum_bits=256,
        quantum_safe=True,
    ),
    "QUANT-STD-L3-HYBRID": CryptoSuite(
        suite_id="QUANT-STD-L3-HYBRID",
        display_name="Standard Hybrid (X25519 + ML-KEM-768 + ML-DSA-65)",
        kem_alg="ML-KEM-768",
        classical_kx="X25519",
        sig_alg="ML-DSA-65",
        classical_sig="ECDSA-P384",
        backup_sig=None,
        aead_alg="AES-256-GCM",
        kdf_alg="HKDF-SHA-384",
        nist_category=3,
        classical_bits=192,
        quantum_bits=192,
        quantum_safe=True,
    ),
    "QUANT-PQC-L5": CryptoSuite(
        suite_id="QUANT-PQC-L5",
        display_name="Pure Post-Quantum (ML-KEM-1024 + ML-DSA-87)",
        kem_alg="ML-KEM-1024",
        classical_kx="NONE",
        sig_alg="ML-DSA-87",
        classical_sig="NONE",
        backup_sig="SLH_DSA_PURE_SHA2_256F",
        aead_alg="AES-256-GCM",
        kdf_alg="HKDF-SHA-512",
        nist_category=5,
        classical_bits=256,
        quantum_bits=256,
        quantum_safe=True,
    ),
    "QUANT-CLASSICAL-X25519": CryptoSuite(
        suite_id="QUANT-CLASSICAL-X25519",
        display_name="Modern Classical (X25519 + ECDSA-P384) [Quantum-Vulnerable]",
        kem_alg="NONE",
        classical_kx="X25519",
        sig_alg="NONE",
        classical_sig="ECDSA-P384",
        backup_sig=None,
        aead_alg="AES-256-GCM",
        kdf_alg="HKDF-SHA-384",
        nist_category=0,
        classical_bits=128,
        quantum_bits=0,
        quantum_safe=False,
        deprecated=True,
    ),
    "QUANT-LEGACY-RSA2048": CryptoSuite(
        suite_id="QUANT-LEGACY-RSA2048",
        display_name="Legacy Classical Baseline (RSA-2048) [Deprecated / Shor-Broken]",
        kem_alg="NONE",
        classical_kx="RSA-2048",
        sig_alg="NONE",
        classical_sig="RSA-PSS-2048",
        backup_sig=None,
        aead_alg="AES-256-GCM",
        kdf_alg="HKDF-SHA-384",
        nist_category=0,
        classical_bits=112,
        quantum_bits=0,
        quantum_safe=False,
        deprecated=True,
    ),
}


def resolve_suite_for_mode(mode: str, nist_level: int = 5, allow_legacy: bool = False) -> CryptoSuite:
    """
    Maps requested UI mode/level to an approved CryptoSuite and enforces downgrade policy.
    Raises ValueError if a legacy/quantum-vulnerable mode is requested under strict policy.
    """
    m = (mode or "Hybrid").strip()
    if m in ("Classical", "Modern Classical"):
        if not allow_legacy:
            raise ValueError(
                f"Downgrade blocked: mode '{m}' is quantum-vulnerable under STRICT_PQC policy."
            )
        return SUITE_REGISTRY["QUANT-LEGACY-RSA2048"] if m == "Classical" else SUITE_REGISTRY["QUANT-CLASSICAL-X25519"]

    if m == "PQC":
        return SUITE_REGISTRY["QUANT-PQC-L5"]

    # Default Hybrid: Level 5 -> MAX triple hybrid, Level 3 -> STD hybrid
    if int(nist_level) >= 5:
        return SUITE_REGISTRY["QUANT-MAX-L5-HYBRID"]
    return SUITE_REGISTRY["QUANT-STD-L3-HYBRID"]
