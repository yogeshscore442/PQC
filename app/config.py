"""
Secure-by-Design Application Configuration.
- Fails closed in production if SECRET_KEY is missing or insecure.
- Verifies native liboqs DLL integrity via SHA-256 before loading.
- Configures strict cookie flags (HttpOnly, SameSite=Strict, Secure), trusted proxy count,
  CORS allow-lists, Redis TLS state store URL, and PQC security policy.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import socket
import sys
from pathlib import Path
from dotenv import load_dotenv

IS_FROZEN = bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))
RESOURCE_DIR = Path(sys._MEIPASS) if IS_FROZEN else Path(__file__).resolve().parent.parent
RUNTIME_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent.parent
BASE_DIR = RESOURCE_DIR
INSTANCE_DIR = RUNTIME_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

load_dotenv(RUNTIME_DIR / ".env")
if not IS_FROZEN:
    load_dotenv()


def _detect_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _load_or_create_dev_secret() -> str:
    """Persists a random dev-only SECRET_KEY in instance/.dev_secret_key so sessions/KMS survive restarts."""
    inst_dir = INSTANCE_DIR
    key_file = inst_dir / ".dev_secret_key"
    try:
        if key_file.exists():
            val = key_file.read_text(encoding="utf-8").strip()
            if len(val) >= 32:
                return val
        inst_dir.mkdir(parents=True, exist_ok=True)
        val = secrets.token_hex(32)
        key_file.write_text(val, encoding="utf-8")
        return val
    except Exception:
        return secrets.token_hex(32)

# Known-good SHA-256 hashes for bundled Windows liboqs binaries (v0.16.0)
PINNED_OQS_DLL_SHA256 = {
    "liboqs.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
    "liboqs-9.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
    "oqs.dll": "1E4F8A3006D3090AF880ED18ADD7FEFEBDA17100DA488273D7179FA4FFC2E424",
}

_KNOWN_WEAK_SECRETS = {
    "",
    "default-secure-chat-key",
    "pqc-secure-chat-super-secret-key-12345",
    "changeme",
    "secret",
}


class Config:
    ENV = os.environ.get("FLASK_ENV", "development").lower()
    _env_secret = os.environ.get("SECRET_KEY", "").strip()

    if ENV == "production" and (_env_secret in _KNOWN_WEAK_SECRETS or len(_env_secret) < 32):
        raise RuntimeError(
            "FATAL: In production, SECRET_KEY must be set via environment/KMS with at least 32 characters."
        )

    # Never fall back to a static hardcoded secret string
    SECRET_KEY = _env_secret if (_env_secret and _env_secret not in _KNOWN_WEAK_SECRETS) else _load_or_create_dev_secret()

    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///pqc_chat.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Enforce upload ceiling at Flask/Werkzeug level before reading into memory (100 MB default)
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 100 * 1024 * 1024))

    # Session cookie hardening: SameSite=Strict prevents cross-site cookie delivery (incl. CSWSH)
    ENABLE_HTTPS = os.environ.get("ENABLE_HTTPS", "true").lower() == "true"
    FORCE_HTTPS_REDIRECT = os.environ.get("FORCE_HTTPS_REDIRECT", "true" if (ENV == "production" or ENABLE_HTTPS) else "false").lower() == "true"
    ENABLE_HSTS = os.environ.get("ENABLE_HSTS", "true").lower() == "true"
    HTTPS_PORT = int(os.environ.get("PORT", 5000))
    HTTP_REDIRECT_PORT = int(os.environ.get("HTTP_REDIRECT_PORT", 5080))
    RESOURCE_DIR = RESOURCE_DIR
    RUNTIME_DIR = RUNTIME_DIR
    INSTANCE_DIR = INSTANCE_DIR
    OBFUSCATED_ASSETS = os.environ.get("OBFUSCATED_ASSETS", "true" if (ENV == "production" or IS_FROZEN) else "false").lower() == "true"
    EXPECTED_SPKI_PIN = os.environ.get("EXPECTED_SPKI_PIN", "").strip()

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get("SESSION_COOKIE_SAMESITE", "Strict")
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true" if (ENV == "production" or ENABLE_HTTPS) else "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = int(os.environ.get("SESSION_TTL_SECONDS", 3600 * 8))

    # Explicit reverse proxy trust count for ProxyFix & optional Host header allowlist
    TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", 0))
    TRUSTED_HOSTS = [
        h.strip()
        for h in os.environ.get("TRUSTED_HOSTS", "").split(",")
        if h.strip()
    ] or None

    # Optional Redis (TLS rediss:// with password/ACL) for distributed sessions, rate limiting, & replay windows
    REDIS_URL = os.environ.get("REDIS_URL", "").strip()
    KEY_CACHE_TTL_SECONDS = int(os.environ.get("KEY_CACHE_TTL_SECONDS", 1800))

    # Strict CORS allowlist for HTTP & Socket.IO (auto-includes detected LAN IP for Wi-Fi access)
    _port = os.environ.get("PORT", "5000").strip() or "5000"
    _lan_ip = _detect_lan_ip()
    _default_origins = (
        f"http://127.0.0.1:{_port},http://localhost:{_port},"
        f"https://127.0.0.1:{_port},https://localhost:{_port},"
        f"http://{_lan_ip}:{_port},https://{_lan_ip}:{_port}"
    )
    ALLOWED_ORIGINS = list(dict.fromkeys(
        o.strip()
        for o in os.environ.get("ALLOWED_ORIGINS", _default_origins).split(",")
        if o.strip()
    ))

    # Downgrade defense policy: STRICT_PQC forbids Classical/RSA/X25519-only handshakes
    SECURITY_POLICY = os.environ.get("SECURITY_POLICY", "STRICT_PQC").upper()
    ALLOW_LEGACY_DEMO = os.environ.get("ALLOW_LEGACY_DEMO", "false").lower() == "true"

    # Side-channel defense: disable non-constant-time pure-Python Ascon fallback in production
    ALLOW_PYTHON_ASCON_FALLBACK = os.environ.get(
        "ALLOW_PYTHON_ASCON_FALLBACK",
        "false" if ENV == "production" else "true",
    ).lower() == "true"

    # Optional separate sandboxed download origin + confidential computing attestation mode
    UPLOAD_SANDBOX_DOMAIN = os.environ.get("UPLOAD_SANDBOX_DOMAIN", "").strip()
    ATTESTATION_PROVIDER = os.environ.get("ATTESTATION_PROVIDER", "software").strip().lower()

    # Repository Transport Mode Toggle (USE_REMOTE_SERVER=false uses LocalMockAdapter when standalone;
    # set true or provide VITE_API_BASE_URL / NEXT_PUBLIC_API_URL for external/production server routing)
    USE_REMOTE_SERVER = os.environ.get("USE_REMOTE_SERVER", "false").lower() == "true"
    VITE_API_BASE_URL = os.environ.get("VITE_API_BASE_URL", "").strip()
    NEXT_PUBLIC_API_URL = os.environ.get("NEXT_PUBLIC_API_URL", "").strip()
    E2EE_PAD_BLOCK_SIZE = int(os.environ.get("E2EE_PAD_BLOCK_SIZE", 256))

    OQS_BIN_DIR = os.path.join(BASE_DIR, "app", "crypto", "bin")

    @classmethod
    def verify_oqs_dll_integrity(cls) -> dict[str, str]:
        """Verifies SHA-256 hashes of bundled Windows liboqs DLLs to prevent binary tampering."""
        results: dict[str, str] = {}
        if not os.path.isdir(cls.OQS_BIN_DIR):
            return results
        skip_check = os.environ.get("SKIP_OQS_HASH_CHECK", "false").lower() == "true"
        for filename, expected_hash in PINNED_OQS_DLL_SHA256.items():
            full_path = os.path.join(cls.OQS_BIN_DIR, filename)
            if os.path.isfile(full_path):
                actual = hashlib.sha256(Path(full_path).read_bytes()).hexdigest().upper()
                results[filename] = actual
                if not skip_check and actual != expected_hash:
                    raise RuntimeError(
                        f"Integrity failure: {filename} SHA-256 ({actual}) does not match pinned hash ({expected_hash})."
                    )
        return results

    @classmethod
    def init_oqs_path(cls) -> None:
        """
        Configures OQS_INSTALL_PATH before importing `oqs` so liboqs-python loads
        the verified local binary instead of attempting runtime git-clone builds.
        """
        if os.path.isdir(cls.OQS_BIN_DIR):
            cls.verify_oqs_dll_integrity()
            os.environ["OQS_INSTALL_PATH"] = cls.OQS_BIN_DIR
            current_path = os.environ.get("PATH", "")
            if cls.OQS_BIN_DIR not in current_path:
                os.environ["PATH"] = cls.OQS_BIN_DIR + os.pathsep + current_path
