"""
Perimeter Web Application Firewall (WAF) & Deep Malware File Scanner:
Runs at entry (`@app.before_request`) before route handlers execute.
Detects and blocks:
- SQL Injection (SQLi), XSS, Server-Side Template Injection (SSTI), JNDI/Log4Shell
- Path traversal / Local File Inclusion (LFI) & Command Injection probes
- Known automated vulnerability/exploit scanners (`sqlmap`, `nikto`, etc.)
- Disguised executables (`MZ`, ELF, Mach-O, shebang scripts), zip-embedded executables,
  extension-spoofed images/PDFs, and script polyglots inside uploads.
"""

from __future__ import annotations

import io
import os
import re
import zipfile
from flask import Request

_EXEMPT_JSON_CRYPTO_FIELDS = {
    "encrypted_payload",
    "signature",
    "iv",
    "auth_tag",
    "e2ee_public_bundle",
    "kem_ciphertext_b64",
    "password",
    "old_pin",
    "pin",
    "mfa_code",
}

_SCANNER_UA_RE = re.compile(
    r"(sqlmap|nikto|acunetix|nessus|masscan|dirbuster|gobuster|wpscan|hydra|havij|zgrab|nmap)",
    re.IGNORECASE,
)

_TRAVERSAL_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|c:\\windows|\\boot\.ini|\$\{jndi:|\x00)",
    re.IGNORECASE,
)

_SQLI_RE = re.compile(
    r"(\bunion\s+(all\s+)?select\b|;\s*(drop|alter|truncate|delete|insert)\s+\w+|'\s*(or|and)\s+['0-9a-z_]+\s*=\s*['0-9a-z_]+|\b(waitfor\s+delay|pg_sleep|benchmark|sleep)\s*\()",
    re.IGNORECASE,
)

_XSS_SSTI_RE = re.compile(
    r"(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus)\s*=|<\s*iframe\b|<\s*svg\b[^>]*on|\{\{.*(__class__|__mro__|config|self|cycler|lipsum|\d+\*\d+).*\}\})",
    re.IGNORECASE | re.DOTALL,
)

_SCRIPT_POLYGLOT_RE = re.compile(
    rb"(<\s*script\b|<\?php|<\s*svg\b|powershell\s+-|wscript\.shell|eval\s*\(\s*base64_decode|cmd\.exe\s+/c)",
    re.IGNORECASE,
)

_DISALLOWED_ARCHIVE_EXTS = {
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "hta", "scr", "msi", "sh", "jar", "com", "pif",
}


def _scan_text_value(val: str) -> str | None:
    if len(val) > 65536:
        return None
    if _TRAVERSAL_RE.search(val):
        return "PATH_TRAVERSAL_OR_JNDI"
    if _SQLI_RE.search(val):
        return "SQL_INJECTION"
    if _XSS_SSTI_RE.search(val):
        return "XSS_OR_SSTI"
    return None


def _iter_json_strings(obj, parent_key: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            if k_str in _EXEMPT_JSON_CRYPTO_FIELDS:
                continue
            yield from _iter_json_strings(v, k_str)
    elif isinstance(obj, list):
        for item in obj[:200]:
            yield from _iter_json_strings(item, parent_key)
    elif isinstance(obj, str):
        yield parent_key, obj


def inspect_incoming_request(req: Request) -> tuple[bool, str | None, int]:
    """
    Inspects incoming request at the Flask perimeter.
    Returns `(allowed, threat_category, anomaly_weight)`.
    """
    full_url = req.full_path or req.path or ""
    if len(full_url) > 4096:
        return False, "OVERSIZED_URL", 5

    ua = req.headers.get("User-Agent", "")
    if len(ua) > 512:
        return False, "OVERSIZED_USER_AGENT", 4
    if _SCANNER_UA_RE.search(ua):
        return False, "AUTOMATED_SCANNER_UA", 10

    raw_uri_threat = _scan_text_value(full_url)
    if raw_uri_threat:
        return False, raw_uri_threat, 10

    for k, v in req.args.items():
        t = _scan_text_value(f"{k}={v}")
        if t:
            return False, t, 10

    if req.is_json:
        payload = req.get_json(silent=True)
        if payload is not None:
            for _, text_val in _iter_json_strings(payload):
                t = _scan_text_value(text_val)
                if t:
                    return False, t, 10

    if req.files:
        for file_obj in req.files.values():
            fname = file_obj.filename or ""
            if _TRAVERSAL_RE.search(fname):
                return False, "MALICIOUS_FILENAME_TRAVERSAL", 10

    return True, None, 0


def scan_upload_for_malware(filename: str, raw_bytes: bytes, strict_magic: bool = True) -> str | None:
    """
    Deep magic-byte, extension-consistency, archive member, and script-polyglot scanner.
    Returns human-readable block reason or `None` if safe.
    """
    if not raw_bytes:
        return "Empty files are not permitted."

    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    head = raw_bytes[:16]

    # Always block disguised native executables & scripts regardless of extension or environment
    if head.startswith(b"MZ"):
        return "Blocked executable payload (Windows PE/MZ magic header detected)."
    if head.startswith(b"\x7fELF"):
        return "Blocked executable payload (Linux ELF binary header detected)."
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Blocked binary payload (Mach-O or Java class header detected)."
    if head.startswith(b"#!"):
        return "Blocked script payload (Unix shebang header detected)."

    # Enforce strict image/PDF magic headers in production (and when strict_magic=True)
    if strict_magic:
        if ext == "png" and not head.startswith(b"\x89PNG\r\n\x1a\n"):
            return "File content does not match PNG magic header."
        if ext in ("jpg", "jpeg") and not head.startswith(b"\xff\xd8\xff"):
            return "File content does not match JPEG magic header."
        if ext == "pdf" and not head.startswith(b"%PDF-"):
            return "File content does not match PDF magic header."

    # Validate archive formats and block dangerous executables inside ZIP containers
    if ext == "zip" or (strict_magic and ext in ("docx", "xlsx", "pptx")):
        if not (head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06")):
            return f"File content does not match .{ext} archive signature."
        if ext == "zip":
            try:
                with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                    for member in zf.namelist():
                        norm = member.replace("\\", "/")
                        if ".." in norm or norm.startswith("/"):
                            return "Blocked Zip-Slip path traversal entry inside archive."
                        m_ext = norm.rsplit(".", 1)[-1].lower() if "." in norm else ""
                        if m_ext in _DISALLOWED_ARCHIVE_EXTS:
                            return f"Blocked hazardous executable '.{m_ext}' inside ZIP archive."
            except zipfile.BadZipFile:
                return "Malformed or corrupt ZIP archive blocked."

    # Detect HTML/script/PHP/SVG polyglots inside uploads (inspect first 256 KB)
    sample = raw_bytes[:262144]
    if _SCRIPT_POLYGLOT_RE.search(sample):
        return "Blocked active script/HTML/polyglot signature embedded in uploaded file."

    return None
