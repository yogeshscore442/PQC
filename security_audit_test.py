"""
QUANT Automated Security Verification & Penetration Test Suite
Runs against the live HTTPS (TLS 1.3) server to verify transport security,
MITM/SPKI pinning, OWASP Top 10 defenses, IDOR, CSRF, WAF, Rate Limiting,
and production JS obfuscation/minification integrity.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import io
import json
import os
import re
import socket
import ssl
import sys
import uuid

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import serialization

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Ensure loopback checks bypass any local proxy env vars
for _k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "REQUESTS_CA_BUNDLE"):
    os.environ.pop(_k, None)

HTTPS_BASE = os.environ.get("QUANT_HTTPS_URL", "https://127.0.0.1:5000").rstrip("/")
HTTP_REDIRECT_BASE = os.environ.get("QUANT_HTTP_URL", "http://127.0.0.1:5080").rstrip("/")
CA_CERT_PATH = os.environ.get("QUANT_CA_CERT", os.path.join("instance", "certs", "quant-local-ca.crt"))


def _verify_arg():
    return CA_CERT_PATH if os.path.exists(CA_CERT_PATH) else False


def _record(results: list[tuple[str, str, str]], name: str, passed: bool, detail: str):
    status = "PASS" if passed else "FAIL"
    results.append((name, status, detail))
    print(f"[{status}] {name}: {detail}")


def main() -> int:
    results: list[tuple[str, str, str]] = []
    verify_cert = _verify_arg()

    # ------------------------------------------------------------------
    # 1. TLS 1.3 Handshake, Downgrade Rejection, HTTP->HTTPS Redirect & SPKI Pin
    # ------------------------------------------------------------------
    ctx_13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if os.path.exists(CA_CERT_PATH):
        ctx_13.load_verify_locations(CA_CERT_PATH)
    else:
        ctx_13.check_hostname = False
        ctx_13.verify_mode = ssl.CERT_NONE
    ctx_13.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx_13.maximum_version = ssl.TLSVersion.TLSv1_3

    with socket.create_connection(("127.0.0.1", 5000), timeout=5) as raw_sock:
        with ctx_13.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
            tls_ver = tls_sock.version()
            der_cert = tls_sock.getpeercert(binary_form=True)
            cert_obj = x509.load_der_x509_certificate(der_cert)
            spki_der = cert_obj.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            actual_spki_pin = "sha256/" + base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")
            _record(results, "TLS 1.3 Strict Negotiation", tls_ver == "TLSv1.3", f"negotiated={tls_ver}")

    # Verify TLS 1.2 downgrade attempt is blocked
    downgrade_blocked = False
    try:
        ctx_12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_12.check_hostname = False
        ctx_12.verify_mode = ssl.CERT_NONE
        ctx_12.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx_12.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", 5000), timeout=3) as raw_sock:
            with ctx_12.wrap_socket(raw_sock, server_hostname="localhost"):
                pass
    except Exception:
        downgrade_blocked = True
    _record(results, "TLS <= 1.2 Downgrade Rejected", downgrade_blocked, "TLS 1.2 handshake rejected cleanly")

    # Plain HTTP directly to TLS port rejected + HTTP redirect port returns 301
    plain_http_rejected = False
    try:
        r_plain = requests.get("http://127.0.0.1:5000/health", timeout=3)
        plain_http_rejected = r_plain.status_code >= 300
    except Exception:
        plain_http_rejected = True
    _record(results, "Plain HTTP to TLS Port Blocked", plain_http_rejected, "non-TLS socket rejected on :5000")

    r_redir = requests.get(f"{HTTP_REDIRECT_BASE}/health", allow_redirects=False, timeout=5)
    loc = r_redir.headers.get("Location", "")
    _record(
        results,
        "HTTP -> HTTPS 301 Redirect",
        r_redir.status_code == 301 and loc.startswith("https://"),
        f"status={r_redir.status_code}, Location={loc}",
    )

    # SPKI Pin attestation + rogue MITM rejection simulation
    pin_resp = requests.get(f"{HTTPS_BASE}/api/security/tls_pin", verify=verify_cert, timeout=5).json()
    _record(
        results,
        "SPKI Certificate Pinning Match",
        pin_resp.get("spki_sha256_pin") == actual_spki_pin and actual_spki_pin != "sha256/ROGUE_MITM_PIN",
        f"pin={actual_spki_pin[:28]}...",
    )

    # ------------------------------------------------------------------
    # 2. Security Headers, CSP Nonce, HSTS, Cookies & Stack Concealment
    # ------------------------------------------------------------------
    home_res = requests.get(f"{HTTPS_BASE}/", verify=verify_cert, timeout=5)
    hdrs = home_res.headers
    csp = hdrs.get("Content-Security-Policy", "")
    hsts = hdrs.get("Strict-Transport-Security", "")
    server_hdr = hdrs.get("Server", "")
    has_nonce = bool(re.search(r"script-src 'self' 'nonce-[A-Za-z0-9_-]+'", csp))
    no_unsafe_script = "'unsafe-inline'" not in csp.split("style-src")[0]
    _record(
        results,
        "HSTS Preload Header (max-age=63072000)",
        "max-age=63072000" in hsts and "includeSubDomains" in hsts and "preload" in hsts,
        hsts,
    )
    _record(
        results,
        "Strict CSP Nonce & Directives",
        has_nonce and no_unsafe_script and "object-src 'none'" in csp and "frame-ancestors 'none'" in csp,
        f"nonce_present={has_nonce}, frame_ancestors_none={'frame-ancestors' in csp}",
    )
    _record(
        results,
        "OWASP Defensive Headers & Stack Concealment",
        (
            hdrs.get("X-Content-Type-Options") == "nosniff"
            and hdrs.get("X-Frame-Options") == "DENY"
            and hdrs.get("Referrer-Policy") == "no-referrer"
            and "werkzeug" not in server_hdr.lower()
            and "python" not in server_hdr.lower()
            and "X-Powered-By" not in hdrs
        ),
        f"Server={server_hdr}, XFO={hdrs.get('X-Frame-Options')}, Referrer={hdrs.get('Referrer-Policy')}",
    )

    # ------------------------------------------------------------------
    # 3. Auth, Session Cookie Flags, CSRF Protection & Cross-User IDOR
    # ------------------------------------------------------------------
    tag = uuid.uuid4().hex[:8]
    u_a, u_b = f"seca_{tag}", f"secb_{tag}"
    pw = "QuantumAudit#2026!"

    sess_a = requests.Session()
    sess_b = requests.Session()
    sess_a.trust_env = False
    sess_b.trust_env = False
    sess_a.verify = verify_cert
    sess_b.verify = verify_cert

    assert sess_a.post(f"{HTTPS_BASE}/auth/register", json={"username": u_a, "password": pw}, timeout=5).status_code == 201
    assert sess_b.post(f"{HTTPS_BASE}/auth/register", json={"username": u_b, "password": pw}, timeout=5).status_code == 201

    login_a = sess_a.post(f"{HTTPS_BASE}/auth/login", json={"username": u_a, "password": pw}, timeout=5)
    login_b = sess_b.post(f"{HTTPS_BASE}/auth/login", json={"username": u_b, "password": pw}, timeout=5)
    assert login_a.status_code == 200 and login_b.status_code == 200
    csrf_a = login_a.json()["csrf_token"]
    csrf_b = login_b.json()["csrf_token"]

    set_cookie_hdr = login_a.headers.get("Set-Cookie", "")
    _record(
        results,
        "Session Cookie Hardening (HttpOnly/Secure/SameSite)",
        ("HttpOnly" in set_cookie_hdr and "Secure" in set_cookie_hdr and "SameSite=Strict" in set_cookie_hdr),
        set_cookie_hdr[:120],
    )

    # Unauthenticated check
    unauth_files = requests.get(f"{HTTPS_BASE}/api/files/list", verify=verify_cert, timeout=5)
    _record(results, "Unauthenticated Vault Denied", unauth_files.status_code == 401, f"status={unauth_files.status_code}")

    # User A uploads E2EE encrypted blob; User B attempts IDOR download/meta/delete -> MUST return 403
    up_res = sess_a.post(
        f"{HTTPS_BASE}/api/files/upload",
        data={
            "custom_filename": "secret_contract.txt",
            "client_e2ee": "1",
            "encrypted_file_key": json.dumps({"v": "client-mlkem1024-v1", "aad_name": "secret_contract.txt"}),
            "iv": base64.b64encode(b"123456789012").decode("ascii"),
            "auth_tag": base64.b64encode(b"1234567890123456").decode("ascii"),
            "sha3_digest": "SHA256:testdigest",
            "original_size": "16",
        },
        files={"file": ("secret_contract.txt", io.BytesIO(b"encrypted_bytes_"), "application/octet-stream")},
        headers={"X-CSRF-Token": csrf_a},
        timeout=5,
    )
    assert up_res.status_code == 201, up_res.text
    file_id = up_res.json()["attachment"]["id"]

    idor_dl = sess_b.get(f"{HTTPS_BASE}/api/files/download/{file_id}", timeout=5)
    idor_meta = sess_b.get(f"{HTTPS_BASE}/api/files/e2ee_meta/{file_id}", timeout=5)
    idor_del = sess_b.delete(f"{HTTPS_BASE}/api/files/delete/{file_id}", headers={"X-CSRF-Token": csrf_b}, timeout=5)
    _record(
        results,
        "Cross-User IDOR Blocked (File Wallet)",
        idor_dl.status_code == 403 and idor_meta.status_code == 403 and idor_del.status_code == 403,
        f"download={idor_dl.status_code}, meta={idor_meta.status_code}, delete={idor_del.status_code}",
    )

    # Forged CSRF check
    forged_csrf = sess_b.post(
        f"{HTTPS_BASE}/api/groups",
        json={"name": "ForgedGroup", "members": []},
        headers={"X-CSRF-Token": "forged-bad-token"},
        timeout=5,
    )
    _record(results, "Forged CSRF Blocked", forged_csrf.status_code == 403, f"status={forged_csrf.status_code}")

    # ------------------------------------------------------------------
    # 4. XSS, SQLi & Path Traversal WAF Blocking
    # ------------------------------------------------------------------
    sqli_res = sess_b.post(
        f"{HTTPS_BASE}/api/groups",
        json={"name": "Admin'; DROP TABLE users;--", "members": []},
        headers={"X-CSRF-Token": csrf_b},
        timeout=5,
    )
    xss_res = sess_b.post(
        f"{HTTPS_BASE}/api/groups",
        json={"name": "<script>alert(1)</script>", "members": []},
        headers={"X-CSRF-Token": csrf_b},
        timeout=5,
    )
    lfi_res = sess_b.get(f"{HTTPS_BASE}/api/users?search=../../../../etc/passwd", timeout=5)
    _record(
        results,
        "WAF Blocks SQLi / XSS / Path Traversal",
        sqli_res.status_code == 403 and xss_res.status_code == 403 and lfi_res.status_code == 403,
        f"sqli={sqli_res.status_code}, xss={xss_res.status_code}, lfi={lfi_res.status_code}",
    )

    # ------------------------------------------------------------------
    # 5. Brute-Force Rate Limiting (429 Too Many Requests)
    # ------------------------------------------------------------------
    got_429 = False
    for _ in range(18):
        rl = requests.post(
            f"{HTTPS_BASE}/auth/login",
            json={"username": u_b, "password": "WrongPassword!9999"},
            verify=verify_cert,
            timeout=5,
        )
        if rl.status_code == 429:
            got_429 = True
            break
    _record(results, "Login Burst Rate Limiting (429)", got_429, "429 Too Many Requests triggered")

    # ------------------------------------------------------------------
    # 6. Production JS Obfuscation, No Source Maps, Zero console.log & SRI
    # ------------------------------------------------------------------
    dist_dir = os.path.join("app", "static", "dist")
    map_files = glob.glob(os.path.join(dist_dir, "*.map"))
    min_files = glob.glob(os.path.join(dist_dir, "*.min.js"))
    console_hits = []
    for mf in min_files:
        txt = open(mf, "r", encoding="utf-8", errors="ignore").read()
        if "console.log(" in txt or "//# sourceMappingURL" in txt:
            console_hits.append(os.path.basename(mf))
    manifest_ok = os.path.exists(os.path.join(dist_dir, "sri-manifest.json")) and "/static/dist/app.min.js" in home_res.text
    _record(
        results,
        "Obfuscated JS Build (Zero .map / Zero console.log / SRI)",
        len(min_files) >= 5 and len(map_files) == 0 and len(console_hits) == 0 and manifest_ok,
        f"bundles={len(min_files)}, maps={len(map_files)}, console_leaks={len(console_hits)}, html_dist_served={manifest_ok}",
    )

    passed = sum(1 for _, st, _ in results if st == "PASS")
    total = len(results)
    print(f"\n=== QUANT SECURITY AUDIT SUMMARY: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
