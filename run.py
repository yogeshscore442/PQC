from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser

from app import create_app, socketio
from app.crypto.tls_cert import build_tls13_ssl_context, ensure_local_tls_certificates
from app.desktop import (
    configure_stdio_for_windowed_mode,
    ensure_windows_shortcuts,
    launch_desktop_app,
)

app = create_app()
configure_stdio_for_windowed_mode(os.path.join(app.instance_path, "logs"))


def get_local_ip():
    """Detects the usable local IPv4 address for LAN/Wi-Fi devices."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def ensure_port_free(port):
    """Ensures the target port is available. On Windows, terminates lingering orphan processes."""
    if os.name == "nt":
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            test_sock.settimeout(0.5)
            in_use = test_sock.connect_ex(("127.0.0.1", port)) == 0
            test_sock.close()

            if in_use:
                print(f"  [!] Port {port} is occupied by an existing process. Releasing port...")
                cmd = (
                    f'powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort {port} '
                    f'-State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique"'
                )
                res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                for line in res.stdout.strip().splitlines():
                    line = line.strip()
                    if line.isdigit():
                        pid = int(line)
                        if pid != os.getpid() and pid > 4:
                            print(f"  [*] Releasing lingering process PID {pid}...")
                            subprocess.run(
                                f"taskkill /F /PID {pid}",
                                shell=True,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                time.sleep(1)
        except Exception:
            pass


def start_http_to_https_redirect_server(host: str, http_port: int, https_port: int) -> HTTPServer | None:
    """Starts a dedicated HTTP -> HTTPS (301 Permanent) redirect listener."""

    class _RedirectHandler(BaseHTTPRequestHandler):
        def _redirect(self):
            raw_host = (self.headers.get("Host") or "127.0.0.1").split(":")[0]
            target_loc = f"https://{raw_host}:{https_port}{self.path}"
            self.send_response(301)
            self.send_header("Location", target_loc)
            self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            self._redirect()

        def do_POST(self):
            self._redirect()

        def do_PUT(self):
            self._redirect()

        def do_DELETE(self):
            self._redirect()

        def do_HEAD(self):
            self._redirect()

        def log_message(self, format, *args):  # noqa: A002
            return

    try:
        srv = HTTPServer((host, http_port), _RedirectHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True, name="http-to-https-redirect")
        t.start()
        return srv
    except OSError:
        return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QUANT Post-Quantum Secure Communication Platform")
    parser.add_argument("--desktop", action="store_true", help="Launch native Windows Desktop App window")
    parser.add_argument("--server", action="store_true", help="Run headless/server mode (LAN & Browser access)")
    parser.add_argument("--create-shortcuts", action="store_true", help="Create Desktop & Start Menu shortcuts and exit")
    parser.add_argument("--no-shortcuts", action="store_true", help="Skip auto-creating Windows shortcuts")
    cli_args, _ = parser.parse_known_args()

    if cli_args.create_shortcuts:
        res = ensure_windows_shortcuts(force=True)
        print(f"Shortcuts created: {res}")
        sys.exit(0 if res.get("returncode") == "0" else 1)

    port = int(os.environ.get("PORT", 5000))
    http_redirect_port = int(os.environ.get("HTTP_REDIRECT_PORT", 5080))
    host = os.environ.get("HOST", "0.0.0.0")
    debug_enabled = os.environ.get("FLASK_DEBUG", "").strip().lower() in ("1", "true", "yes")
    if debug_enabled and os.environ.get("FLASK_ENV", "").lower() == "production":
        raise RuntimeError("FLASK_DEBUG=true is forbidden when FLASK_ENV=production.")

    enable_https = os.environ.get("ENABLE_HTTPS", "true").strip().lower() in ("1", "true", "yes")
    is_frozen = bool(getattr(sys, "frozen", False))
    kill_existing = os.environ.get("KILL_EXISTING_PORT", "true" if is_frozen else "").strip().lower() == "true"
    if kill_existing:
        ensure_port_free(port)
        if enable_https and http_redirect_port != port:
            ensure_port_free(http_redirect_port)

    lan_ip = get_local_ip()
    ssl_cert = os.environ.get("SSL_CERT_FILE", "").strip()
    ssl_key = os.environ.get("SSL_KEY_FILE", "").strip()
    ca_cert_file = ""
    ssl_context = None
    spki_pin = ""

    if enable_https:
        if not (ssl_cert and ssl_key and os.path.exists(ssl_cert) and os.path.exists(ssl_key)):
            certs_dir = os.path.join(app.instance_path, "certs")
            tls_info = ensure_local_tls_certificates(certs_dir, lan_ip=lan_ip)
            ssl_cert = tls_info["cert_file"]
            ssl_key = tls_info["key_file"]
            ca_cert_file = tls_info.get("ca_cert", "")
            spki_pin = tls_info["spki_sha256_pin"]
            app.config["TLS_CERT_INFO"] = tls_info
            if not app.config.get("EXPECTED_SPKI_PIN"):
                app.config["EXPECTED_SPKI_PIN"] = spki_pin
        ssl_context = build_tls13_ssl_context(ssl_cert, ssl_key)
        app.config["SSL_ENABLED"] = True
        redirect_srv = start_http_to_https_redirect_server(host, http_redirect_port, port)
    else:
        app.config["SSL_ENABLED"] = False
        redirect_srv = None

    scheme = "https" if ssl_context else "http"

    print("\n" + "=" * 68)
    print("      QUANT POST-QUANTUM CRYPTOGRAPHY (PQC) PLATFORM SERVER      ")
    print("=" * 68)
    print(f"  [+] Bind Address:  {host}:{port}")
    print(f"  [+] Local Access:  {scheme}://127.0.0.1:{port} (or {scheme}://localhost:{port})")
    print(f"  [+] LAN/Wi-Fi IP:  {scheme}://{lan_ip}:{port}")
    if ssl_context:
        print("  [+] Transport:     HTTPS / Strict TLS 1.3 (ECDSA P-256 + SANs)")
        print(f"  [+] SPKI Pin:      {spki_pin}")
        if redirect_srv:
            print(f"  [+] HTTP Redirect: http://127.0.0.1:{http_redirect_port} -> 301 {scheme}://127.0.0.1:{port}")
    else:
        print("  [!] Transport:     Plain HTTP (ENABLE_HTTPS=false)")
    print("  [+] Crypto Mode:   Client-Side Zero-Knowledge E2EE (X25519 + ML-KEM-1024 + ML-DSA-87)")
    print(f"  [+] Debug Mode:    {debug_enabled}")
    print("=" * 68 + "\n")

    allow_werkzeug = (
        is_frozen
        or os.environ.get("FLASK_ENV", "development").lower() != "production"
        or os.environ.get("ALLOW_WERKZEUG_WSGI", "").strip().lower() == "true"
    )

    no_gui = cli_args.server or os.environ.get("QUANT_NO_BROWSER", "").strip() == "1"
    use_desktop_gui = (cli_args.desktop or is_frozen) and not no_gui and os.name == "nt"

    if use_desktop_gui:
        if not cli_args.no_shortcuts:
            threading.Thread(
                target=lambda: ensure_windows_shortcuts(force=False),
                daemon=True,
                name="quant-shortcut-init",
            ).start()

        server_thread = threading.Thread(
            target=lambda: socketio.run(
                app,
                host=host,
                port=port,
                debug=False,
                use_reloader=False,
                ssl_context=ssl_context,
                allow_unsafe_werkzeug=allow_werkzeug,
            ),
            daemon=True,
            name="quant-https-server",
        )
        server_thread.start()

        exit_code = launch_desktop_app(
            port=port,
            lan_ip=lan_ip,
            expected_spki_pin=spki_pin or app.config.get("EXPECTED_SPKI_PIN", ""),
            storage_dir=os.path.join(app.instance_path, "webview_profile"),
            ca_cert_file=ca_cert_file,
            use_https=bool(ssl_context),
        )
        if exit_code == 0:
            os._exit(0)
        # Fallback if WebView2 unavailable: keep server alive while browser runs
        server_thread.join()
    else:
        if cli_args.desktop and not no_gui:
            threading.Timer(1.6, lambda: webbrowser.open(f"{scheme}://127.0.0.1:{port}")).start()

        socketio.run(
            app,
            host=host,
            port=port,
            debug=debug_enabled,
            ssl_context=ssl_context,
            allow_unsafe_werkzeug=allow_werkzeug,
        )
