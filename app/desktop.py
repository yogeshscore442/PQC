"""
QUANT Windows Desktop Application Shell.
- Renders QUANT inside a native Edge WebView2 desktop window (pywebview) backed by
  the local TLS 1.3 HTTPS server.
- Enforces strict SPKI certificate pinning on WebView2 loopback connections.
- Provides Windows 11 dark titlebar styling, taskbar AppUserModelID binding,
  System Tray controls (pystray), and Desktop/Start Menu shortcut provisioning.
"""

from __future__ import annotations

import ctypes
import hmac
import os
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser

from app.crypto.tls_cert import compute_spki_pin_from_cert_pem


def resolve_resource_path(relative_path: str) -> Path:
    """Resolves a workspace asset path in both dev and PyInstaller frozen modes."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    candidate = base / relative_path
    if candidate.exists():
        return candidate
    return Path(__file__).resolve().parent.parent / relative_path


def resolve_icon_path() -> str:
    """Returns absolute path to `quant_icon.ico` if present."""
    ico = resolve_resource_path(os.path.join("scripts", "quant_icon.ico"))
    return str(ico) if ico.exists() else ""


def configure_stdio_for_windowed_mode(log_dir: str | Path) -> None:
    """
    When running as a windowed Windows EXE (`console=False`), double-clicking from
    Explorer leaves `sys.stdout`/`sys.stderr` as None. Redirect them safely to a log file.
    """
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        ldir = Path(log_dir)
        ldir.mkdir(parents=True, exist_ok=True)
        log_file = ldir / "quant_desktop.log"
        stream = open(log_file, "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = stream
        if sys.stderr is None:
            sys.stderr = stream
    except Exception:
        pass


def ensure_windows_shortcuts(
    target_exe: str | None = None,
    force: bool = False,
) -> dict[str, str]:
    """
    Creates Windows Desktop (`QUANT.lnk`) and Start Menu (`QUANT\\QUANT.lnk`) shortcuts
    pointing to `QUANT.exe` (or `pythonw run.py --desktop` when `.exe` is absent).
    """
    if os.name != "nt":
        return {"created": "false", "reason": "non-windows"}

    repo_root = Path(__file__).resolve().parent.parent
    exe_path = Path(target_exe) if target_exe else (
        Path(sys.executable) if getattr(sys, "frozen", False) else (repo_root / "dist" / "QUANT.exe")
    )
    icon_path = resolve_icon_path()

    if exe_path.exists():
        target_str = str(exe_path.resolve())
        args_str = "--desktop"
        workdir_str = str(exe_path.resolve().parent)
        server_args_str = "--server"
    else:
        py_exe = Path(sys.executable)
        pyw_exe = py_exe.with_name("pythonw.exe")
        target_str = str(pyw_exe if pyw_exe.exists() else py_exe)
        args_str = f'"{repo_root / "run.py"}" --desktop'
        workdir_str = str(repo_root)
        server_args_str = f'"{repo_root / "run.py"}" --server'

    def _ps_escape(val: str) -> str:
        return val.replace("'", "''")

    ps_script = f"""
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
$appMenuDir = Join-Path $programs 'QUANT'
if (-not (Test-Path $appMenuDir)) {{ New-Item -ItemType Directory -Path $appMenuDir -Force | Out-Null }}

$deskLnk = Join-Path $desktop 'QUANT.lnk'
$menuLnk = Join-Path $appMenuDir 'QUANT.lnk'
$srvLnk = Join-Path $appMenuDir 'QUANT Server (Browser & LAN).lnk'
$forceWrite = {'$true' if force else '$false'}

function Write-Shortcut($lnkPath, $target, $argStr, $workdir, $desc, $icon) {{
    if ((-not $forceWrite) -and (Test-Path $lnkPath)) {{ return }}
    $sc = $shell.CreateShortcut($lnkPath)
    $sc.TargetPath = $target
    $sc.Arguments = $argStr
    $sc.WorkingDirectory = $workdir
    $sc.Description = $desc
    if ($icon -and (Test-Path $icon)) {{ $sc.IconLocation = "$icon,0" }}
    $sc.Save()
}}

Write-Shortcut $deskLnk '{_ps_escape(target_str)}' '{_ps_escape(args_str)}' '{_ps_escape(workdir_str)}' 'QUANT Post-Quantum Secure Communication Desktop App' '{_ps_escape(icon_path)}'
Write-Shortcut $menuLnk '{_ps_escape(target_str)}' '{_ps_escape(args_str)}' '{_ps_escape(workdir_str)}' 'QUANT Post-Quantum Secure Communication Desktop App' '{_ps_escape(icon_path)}'
Write-Shortcut $srvLnk '{_ps_escape(target_str)}' '{_ps_escape(server_args_str)}' '{_ps_escape(workdir_str)}' 'QUANT HTTPS TLS 1.3 Server (Browser & LAN Mode)' '{_ps_escape(icon_path)}'
Write-Output ("DESKTOP=" + $deskLnk)
Write-Output ("MENU=" + $menuLnk)
"""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        creationflags=creation_flags,
        timeout=15,
    )
    out = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip().lower()] = v.strip()
    out["returncode"] = str(res.returncode)
    if res.returncode != 0 and res.stderr:
        out["stderr"] = res.stderr.strip()
    return out


def _wait_for_server_health(port: int, ca_cert_file: str | None = None, timeout_sec: float = 12.0) -> bool:
    """Polls local HTTPS `/health` endpoint until the embedded Flask server is ready."""
    ctx = ssl.create_default_context()
    if ca_cert_file and os.path.exists(ca_cert_file):
        ctx.load_verify_locations(cafile=ca_cert_file)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )
    deadline = time.monotonic() + timeout_sec
    url = f"https://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def _apply_windows_window_chrome(window_title: str, icon_path: str) -> None:
    """Applies Windows 11 dark titlebar and explicit window icon to the active desktop window."""
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        dwmapi = ctypes.windll.dwmapi
        hwnd = user32.FindWindowW(None, window_title)
        if not hwnd:
            return
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        dark_val = ctypes.c_int(1)
        dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_val), ctypes.sizeof(dark_val))
        if icon_path and os.path.exists(icon_path):
            IMAGE_ICON = 1
            LR_LOADFROMFILE = 0x0010
            WM_SETICON = 0x0080
            hicon_big = user32.LoadImageW(None, icon_path, IMAGE_ICON, 32, 32, LR_LOADFROMFILE)
            hicon_sm = user32.LoadImageW(None, icon_path, IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
            if hicon_big:
                user32.SendMessageW(hwnd, WM_SETICON, 1, hicon_big)
            if hicon_sm:
                user32.SendMessageW(hwnd, WM_SETICON, 0, hicon_sm)
    except Exception:
        pass


def _compute_optimal_window_bounds() -> tuple[int, int]:
    """Computes DPI-safe initial window dimensions fitting cleanly inside the Windows desktop work area."""
    default_w, default_h = 1220, 790
    if os.name != "nt":
        return default_w, default_h
    try:
        class _RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        rect = _RECT()
        SPI_GETWORKAREA = 0x0030
        if ctypes.windll.user32.SystemParametersInfoW(SPI_GETWORKAREA, 0, ctypes.byref(rect), 0):
            # Divide physical pixels by system DPI scale (96 DPI = 100%) to get logical DIP size
            dpi = 96
            try:
                dpi = ctypes.windll.user32.GetDpiForSystem() or 96
            except Exception:
                dpi = 96
            scale = max(1.0, dpi / 96.0)
            work_w = int((rect.right - rect.left) / scale)
            work_h = int((rect.bottom - rect.top) / scale)
            win_w = max(780, min(1240, work_w - 40))
            win_h = max(600, min(800, work_h - 36))
            return win_w, win_h
    except Exception:
        pass
    return default_w, default_h


def launch_desktop_app(
    *,
    port: int,
    lan_ip: str,
    expected_spki_pin: str,
    storage_dir: str,
    ca_cert_file: str | None = None,
    use_https: bool = True,
) -> int:
    """
    Starts the native Windows Desktop UI (Edge WebView2 + Tray Icon) connected to the
    embedded HTTPS TLS 1.3 server with strict SPKI pinning.
    """
    scheme = "https" if use_https else "http"
    app_url = f"{scheme}://127.0.0.1:{port}"
    lan_url = f"{scheme}://{lan_ip}:{port}"
    window_title = "QUANT — Post-Quantum Encrypted Communication"
    icon_path = resolve_icon_path()

    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("QUANT.PQC.SecureComm")
        except Exception:
            pass

    _wait_for_server_health(port, ca_cert_file=ca_cert_file, timeout_sec=12.0)

    try:
        import webview
        from webview.platforms import edgechromium
    except Exception as exc:
        print(f"[!] Desktop WebView2 shell unavailable ({exc}); opening default browser: {app_url}")
        webbrowser.open(app_url)
        return 1

    # Strict Loopback SPKI Pinning inside WebView2 ServerCertificateErrorDetected
    allowed_hosts = {"127.0.0.1", "localhost"}

    def _pinned_certificate_error_handler(self, _, args):
        try:
            req_uri = str(args.get_RequestUri() or "")
            parsed = urllib.parse.urlparse(req_uri)
            req_host = (parsed.hostname or "").lower()
            req_port = parsed.port or (443 if parsed.scheme in ("https", "wss") else 80)
            if req_host in allowed_hosts and int(req_port) == int(port) and expected_spki_pin:
                cert_obj = args.get_ServerCertificate()
                if cert_obj is not None:
                    pem_str = str(cert_obj.ToPemEncoding() or "")
                    actual_pin, _ = compute_spki_pin_from_cert_pem(pem_str.encode("utf-8"))
                    if hmac.compare_digest(actual_pin, expected_spki_pin):
                        args.set_Action(edgechromium.CoreWebView2ServerCertificateErrorAction.AlwaysAllow)
                        return
        except Exception:
            pass
        args.set_Action(edgechromium.CoreWebView2ServerCertificateErrorAction.Cancel)

    edgechromium.EdgeChrome.on_certificate_error = _pinned_certificate_error_handler

    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.settings["IGNORE_SSL_ERRORS"] = True
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True

    Path(storage_dir).mkdir(parents=True, exist_ok=True)
    win_w, win_h = _compute_optimal_window_bounds()
    window = webview.create_window(
        window_title,
        url=app_url,
        width=win_w,
        height=win_h,
        min_size=(380, 560),
        resizable=True,
        background_color="#09090B",
        text_select=True,
        zoomable=True,
    )

    tray_holder = {"icon": None}
    app_state = {"exiting": False}

    def _quit_everything():
        if app_state["exiting"]:
            return
        app_state["exiting"] = True
        try:
            if tray_holder["icon"] is not None:
                tray_holder["icon"].stop()
        except Exception:
            pass
        try:
            window.destroy()
        except Exception:
            pass

    def _on_window_shown():
        _apply_windows_window_chrome(window_title, icon_path)

    def _on_window_closed():
        _quit_everything()

    window.events.shown += _on_window_shown
    window.events.closed += _on_window_closed

    # Optional Windows System Tray icon with quick app/browser/shortcut actions
    def _start_tray():
        try:
            import pystray
            from PIL import Image

            if icon_path and os.path.exists(icon_path):
                img = Image.open(icon_path)
            else:
                img = Image.new("RGBA", (64, 64), (14, 165, 233, 255))

            def _show_window(icon_ref=None, item=None):
                try:
                    window.restore()
                    window.show()
                except Exception:
                    pass

            def _hide_window(icon_ref=None, item=None):
                try:
                    window.hide()
                except Exception:
                    pass

            def _open_local_browser(icon_ref=None, item=None):
                webbrowser.open(app_url)

            def _open_lan_browser(icon_ref=None, item=None):
                webbrowser.open(lan_url)

            def _repair_shortcuts(icon_ref=None, item=None):
                ensure_windows_shortcuts(force=True)

            menu = pystray.Menu(
                pystray.MenuItem("Open QUANT Desktop App", _show_window, default=True),
                pystray.MenuItem("Hide to Tray (Keep Server Running)", _hide_window),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem(f"Open in Browser ({app_url})", _open_local_browser),
                pystray.MenuItem(f"Open LAN URL ({lan_url})", _open_lan_browser),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Recreate Desktop Shortcut", _repair_shortcuts),
                pystray.MenuItem("Quit QUANT", lambda i, it: _quit_everything()),
            )
            tray = pystray.Icon("QUANT_PQC", img, "QUANT — Post-Quantum Encrypted Comm", menu)
            tray_holder["icon"] = tray
            tray.run()
        except Exception:
            pass

    threading.Thread(target=_start_tray, daemon=True, name="quant-tray").start()

    webview.start(
        gui="edgechromium",
        debug=False,
        private_mode=False,
        storage_path=storage_dir,
        icon=icon_path or None,
    )
    _quit_everything()
    return 0
