@echo off
setlocal
title QUANT - Post-Quantum E2EE Secure Communication Platform
color 0A
cd /d "%~dp0"

echo.
echo  ==================================================================
echo     QUANT POST-QUANTUM E2EE SECURE COMMUNICATION PLATFORM
echo  ==================================================================
echo.
echo   [+] Crypto Stack: Client-Side Zero-Knowledge E2EE
echo       - Key Exchange : X25519 + ML-KEM-1024 (NIST FIPS 203)
echo       - Signatures   : ML-DSA-87 (NIST FIPS 204)
echo       - Bulk Cipher  : AES-256-GCM (96-bit Nonce)
echo       - API Security : Strict Schema, Atomic Lockout, CSP, WAF
echo.

:: Select virtual environment Python if present, otherwise system Python
set "PY_CMD=python"
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PY_CMD=%~dp0.venv\Scripts\python.exe"
)

"%PY_CMD%" --version >nul 2>&1
if errorlevel 1 (
    echo  [X] ERROR: Python is not installed or not on PATH.
    echo  [!] Please install Python 3.10+ and run INSTALL_DEPENDENCIES.bat first.
    pause
    exit /b 1
)

:: Verify core runtime dependencies
"%PY_CMD%" -c "import flask, flask_socketio, cryptography" >nul 2>&1
if errorlevel 1 (
    echo  [X] ERROR: Required Python packages are missing.
    echo  [!] Please run INSTALL_DEPENDENCIES.bat first.
    pause
    exit /b 1
)

if not defined HOST set "HOST=0.0.0.0"
if not defined PORT set "PORT=5000"
if not defined HTTP_REDIRECT_PORT set "HTTP_REDIRECT_PORT=5080"
if not defined ENABLE_HTTPS set "ENABLE_HTTPS=true"
if not defined FORCE_HTTPS_REDIRECT set "FORCE_HTTPS_REDIRECT=true"
if not defined FLASK_ENV set "FLASK_ENV=development"
if not defined FLASK_DEBUG set "FLASK_DEBUG=false"
if not defined SECURITY_POLICY set "SECURITY_POLICY=STRICT_PQC"
set "KILL_EXISTING_PORT=true"

echo   [+] Local URL     : https://127.0.0.1:%PORT% (TLS 1.3 Strict)
echo   [+] HTTP Redirect : http://127.0.0.1:%HTTP_REDIRECT_PORT% -^> 301 https://127.0.0.1:%PORT%
echo   [+] LAN Access    : Bound to %HOST%:%PORT% (see LAN/Wi-Fi IP below)
echo   [+] Health API    : https://127.0.0.1:%PORT%/health
echo.

"%PY_CMD%" run.py --server

echo.
echo  Server stopped. Press any key to close...
pause
