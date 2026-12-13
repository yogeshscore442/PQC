@echo off
setlocal
cd /d "%~dp0"
echo ==================================================================
echo   Building Standalone QUANT.exe (HTTPS TLS 1.3 + Obfuscated UI)
echo ==================================================================
echo [1/2] Building obfuscated production JS bundles...
call npm run build:prod
if errorlevel 1 (
    echo [X] Frontend build failed.
    exit /b 1
)
echo [2/2] Compiling QUANT.exe via PyInstaller...
python -m PyInstaller quant.spec --clean --noconfirm
if errorlevel 1 (
    echo [X] PyInstaller build failed.
    exit /b 1
)
echo [3/3] Creating Windows Desktop & Start Menu shortcuts...
python scripts/create_shortcuts.py --exe "%~dp0dist\QUANT.exe"
if errorlevel 1 (
    echo [!] Shortcut creation returned a warning.
)
echo.
echo [+] Build complete: dist\QUANT.exe
dir dist\QUANT.exe
endlocal
