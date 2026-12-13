<div align="center">

# QUANT — Post-Quantum Encrypted Communication Suite

**End-to-end encrypted 1:1 Chat, Multi-Party Group Channels, Secure Mail, and Zero-Knowledge File Wallet — protected against both classical and future quantum computers.**

![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.3_%2B_Socket.IO-000000?style=for-the-badge&logo=flask&logoColor=white)
![NIST PQC](https://img.shields.io/badge/NIST_PQC-ML--KEM--1024_%7C_ML--DSA--87_%7C_SLH--DSA-0EA5E9?style=for-the-badge)
![Tests](https://img.shields.io/badge/Pytest_Suite-73_Passing-10B981?style=for-the-badge)
![TLS](https://img.shields.io/badge/Transport-HTTPS_TLS_1.3-10B981?style=for-the-badge)

</div>

---

## Table of Contents

- [1. Overview](#1-overview)
- [2. Key Features](#2-key-features)
- [3. Technology Stack](#3-technology-stack)
- [4. Architecture Overview](#4-architecture-overview)
- [5. Quick Setup & Installation](#5-quick-setup--installation)
- [6. How to Use QUANT](#6-how-to-use-quant)
- [7. Developer & Maintainer Guide](#7-developer--maintainer-guide)
- [8. Project Structure](#8-project-structure)
- [9. Additional Documentation](#9-additional-documentation)

---

## 1. Overview

Today's encrypted messaging apps rely heavily on RSA and Elliptic-Curve cryptography, which future large-scale quantum computers can break — enabling **"Harvest Now, Decrypt Later"** attacks against data intercepted today.

**QUANT** combines proven classical cryptography with **NIST-standardized Post-Quantum Cryptography (PQC)** inside a single web & Windows desktop platform:
- **Hybrid Key Exchange (`X25519 + ML-KEM-1024 / ML-KEM-768`):** Both classical and lattice-based keys are combined via `HKDF`, so breaking one algorithm still leaves your data protected.
- **Post-Quantum Digital Signatures (`ML-DSA-87`, `ML-DSA-65`, `SLH-DSA`, `ECDSA-P384`):** Every message, handshake, and profile update is signed before transmission and verified before decryption.
- **Client-Side Zero-Knowledge Execution:** Keys, shared secrets, ratchets, and encrypted payloads are handled directly inside the client browser (`@noble/post-quantum` + Web Crypto API + `IndexedDB`) before data touches the network.

---

## 2. Key Features

### Encrypted 1:1 Chat & Group Channels
- **True Client-Side E2EE:** Messages are encrypted with `AES-256-GCM` (random 96-bit nonce) and signed with `ML-DSA` before leaving the browser; tampered messages immediately trigger a `"Tampered Message / Signature Verification Failed"` alert and block decryption.
- **X3DH Pre-Key Bundles & Double Ratchet:** Supports asynchronous messaging for offline peers using signed/one-time pre-keys (`OTPks`), forward secrecy key ratcheting, and **Sealed Sender** metadata protection.
- **15-Minute Session TTL & Re-Handshake:** Active chat sessions automatically enforce a 15-minute validity countdown and require fresh re-handshakes upon expiration.
- **Multi-Party Group Chat:**
  - Any group member can trigger **Execute Handshake**, syncing the PQC group session across all group members simultaneously for concurrent chatting.
  - Per-message **sender profile avatar, display name, and `@username`**, real-time **group unread notification badges**, and **creator-only group image management** (`403 Forbidden` enforced server-side for non-creators).
- **Read Receipts & Live Presence:** Real-time `user_online` / `user_offline` WebSocket presence updates, double-tick read receipts triggered only when opening the active thread, disappearing message timers, and dedicated **Archived Chats**.

### Quantum Mail & Phishing Firewall
- **Dual-Wrapped Encrypted Email:** Every email encrypts subject and body with a fresh per-message symmetric key (`ChaCha20-Poly1305` + `AES-256-GCM`).
- **Recipient Handle Search:** Type `@username` or a display name to resolve internal `@pqc.local` routing seamlessly.
- **Folders & Auto-Save Drafts:** Full `Inbox`, `Sent`, `Drafts` (auto-saved on compose exit), and `Trash` (restore or permanently delete) state tracking, plus local & **File Wallet** attachments.
- **Outbound Phishing Firewall (`app/phishing_firewall.py`):** Scans outgoing emails before sending and blocks suspicious phishing links/patterns on the sender's side.

### Zero-Knowledge File Wallet
- **Client-Side File Encryption:** Drag-and-drop any file (PDF, image, DOCX, archive, source code) — encrypted locally via `ML-KEM-1024 + AES-256-GCM` before upload.
- **Magic-Byte Scanner & Inline Rename:** Server validates file integrity/allowlists without plaintext access; users can rename encrypted vault files inline and share vaulted files directly into Chat or Mail.
- **Vault-First Chat Sharing:** Chat attachments pull exclusively from already-encrypted File Wallet items rather than uploading raw plaintext files.

### Enterprise Security & Account Controls
- **Connected Devices & Session Monitor:** Inspect active sessions (OS, browser, IP, cipher status) and revoke remote sessions immediately.
- **Emergency Panic Lock:** Two-step confirmation wipes local keys/caches (`localStorage`, `sessionStorage`, `IndexedDB`, RAM) and revokes all server sessions and `ML-KEM` / `ML-DSA` session keys atomically.
- **Security Audit Trail & Reports:** Human-readable security timeline (with raw cryptographic event toggle) + built-in user reporting workflow.
- **Windows Desktop App (`QUANT.exe`):** Standalone Edge WebView2 desktop shell with system tray support and Desktop/Start Menu shortcuts.

---

## 3. Technology Stack

| Layer | Technologies & Libraries |
| :--- | :--- |
| **Backend & Real-Time** | Python 3.11+, Flask `3.1.3`, Flask-SocketIO `5.6.1`, Flask-SQLAlchemy `3.1.1`, SQLAlchemy `2.0.57`, Flask-Cors `6.0.2`, `simple-websocket` |
| **Post-Quantum Crypto (Server)** | `liboqs-python 0.16.0` (bundled native `liboqs.dll`), `cryptography 51.0.1`, `ascon 0.0.9` |
| **Post-Quantum Crypto (Client)** | `@noble/post-quantum` (`ML-KEM-1024` / `ML-DSA-87`), Web Crypto API (`X25519` / `ECDH P-384` / `AES-256-GCM` / `HKDF`), `IndexedDB` |
| **Authentication & Security** | `bcrypt 5.1.0`, `PyOTP 2.10.0` (2FA MFA), `limits 5.8.0` (rate limiting), TLS 1.3 (`app/crypto/tls_cert.py`), Custom WAF (`app/waf.py`), Nonce CSP, Anti-CSRF, SPKI Pinning |
| **Frontend UI** | Vanilla Modular ES Modules (`app.js`, `e2ee_client.js`, `repositories.js`, `ui_components.js`, `quantum_flow.js`), Obsidian/Alabaster Dual-Theme CSS (`obsidian.css`), Lucide Icons, Chart.js, Three.js |
| **Frontend Build & Hardening** | Node.js, `terser 5.51.4`, `javascript-obfuscator 5.12.0`, SHA-384 Subresource Integrity (`sri-manifest.json` via `scripts/build_prod_assets.mjs`) |
| **Desktop & Packaging** | `pywebview 6.2.1` (Edge WebView2), `pystray 0.19.5`, `Pillow 10.4.0`, `pythonnet 3.1.0`, PyInstaller (`quant.spec`) |
| **Testing & Security CI** | `pytest 9.1.1`, `hypothesis 6.170.35`, `security_audit_test.py`, Bandit, Semgrep, `pip-audit`, CodeQL, Gitleaks, Trivy, CycloneDX SBOM |
| **Deployment** | Docker (multi-stage non-root build with `liboqs 0.16.0`), Nginx (`deploy/nginx.conf`), Redis (`docker-compose.prod.yml`), `wsgi.py` |

---

## 4. Architecture Overview

```mermaid
flowchart LR
    C["Browser / Desktop UI<br/>(WebCrypto + @noble/post-quantum)"] -->|"1. Encrypt (AES-256-GCM)<br/>2. Sign (ML-DSA-87)<br/>3. TLS 1.3 + CSRF + SPKI Pin"| G["Flask Security Gate<br/>(CSP Nonce + WAF + Rate Limit)"]
    G -->|"Verified Ciphertext Only"| R["Socket.IO Relay & REST API<br/>(Chat, Groups, Mail, Vault)"]
    R -->|"Encrypted Blobs & Audit Chain"| DB[("SQLite / SQLAlchemy<br/>+ Session & Pre-Key Store")]
```

### Repository Pattern (Local Dev vs. Live Server)
Client data access in `app/static/js/repositories.js` is decoupled from UI components through repository interfaces (`Auth`, `Message`, `Key`, `FileWallet`):
- `RemoteServerAdapter` connects directly to the Flask/Socket.IO backend over HTTPS/WSS.
- `LocalMockAdapter` supports offline/local UI testing controlled by `USE_REMOTE_SERVER` in `.env` (private keys always stay exclusively in client memory / `IndexedDB`).

---

## 5. Quick Setup & Installation

### Prerequisites
- **Python 3.11** (Python 3.10–3.13 supported; ensure Python is added to `PATH`)
- **Node.js 18+** & **npm** (needed only when modifying frontend JS and rebuilding production obfuscated assets)
- **Windows 10/11** (for Edge WebView2 desktop `.exe` mode) or **Docker** (for containerized production deployment)

---

### Option A: Windows One-Click Setup (Recommended for Local Run)
1. Clone the repository:
   ```powershell
   git clone https://github.com/yogeshscore442/PQC.git
   cd PQC
   ```
2. Install pinned Python dependencies:
   - Double-click **`INSTALL_DEPENDENCIES.bat`** (or run `python -m pip install -r requirements.txt`).
3. Start the HTTPS server:
   - Double-click **`START_SERVER.bat`**.
4. Open **`https://127.0.0.1:5000`** in your browser *(accept the auto-generated local TLS 1.3 development certificate on first visit; HTTP on port `5080` automatically redirects `301` to HTTPS `5000`)*.

---

### Option B: Manual Terminal Setup (Windows / Linux / macOS)
```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1        # PowerShell (Linux/macOS: source .venv/bin/activate)

# 2. Install runtime + dev/test dependencies
python -m pip install --upgrade pip
pip install -r requirements-dev.txt

# 3. Copy environment template (optional customization)
Copy-Item .env.example .env

# 4. Run the server (headless HTTPS/TLS 1.3 mode)
python run.py --server
```
> **Note for Linux/macOS:** `app/crypto/bin/` ships native Windows `liboqs` DLLs. On Linux, build/install `liboqs 0.16.0` (matching `.github/workflows/security-ci.yml`) or use the provided `Dockerfile`.

---

### Option C: Build Standalone Windows Desktop App (`QUANT.exe`)
1. Install Node.js dev dependencies & PyInstaller:
   ```powershell
   npm install
   pip install pyinstaller
   ```
2. Build minified/obfuscated frontend assets, compile `dist\QUANT.exe`, and create Desktop/Start Menu shortcuts:
   ```powershell
   .\BUILD_EXE.bat
   ```
3. Launch **`dist\QUANT.exe`** (opens the native WebView2 window directly with system tray support). Pass `--server` if you only want to run the headless server (`dist\QUANT.exe --server`).

---

### Option D: Production Container Stack (HTTPS + Nginx + Redis)
1. Copy `.env.example` to `.env` and configure strong random values for `SECRET_KEY`, `QUANT_KMS_MASTER_KEY`, `REDIS_PASSWORD`, `ALLOWED_ORIGINS`, and `TRUSTED_HOSTS`.
2. Update your domain and TLS certificate paths in [`deploy/nginx.conf`](deploy/nginx.conf).
3. Launch the stack:
   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   ```
See [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md) for the complete server hardening and key-management checklist.

---

## 6. How to Use QUANT

1. **Create Account / Sign In**
   - Open `https://127.0.0.1:5000` (or launch `QUANT.exe`) and register a username + password.
   - Your client generates `X25519`, `ML-KEM`, `ML-DSA`, and X3DH Pre-Key Bundles in the browser; only public keys are uploaded to the server directory.
2. **1:1 Private Chat**
   - Go to **Chats**, search a peer by `@username` or display name, select them, and click **Execute Handshake** to establish a verified `ML-KEM-1024 + X25519` session (15-minute TTL).
   - Send messages — each card displays delivery/read ticks (blue ticks only once the recipient opens the thread) and `ML-DSA` signature verification status.
3. **Encrypted Group Chat**
   - Open **Groups** → **+ New Group** (optionally set a group image; only the group creator can modify it later).
   - Any group member can click **Execute Handshake** to establish and broadcast the PQC group session to all members so multiple users can chat concurrently.
4. **Encrypted File Wallet**
   - Open **File Wallet**, drag & drop a file (choose cipher such as `ML-KEM-1024 + AES-256-GCM`), and upload it encrypted.
   - Rename files inline, download & decrypt locally, or attach vaulted files directly inside **Chats** and **Mail**.
5. **Quantum Mail**
   - Open **Mail** → **+ Compose**, search any user by `@username`, attach local or File Wallet files, and send. Suspicious phishing links/content are automatically blocked before sending.
6. **Connected Devices & Emergency Panic Lock**
   - Review active sessions and revoke remote devices in **Connected Devices**, or trigger **Panic Lock** in the top bar for immediate session/key revocation and local storage purge.

---

## 7. Developer & Maintainer Guide

### Frontend Production Build Pipeline (`app/static/dist/`)
Whenever you edit JavaScript inside `app/static/js/*.js`, **always rebuild** the obfuscated bundles and SRI hashes before testing in production mode or packaging `QUANT.exe`:
```powershell
npm run build:prod
```
This runs [`scripts/build_prod_assets.mjs`](scripts/build_prod_assets.mjs), generating minified + obfuscated `*.min.js` bundles and `app/static/dist/sri-manifest.json` using `terser` and `javascript-obfuscator`.

### Running Tests & Security Audits
Always run the automated test suite after changes:
```powershell
# Full unit, integration, PQC attack simulation, phishing firewall & group feature suite (73 tests)
python -m pytest -q

# Detailed verbose run
python -m pytest tests -v --tb=short
```
To verify live HTTPS/TLS 1.3 headers, CSRF, IDOR protection, XSS/SQLi blocking, rate limiting, and bundle obfuscation against a running server (`python run.py --server`):
```powershell
python security_audit_test.py
```

### Static Analysis & Dependency Hygiene
```powershell
bandit -r app -lll -iii -f txt
pip-audit -r requirements.txt
npm run audit:npm
```

### Repository & Git Maintenance Rules
- **Never commit runtime state or secrets:** `.env`, `instance/`, `dist/*.exe`, `*.sqlite*`, `logs/`, `node_modules/`, and `build/` are ignored via [`.gitignore`](.gitignore) — verify with `git status` before pushing.
- **Sync `app/static/dist/` with JS edits:** Any pull request modifying `app/static/js/*` must include the regenerated `app/static/dist/*.min.js` and `sri-manifest.json` from `npm run build:prod`.
- **Database Schema Updates:** New SQLAlchemy columns in `app/models.py` must also include safe `ALTER TABLE` startup migrations in `app/__init__.py` so existing local SQLite databases upgrade cleanly.
- **Release Binaries (`QUANT.exe`):** Since `dist/QUANT.exe` (~117 MB) exceeds GitHub's 100 MB file limit, distribute compiled `.exe` installers through **GitHub Releases** rather than committing them to Git history.

---

## 8. Project Structure

```text
PQC/
├── .github/workflows/
│   └── security-ci.yml         # Automated Pytest, CodeQL, Bandit, Semgrep, pip-audit, Gitleaks & Trivy CI
├── app/
│   ├── __init__.py             # App factory, SQLite schema migration, CSP nonces, CSRF & origin guards
│   ├── config.py               # Environment config & liboqs binary verification
│   ├── models.py               # SQLAlchemy models (Users, Chats, Groups, Mail, Vault, Audit, Devices)
│   ├── security.py             # Auth hashing, key vault custody, rate limits, IDS & chained audit log
│   ├── state_store.py          # Replay protection bitmap, WS tickets & session storage
│   ├── waf.py                  # Request WAF & magic-byte upload scanner
│   ├── phishing_firewall.py    # Outbound email phishing & suspicious-link blocker
│   ├── desktop.py              # PyWebView desktop shell & system tray integration
│   ├── crypto/                 # ML-KEM, ML-DSA, SLH-DSA, X25519, P-384, Dual-AEAD, Ascon, TLS 1.3
│   ├── auth/                   # Registration, login, TOTP MFA, session revocation & WS tickets
│   ├── api/                    # Users, groups, chat history/info, panic wipe, reports & dashboard APIs
│   ├── chat/                   # Socket.IO presence, 1:1 & multi-party group handshakes & messaging
│   ├── mail/                   # Encrypted Quantum Mail routes, drafts, archive & trash
│   ├── files/                  # Encrypted File Wallet upload, rename & download
│   ├── keys/                   # Key rotation & X3DH pre-key bundle endpoints
│   ├── audit/                  # Audit trail & security telemetry endpoints
│   ├── templates/index.html    # Single-page responsive workspace shell
│   └── static/
│       ├── css/                # Dual-theme design system (obsidian.css, quantum_flow.css, style.css)
│       ├── js/                 # Modular client app, WebCrypto/PQC E2EE engine & repository adapters
│       └── dist/               # Production minified/obfuscated JS bundles & SRI manifest
├── deploy/nginx.conf           # Production HTTPS TLS 1.3 reverse proxy config
├── docs/reports/               # Architecture PDF reports & generator scripts
├── scripts/
│   ├── build_prod_assets.mjs   # Terser + Obfuscator + SRI manifest builder
│   └── create_shortcuts.py     # Windows Desktop & Start Menu shortcut creator
├── tests/                      # 73 unit, integration, crypto attack, phishing & group E2EE tests
├── BUILD_EXE.bat               # Frontend build + PyInstaller QUANT.exe + Windows shortcut script
├── INSTALL_DEPENDENCIES.bat    # Windows Python dependency installer
├── START_SERVER.bat            # Windows HTTPS TLS 1.3 server launcher
├── security_audit_test.py      # Live HTTPS penetration & header verification script
├── quant.spec                  # PyInstaller Windows build specification
├── requirements.txt            # Pinned production Python dependencies
├── requirements-dev.txt        # Pinned testing & security audit dependencies
├── package.json                # Node build & npm audit scripts
├── Dockerfile                  # Hardened non-root production container
├── docker-compose.prod.yml     # Nginx + QUANT App + Redis production stack
├── DEPLOYMENT_GUIDE.md         # Server deployment & incident runbook
├── SECURITY.md                 # Security policy & cryptographic guarantees
└── CHANGELOG.md                # Version history
```

---

## 9. Additional Documentation

- **[`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md)** — Production TLS, reverse proxy, secret rotation & incident response runbook
- **[`SECURITY.md`](SECURITY.md)** — Vulnerability reporting, threat model & cryptographic guarantees
- **[`CHANGELOG.md`](CHANGELOG.md)** — Detailed feature & release history
- **[`docs/reports/`](docs/reports/)** — Complete PQC technical guides & architecture PDFs
