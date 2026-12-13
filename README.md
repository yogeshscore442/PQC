<div align="center">

# QUANT — Quantum-Safe Chat, Mail & File Vault

**Private messaging, encrypted email, and a secure file vault built to stay safe even against future Quantum Computers.**

![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)
![NIST PQC](https://img.shields.io/badge/NIST_PQC-ML--KEM--1024_%7C_ML--DSA--87_%7C_SLH--DSA-0EA5E9?style=for-the-badge)
![Tests](https://img.shields.io/badge/Automated_Tests-44%2F44_Passing-10B981?style=for-the-badge)
![Bandit](https://img.shields.io/badge/Bandit_SAST-0_Issues-10B981?style=for-the-badge)
![CVEs](https://img.shields.io/badge/Known_CVEs-0-10B981?style=for-the-badge)

</div>

---

## Why Does QUANT Exist? (Explained Simply)

Imagine sending a private letter through the mail:
* **Normal apps today** lock that letter with math that regular computers cannot break — *but* powerful **Quantum Computers** being built over the next decade will be able to crack those old locks in minutes. Attackers can even **record your encrypted chats today and unlock them years later** ("Harvest Now, Decrypt Later").
* **QUANT locks every message, email, and file inside TWO independent safes stacked together**:
  1. A **proven classical lock** (`X25519` & `P-384`), **plus**
  2. A **Next-Generation Post-Quantum lock** approved by the U.S. National Institute of Standards & Technology (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA`).

Even if someone breaks one lock, the second lock still protects your data.

---

## Visual Architecture & Data Flow

### 1. How Your Message & File Travel Safely (End-to-End Flow)

```mermaid
flowchart LR
    U["You (Browser App + WebCrypto + ML-KEM-1024)"]
    G["Security Gate (WAF Firewall + Rate Limit + MFA Check)"]
    C["Two-Safe Encryption Engine (Classical + Quantum Locks)"]
    V["Encrypted Storage (No Plaintext Ever Saved)"]
    P["Verified Recipient (Only They Hold Keys)"]

    U -->|"1. HTTPS + CSRF + One-Time Ticket"| G
    G -->|"2. Clean Request Verified"| C
    C -->|"3. Locked with Dual Cipher + Signed"| V
    V -->|"4. Delivered & Unwrapped"| P

    style U fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    style G fill:#451a03,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    style C fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5
    style V fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    style P fill:#0c4a6e,stroke:#0ea5e9,stroke-width:2px,color:#f0f9ff
```

---

### 2. What Happens When a Hacker or Malware Tries to Break In?

```mermaid
flowchart TD
    A["Incoming Request or File Upload"] --> WAF{"Entry Gate Scanner (WAF)"}

    WAF -->|"SQL Injection / Script / Path Probe / sqlmap"| B1["Instant 403 Block at Door"]
    WAF -->|"Disguised .exe / Script / ZIP Malware"| B2["Magic-Byte Malware Scanner Rejects Before Saving"]
    WAF -->|"Too Many Bad Attempts"| B3["Auto-Quarantine Attacker IP"]

    WAF -->|"Clean Request"| AUTH{"Identity & Replay Check"}
    AUTH -->|"Wrong Password / Missing 2FA Code"| B4["Locked Out + Timing Protection"]
    AUTH -->|"Old Replayed or Tampered Packet"| B5["Sliding Replay Bitmap & Tag Reject Packet"]

    AUTH -->|"Verified User"| OK["Allowed Safely + Recorded in Tamper-Proof Audit Log"]

    style A fill:#1e293b,stroke:#94a3b8,stroke-width:2px,color:#f8fafc
    style WAF fill:#451a03,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    style AUTH fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#eef2ff
    style B1 fill:#7f1d1d,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style B2 fill:#7f1d1d,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style B3 fill:#7f1d1d,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    style B4 fill:#7c2d12,stroke:#f97316,stroke-width:2px,color:#ffedd5
    style B5 fill:#7c2d12,stroke:#f97316,stroke-width:2px,color:#ffedd5
    style OK fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5
```

---

### 3. How Two People Start a Quantum-Protected Chat

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Alice (Sender)
    participant Shield as QUANT Server & Security Gate
    actor Bob as Bob (Receiver)

    Alice->>Shield: Login (Argon2id + Optional 2FA Code) + Get One-Time Ticket
    Alice->>Shield: Request Chat Handshake with Bob (Hybrid Level 5)
    Shield-->>Bob: Signed Handshake Request + Ephemeral Keys
    Bob->>Shield: Accept Handshake (Signs Transcript with ML-DSA-87 + ECDSA-P384)
    Shield-->>Alice: Shared Secret Locked via X25519 + P-384 + ML-KEM-1024
    Alice->>Bob: Every Message Gets Its Own Unique Key (Auto-Refreshes Every 10 Messages)
```

---

## Core Features at a Glance

| Feature | What It Does (Plain English) | How It Stays Protected |
| :--- | :--- | :--- |
| **1-to-1 Private Chat** | Real-time messaging with auto-refreshing encryption keys | `X25519 + P-384 + ML-KEM-1024` handshake, per-message keys, double-ratchet every 10 messages |
| **Group Channels** | Multi-user encrypted rooms managed by a room admin | Membership ACLs, per-group AES-256-GCM keys, ciphertext-only live broadcasts |
| **Quantum Email** | Confidential inbox/sent mail with encrypted subjects | Fresh random 256-bit key per email wrapped for both sender & receiver (`ChaCha20 + AES-GCM`) |
| **Encrypted File Vault** | Safe document storage with zero plaintext left on disk | Magic-byte malware scan, strict file-type allowlist, UUID filenames, sandboxed in-memory download |
| **Account & Key Security** | Strong login, 2FA OTP, and safe key rotation | `Argon2id` + pepper passwords, `PyOTP` 2FA, non-breaking versioned key rotation archive |
| **Live Attack Lab & Benchmarks** | Visual simulator showing real attacks failing live | Live Replay, Tamper, MITM, Wrong-Key tests + speed charts across NIST Levels 1, 3, and 5 |
| **Tamper-Proof Audit Trail** | Tracks every login, block, and key change | Each log row is chained to the previous row (`SHA3-256`) + HMAC signed + Merkle root export |

---

## Project Layout

```text
PreFinal_PQC-main/
├── app/
│   ├── __init__.py          # App factory, ProxyFix, nonce CSP headers, security gate
│   ├── config.py            # Environment settings & native liboqs DLL hash check
│   ├── models.py            # Encrypted user keys, version history, mail, chat, audit DB
│   ├── security.py          # Password checks, key vault custody, rate limits, IDS, audit chain
│   ├── state_store.py       # Persistent replay bitmap, WS tickets, Redis/SQLite session store
│   ├── waf.py               # Entry-gate WAF firewall & magic-byte malware scanner
│   ├── crypto/              # ML-KEM, ML-DSA, SLH-DSA, X25519, P-384, Dual-AEAD, Ascon, Shamir, ZKP
│   ├── auth/                # Register, constant-time login, TOTP MFA, POST logout, WS tickets
│   ├── api/                 # Chat history, soft-delete/unsend, attack lab, benchmarks, groups
│   ├── chat/                # Authenticated Socket.IO handshakes & PQ double-ratchet
│   ├── mail/                # Hybrid-wrapped Dual-AEAD encrypted mail
│   ├── files/               # Safe file vault upload & sandboxed streaming download
│   ├── keys/                # Key rotation, E2EE prekey bundles, Shamir backup, ZKP check
│   ├── audit/               # Audit logs, chain verification, Merkle anchor, Threat Radar
│   ├── templates/           # Web dashboard HTML (strict nonce CSP, zero inline handlers)
│   └── static/              # Stylesheets & self-hosted JS (incl. bundled @noble/post-quantum)
├── deploy/nginx.conf        # HTTPS TLS 1.3 reverse proxy config for public launch
├── docs/reports/            # Technical architecture PDFs & poster generation scripts
├── tests/                   # Unit, integration, attack-blocking, and Hypothesis fuzz tests
├── Dockerfile               # Hardened non-root multi-stage container (liboqs 0.16.0)
├── docker-compose.prod.yml  # Production 3-container stack (Nginx + App + Redis)
├── run.py / wsgi.py         # Local & production entrypoints
├── requirements.txt         # Pinned production Python dependencies
├── DEPLOYMENT_GUIDE.md      # Production setup, key migration & incident runbook
├── SECURITY.md              # Vulnerability disclosure & cryptographic guarantees
└── CHANGELOG.md             # Release notes
```

---

## Quick Start (Run on Your Computer in 2 Minutes)

### Option A: Windows One-Click Batch Scripts
1. Double-click `INSTALL_DEPENDENCIES.bat` (installs pinned packages cleanly).
2. Double-click `START_SERVER.bat`.
3. Open your browser to **`http://127.0.0.1:5000`**.

### Option B: PowerShell / Terminal
```powershell
python -m pip install -r requirements.txt
$env:FLASK_ENV = "development"
$env:FLASK_DEBUG = "false"
python run.py
```

### Option C: Public Server Launch (HTTPS + Docker)
1. Copy `.env.example` to `.env` and fill in random `SECRET_KEY`, `QUANT_KMS_MASTER_KEY`, `REDIS_PASSWORD`, `ALLOWED_ORIGINS`, and `TRUSTED_HOSTS`.
2. Update your domain name and SSL cert paths in `deploy/nginx.conf`.
3. Launch the hardened container stack:
```bash
docker compose -f docker-compose.prod.yml up -d --build
```
See [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md) for the complete server firewall, Cloudflare, key-rotation, and incident response checklist.

---

## Technical Security Summary & Honest Scope

<details>
<summary><strong>Click to view Cryptographic Bit-Security & Verification Metrics</strong></summary>

| Layer | Algorithms Used | Classical Strength | Quantum Strength |
| :--- | :--- | :--- | :--- |
| **Key Exchange** | `X25519 + ECDH P-384 + ML-KEM-1024` | 256-bit | **256-bit** (NIST Category 5) |
| **Signatures** | `ML-DSA-87 + ECDSA P-384 + SLH-DSA` | 256-bit | **256-bit** (Lattice + Hash backup) |
| **File & Mail Encryption** | `ChaCha20-Poly1305` inside `AES-256-GCM` | 256-bit | **128-bit** (Grover resistant) |
| **Passwords & Locks** | `Argon2id + HMAC-SHA3-512` pepper + `PyOTP` MFA | Memory-hard >= 128-bit | Resistant to GPU & Quantum speedups |
| **Browser Hybrid E2EE** | `@noble/post-quantum` (`ML-KEM-1024`/`ML-DSA-87`) + WebCrypto `P-384` | 256-bit | **256-bit** KEM/Sig |

**Local Verification Results:**
* `python -m pytest tests -v` → **44 / 44 tests passed** (unit, integration, WAF/malware blocking, MFA, replay, key rotation, IDS quarantine, and Hypothesis fuzzing).
* `bandit -r app -f txt` → **0 High / 0 Medium / 0 Low** issues across **7,115 lines of Python**.
* `pip-audit -r requirements.txt` → **No known vulnerabilities found** (0 CVEs).

**Honest Boundaries:**
* **Default vs. Browser-Only E2EE:** Default chat handshakes use server-mediated unlocked session keys (`_UNLOCKED_USER_KEYS`) in short-TTL volatile RAM unless browser-side `QuantE2EE` (`app/static/js/e2ee_client.js`) is explicitly used end-to-end.
* **Infrastructure Controls:** Public hosting still requires HTTPS termination (`deploy/nginx.conf`), a secrets manager / protected `.env`, DDoS edge protection (such as Cloudflare), and keeping OS/host dependencies patched.

</details>
