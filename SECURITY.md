# Security Policy — QUANT PQC Platform

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `2.1.x` | Supported | Full PQC hardening, strict `ENC:v2:dual:`, versioned rotation archive, SocketIO tickets + origin check, nonce CSP |
| `< 2.1.0` | End of Life | Superseded prototype builds — upgrade to `2.1.0` immediately |

## Security Guarantees

- **Strict Dual Key Custody (`ENC:v2:dual:`):** User private keys are encrypted at rest with both KMS KEK (`SECRET_KEY` / `QUANT_KMS_MASTER_KEY`) and user-password Argon2id KEK. Key rotation preserves old versions in `user_key_versions`.
- **Browser Hybrid E2EE:** `app/static/js/e2ee_client.js` embeds `@noble/post-quantum` (`ML-KEM-1024`, `ML-DSA-87`) alongside WebCrypto `ECDH/ECDSA P-384` + `AES-256-GCM` inside IndexedDB.
- **Anti-Replay & Audit Continuity:** 1024-bit sliding replay windows persist in Redis/SQLite and update only after signature + AEAD verification succeed. `AuditLog` chains enforce `log.prev_hash == prev` and `HMAC-SHA3-512` row signatures.
- **Zero-Inline, Zero-CDN CSP:** Production responses enforce `script-src 'self' 'nonce-<random>'`, `SameSite=Strict` cookies, single-use WS tickets, and `ProxyFix`.

## Vulnerability Disclosure

Report security issues privately (never in public GitHub issues) with affected routes/symbols and reproduction steps. Target SLAs: 48h acknowledgment, 5 business days triage, 14 days patch for Critical/High issues.
