# Production Deployment, Key Migration & Incident Response Guide

## 1. Reference Production Stack (Nginx + Gunicorn/WSGI + Redis TLS + PostgreSQL)

1. **Reverse Proxy (Nginx / Caddy with TLS 1.3):**
   - Terminate TLS 1.3 at Nginx, pass `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and WebSocket `Upgrade`/`Connection` headers for `/socket.io/`.
   - Set `TRUSTED_PROXY_COUNT=1` in QUANT `.env` so `ProxyFix` resolves real client IPs for rate limiting (`limits`).
2. **Redis TLS + PostgreSQL:**
   - Provision Redis with TLS (`rediss://...`) and ACL password (`REDIS_URL` in `.env`) for multi-worker rate limiting, WebSocket tickets, replay bitmaps, and Socket.IO pub/sub queues.
   - Set `DATABASE_URL=postgresql+psycopg://...` with encrypted volume storage.
3. **Container Run Hardening:**
   ```bash
   docker build -t quant-pqc:2.1.0 .
   docker run -d \
     --read-only \
     --tmpfs /tmp:noexec,nosuid,size=64m \
     --cap-drop=ALL \
     --security-opt=no-new-privileges \
     -p 5000:5000 \
     -e FLASK_ENV=production \
     -e SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
     -e QUANT_KMS_MASTER_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
     -e REDIS_URL="rediss://quant:pass@redis.internal:6379/0" \
     -e ALLOWED_ORIGINS="https://quant.example.com" \
     -e TRUSTED_PROXY_COUNT=1 \
     -v quant_instance:/app/instance \
     quant-pqc:2.1.0
   ```

## 2. Key Migration & Zero-Downtime Rotation Plan

1. **Schema Migration:** On boot, `create_app()` runs `_auto_migrate_sqlite()` / `db.create_all()` safely creating `user_key_versions`, `persisted_chat_sessions`, `replay_window_states`, and new columns without touching existing data.
2. **Legacy Account Custody Upgrade:** Pre-v2 users running `ENC:v2:kms:` automatically re-wrap their identity keys into `ENC:v2:dual:` upon their next verified `/auth/login`.
3. **Ongoing Rotation:** Calling `POST /api/keys/rotate` snapshots the retired keypair into `user_key_versions` (`is_active=False`), wraps the new keypair under `ENC:v2:dual:`, increments `active_key_version`, and keeps historical `hybrid-mail-v2` and `hybrid-file-v2` decryption working (with lazy re-wrapping on vault downloads).

## 3. Pre-Deployment Security Checklist & Pen-Test Plan

- [ ] `FLASK_ENV=production`, `FLASK_DEBUG=false`, `SECURITY_POLICY=STRICT_PQC`, `ALLOW_LEGACY_DEMO=false`.
- [ ] `ALLOW_PYTHON_ASCON_FALLBACK=false` (native C `ascon` verified present).
- [ ] `SESSION_COOKIE_SAMESITE=Strict`, `SESSION_COOKIE_SECURE=true`, `SESSION_COOKIE_HTTPONLY=true`.
- [ ] `ALLOWED_ORIGINS` matches production HTTPS domain; verify Socket.IO rejects cross-origin `Origin` headers.
- [ ] Run full CI pipeline: `pytest tests -v`, `bandit -r app -lll -iii`, `semgrep`, `CodeQL`, `pip-audit`, `gitleaks`, and `trivy`.
- [ ] Verify `/api/audit/verify` returns `chain_intact: true` and schedule daily archival of `/api/audit/merkle` to external WORM storage.
- **Penetration Test Scope:** Auth brute-force/lockout, CSRF (`POST /auth/logout` vs `GET` rejection), CSWSH (`Origin` + `ws_ticket` replay), vault IDOR & `.html`/`.svg` upload rejection, replay window non-poisoning under tampered frames, middle-row audit tampering detection, and key-rotation backward decryption.

## 4. Incident Response Runbook

1. **Detect:** Alert on `verify_audit_chain() == False`, Merkle root drift, repeated `403`/`429` bursts, or DLL SHA-256 mismatch from `/api/crypto/attestation`.
2. **Contain:** Preserve SQLite/PostgreSQL snapshot & `/api/audit/logs`; rotate compromised users' keys (`POST /api/keys/rotate`) or rotate `SECRET_KEY` + `QUANT_KMS_MASTER_KEY` globally.
3. **Recover:** Validate CI SBOM (`quant-sbom.cdx.json`) and container Trivy digest, deploy clean image, verify `/api/audit/verify` passes.
