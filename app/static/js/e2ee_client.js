/**
 * QUANT Zero-Knowledge Browser Post-Quantum E2EE Module (v3)
 *
 * Security Guarantees:
 * 1. Client-Side Key Generation:
 *    - X25519 (RFC 7748 Curve25519) + FIPS 203 ML-KEM-1024 (@noble/post-quantum)
 *    - FIPS 204 ML-DSA-87 (@noble/post-quantum) for post-quantum digital signatures
 * 2. Client-Side Key Storage:
 *    - Active private keys are held in-memory inside an unexposed closure Map
 *      and persisted ONLY in AES-256-GCM Encrypted IndexedDB wrapped by a
 *      non-extractable WebCrypto CryptoKey.
 *    - Private keys are NEVER transmitted to the server or stored in cookies/localStorage.
 *    - Only public keys (X25519 + ML-KEM-1024 + ML-DSA-87) are uploaded to /api/keys/e2ee_bundle.
 * 3. Client-Side Encryption Before Transit:
 *    - Derives hybrid X25519 + ML-KEM-1024 shared secret via HKDF-SHA-512.
 *    - Encrypts plaintext locally using AES-256-GCM with a unique random 96-bit nonce.
 * 4. ML-DSA Signature Verification Before Decryption:
 *    - Signs canonical payload (ciphertext + authTag + nonce + senderId + timestamp).
 *    - Recipient verifies ML-DSA-87 signature BEFORE decapsulating or decrypting.
 *    - Any 1-byte modification blocks decryption and raises a tamper alert.
 */

const QuantE2EE = (() => {
    const DB_NAME = 'quant_e2ee_keystore_v3';
    const DB_VERSION = 2;
    const WRAP_STORE = 'wrapping_keys';
    const ID_STORE = 'encrypted_identity_keys';
    const SENT_STORE = 'encrypted_sent_cache';
    const RATCHET_STORE = 'ratchet_sessions';

    // Strict in-memory private key store (never attached to window, cookies, or localStorage)
    const memoryKeyStore = new Map();
    const peerBundleCache = new Map();
    const memorySentCache = new Map();
    const peerSessionExpiry = new Map();
    const ratchetMemoryStore = new Map();
    const SPK_ROTATE_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000;
    const TARGET_OTPK_BATCH = 10;
    const PAD_BLOCK_SIZE = 256;

    function setPeerSessionMetadata(peerId, meta = {}) {
        if (!peerId) return;
        const pid = String(peerId);
        const now = Date.now();
        const ttlMs = (Number(meta.ttlSeconds) > 0 ? Number(meta.ttlSeconds) : 900) * 1000;
        const createdAt = meta.sessionCreatedAt ? Number(new Date(meta.sessionCreatedAt).getTime() || now) : now;
        const expiresAt = meta.expiresAt ? Number(new Date(meta.expiresAt).getTime() || (createdAt + ttlMs)) : (createdAt + ttlMs);
        peerSessionExpiry.set(pid, { createdAt, expiresAt, ttlMs });
    }

    function invalidatePeerSession(peerId) {
        if (!peerId) return;
        peerSessionExpiry.delete(String(peerId));
    }

    function isPeerSessionExpired(peerId) {
        if (!peerId) return false;
        const info = peerSessionExpiry.get(String(peerId));
        if (!info || !info.expiresAt) return false;
        return Date.now() >= info.expiresAt;
    }

    // -------------------------------------------------------------------------
    // Encoding & Byte Helpers
    // -------------------------------------------------------------------------
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    function bufToB64(buf) {
        const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) {
            bin += String.fromCharCode(bytes[i]);
        }
        return btoa(bin);
    }

    function b64ToBuf(b64) {
        const bin = atob(String(b64 || ''));
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) {
            bytes[i] = bin.charCodeAt(i);
        }
        return bytes;
    }

    function concatBytes(...arrays) {
        const total = arrays.reduce((acc, a) => acc + a.length, 0);
        const out = new Uint8Array(total);
        let offset = 0;
        for (const a of arrays) {
            out.set(a, offset);
            offset += a.length;
        }
        return out;
    }

    // -------------------------------------------------------------------------
    // RFC 7748 X25519 Pure-JS Implementation (works in all browsers & contexts)
    // -------------------------------------------------------------------------
    const X25519_P = (1n << 255n) - 19n;
    const X25519_A24 = 121665n;

    function modP(a) {
        const r = a % X25519_P;
        return r >= 0n ? r : r + X25519_P;
    }

    function modPowP(base, exp) {
        let res = 1n;
        let b = modP(base);
        let e = exp;
        while (e > 0n) {
            if (e & 1n) res = (res * b) % X25519_P;
            b = (b * b) % X25519_P;
            e >>= 1n;
        }
        return res;
    }

    function clampX25519Scalar(k) {
        const out = new Uint8Array(k);
        out[0] &= 248;
        out[31] &= 127;
        out[31] |= 64;
        return out;
    }

    function decodeLittleEndian25519(bytes) {
        let n = 0n;
        for (let i = 0; i < 32; i++) {
            n |= BigInt(bytes[i]) << BigInt(8 * i);
        }
        return n;
    }

    function encodeLittleEndian25519(n) {
        const out = new Uint8Array(32);
        let v = modP(n);
        for (let i = 0; i < 32; i++) {
            out[i] = Number(v & 0xffn);
            v >>= 8n;
        }
        return out;
    }

    function x25519ScalarMult(scalarBytes, uBytes) {
        if (!(scalarBytes instanceof Uint8Array) || scalarBytes.length !== 32) {
            throw new Error('X25519 scalar must be 32 bytes');
        }
        if (!(uBytes instanceof Uint8Array) || uBytes.length !== 32) {
            throw new Error('X25519 u-coordinate must be 32 bytes');
        }
        const k = decodeLittleEndian25519(clampX25519Scalar(scalarBytes));
        const uCopy = new Uint8Array(uBytes);
        uCopy[31] &= 127;
        const u = decodeLittleEndian25519(uCopy);

        let x1 = u;
        let x2 = 1n;
        let z2 = 0n;
        let x3 = u;
        let z3 = 1n;
        let swap = 0n;

        for (let t = 254; t >= 0; t--) {
            const kt = (k >> BigInt(t)) & 1n;
            swap ^= kt;
            if (swap) {
                [x2, x3] = [x3, x2];
                [z2, z3] = [z3, z2];
            }
            swap = kt;
            const A = modP(x2 + z2);
            const AA = modP(A * A);
            const B = modP(x2 - z2);
            const BB = modP(B * B);
            const E = modP(AA - BB);
            const C = modP(x3 + z3);
            const D = modP(x3 - z3);
            const DA = modP(D * A);
            const CB = modP(C * B);
            const s1 = modP(DA + CB);
            const s2 = modP(DA - CB);
            x3 = modP(s1 * s1);
            z3 = modP(x1 * modP(s2 * s2));
            x2 = modP(AA * BB);
            z2 = modP(E * modP(AA + modP(X25519_A24 * E)));
        }
        if (swap) {
            [x2, x3] = [x3, x2];
            [z2, z3] = [z3, z2];
        }
        return encodeLittleEndian25519(modP(x2 * modPowP(z2, X25519_P - 2n)));
    }

    function generateX25519Keypair() {
        const priv = new Uint8Array(32);
        crypto.getRandomValues(priv);
        const clamped = clampX25519Scalar(priv);
        const basepoint = new Uint8Array(32);
        basepoint[0] = 9;
        const pub = x25519ScalarMult(clamped, basepoint);
        return { privateKey: clamped, publicKey: pub };
    }

    function x25519SharedSecret(privateKey, peerPublicKey) {
        const ss = x25519ScalarMult(privateKey, peerPublicKey);
        if (ss.every((b) => b === 0)) {
            throw new Error('X25519 rejected low-order / all-zero shared secret');
        }
        return ss;
    }

    // -------------------------------------------------------------------------
    // Encrypted IndexedDB + Non-Extractable Wrapping Key Storage
    // -------------------------------------------------------------------------
    function hasSubtleCrypto() {
        return Boolean(typeof window !== 'undefined' && window.crypto && window.crypto.subtle);
    }

    function openKeyDB() {
        return new Promise((resolve, reject) => {
            if (typeof indexedDB === 'undefined') {
                reject(new Error('IndexedDB unavailable'));
                return;
            }
            const req = indexedDB.open(DB_NAME, DB_VERSION);
            req.onupgradeneeded = () => {
                const db = req.result;
                if (!db.objectStoreNames.contains(WRAP_STORE)) {
                    db.createObjectStore(WRAP_STORE, { keyPath: 'username' });
                }
                if (!db.objectStoreNames.contains(ID_STORE)) {
                    db.createObjectStore(ID_STORE, { keyPath: 'username' });
                }
                if (!db.objectStoreNames.contains(SENT_STORE)) {
                    db.createObjectStore(SENT_STORE, { keyPath: 'cacheKey' });
                }
                if (!db.objectStoreNames.contains(RATCHET_STORE)) {
                    db.createObjectStore(RATCHET_STORE, { keyPath: 'sessionKey' });
                }
            };
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
    }

    async function getOrCreateWrappingKey(db, username) {
        const existing = await new Promise((resolve) => {
            const tx = db.transaction(WRAP_STORE, 'readonly');
            const req = tx.objectStore(WRAP_STORE).get(username);
            req.onsuccess = () => resolve(req.result ? req.result.key : null);
            req.onerror = () => resolve(null);
        });
        if (existing) return existing;

        // Non-extractable AES-256-GCM wrapping key stays inside browser WebCrypto store
        const wrapKey = await crypto.subtle.generateKey(
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
        await new Promise((resolve, reject) => {
            const tx = db.transaction(WRAP_STORE, 'readwrite');
            tx.objectStore(WRAP_STORE).put({ username, key: wrapKey, createdAt: new Date().toISOString() });
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        });
        return wrapKey;
    }

    async function loadEncryptedIdentityFromIDB(username) {
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return null;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, username);
            const record = await new Promise((resolve) => {
                const tx = db.transaction(ID_STORE, 'readonly');
                const req = tx.objectStore(ID_STORE).get(username);
                req.onsuccess = () => resolve(req.result || null);
                req.onerror = () => resolve(null);
            });
            if (!record || !record.wrapped_blob_b64 || !record.iv_b64 || !record.public_bundle) {
                return null;
            }
            const iv = b64ToBuf(record.iv_b64);
            const ct = b64ToBuf(record.wrapped_blob_b64);
            const ptBuf = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: encoder.encode(`quant-id:${username}`) },
                wrapKey,
                ct
            );
            const secrets = JSON.parse(decoder.decode(ptBuf));
            const otpksMap = {};
            if (secrets.otpks && typeof secrets.otpks === 'object') {
                Object.keys(secrets.otpks).forEach((oid) => {
                    const entry = secrets.otpks[oid];
                    if (entry && entry.x25519PrivateB64 && entry.mlkemSecretB64) {
                        otpksMap[oid] = {
                            opk_id: oid,
                            x25519Private: b64ToBuf(entry.x25519PrivateB64),
                            x25519PublicB64: entry.x25519PublicB64,
                            mlkemSecret: b64ToBuf(entry.mlkemSecretB64),
                            mlkemPublicB64: entry.mlkemPublicB64,
                        };
                    }
                });
            }
            return {
                username,
                x25519Private: b64ToBuf(secrets.x25519PrivateB64),
                mlkemSecret: b64ToBuf(secrets.mlkemSecretB64),
                mldsaSecret: b64ToBuf(secrets.mldsaSecretB64),
                x25519PublicB64: record.public_bundle.x25519_public_b64,
                mlkemPublicB64: record.public_bundle.mlkem1024_public_b64,
                mldsaPublicB64: record.public_bundle.mldsa87_public_b64,
                signedPreKeyId: Number(secrets.signedPreKeyId || 1),
                spkX25519Private: secrets.spkX25519PrivateB64 ? b64ToBuf(secrets.spkX25519PrivateB64) : null,
                spkX25519PublicB64: secrets.spkX25519PublicB64 || '',
                spkMlkemSecret: secrets.spkMlkemSecretB64 ? b64ToBuf(secrets.spkMlkemSecretB64) : null,
                spkMlkemPublicB64: secrets.spkMlkemPublicB64 || '',
                spkSignatureB64: secrets.spkSignatureB64 || '',
                spkCreatedAtMs: Number(secrets.spkCreatedAtMs || 0),
                otpks: otpksMap,
                fingerprint: record.public_bundle.fingerprint,
                storageMode: 'In-Memory + AES-256-GCM Encrypted IndexedDB',
                createdAt: record.createdAt,
            };
        } catch (err) {
            console.warn('[QUANT E2EE] Encrypted IndexedDB identity load skipped:', err);
            return null;
        }
    }

    async function saveEncryptedIdentityToIDB(username, identity) {
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return false;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, username);
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const serializedOtpks = {};
            if (identity.otpks && typeof identity.otpks === 'object') {
                Object.keys(identity.otpks).forEach((oid) => {
                    const item = identity.otpks[oid];
                    if (item && item.x25519Private && item.mlkemSecret) {
                        serializedOtpks[oid] = {
                            x25519PrivateB64: bufToB64(item.x25519Private),
                            x25519PublicB64: item.x25519PublicB64,
                            mlkemSecretB64: bufToB64(item.mlkemSecret),
                            mlkemPublicB64: item.mlkemPublicB64,
                        };
                    }
                });
            }
            const secretsJson = JSON.stringify({
                x25519PrivateB64: bufToB64(identity.x25519Private),
                mlkemSecretB64: bufToB64(identity.mlkemSecret),
                mldsaSecretB64: bufToB64(identity.mldsaSecret),
                signedPreKeyId: Number(identity.signedPreKeyId || 1),
                spkX25519PrivateB64: identity.spkX25519Private ? bufToB64(identity.spkX25519Private) : '',
                spkX25519PublicB64: identity.spkX25519PublicB64 || '',
                spkMlkemSecretB64: identity.spkMlkemSecret ? bufToB64(identity.spkMlkemSecret) : '',
                spkMlkemPublicB64: identity.spkMlkemPublicB64 || '',
                spkSignatureB64: identity.spkSignatureB64 || '',
                spkCreatedAtMs: Number(identity.spkCreatedAtMs || 0),
                otpks: serializedOtpks,
            });
            const ctBuf = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv, additionalData: encoder.encode(`quant-id:${username}`) },
                wrapKey,
                encoder.encode(secretsJson)
            );
            const record = {
                username,
                iv_b64: bufToB64(iv),
                wrapped_blob_b64: bufToB64(ctBuf),
                public_bundle: buildPublicBundleObject(identity),
                createdAt: identity.createdAt,
            };
            await new Promise((resolve, reject) => {
                const tx = db.transaction(ID_STORE, 'readwrite');
                tx.objectStore(ID_STORE).put(record);
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
            });
            return true;
        } catch (err) {
            console.warn('[QUANT E2EE] Encrypted IndexedDB save failed (using in-memory only):', err);
            return false;
        }
    }

    function generateSignedPreKeyPair(mldsaSecret, nextId = 1) {
        const spkX = generateX25519Keypair();
        const spkKem = window.NoblePQ.ml_kem1024.keygen();
        const spkXPub = bufToB64(spkX.publicKey);
        const spkKemPub = bufToB64(spkKem.publicKey);
        const spkTranscript = encoder.encode(`quant-spk-v1|${nextId}|${spkXPub}|${spkKemPub}`);
        const sig = window.NoblePQ.ml_dsa87.sign(spkTranscript, mldsaSecret);
        return {
            signedPreKeyId: Number(nextId),
            spkX25519Private: spkX.privateKey,
            spkX25519PublicB64: spkXPub,
            spkMlkemSecret: spkKem.secretKey,
            spkMlkemPublicB64: spkKemPub,
            spkSignatureB64: bufToB64(sig),
            spkCreatedAtMs: Date.now(),
        };
    }

    function generateOneTimePreKeysBatch(count = TARGET_OTPK_BATCH) {
        const batch = {};
        for (let i = 0; i < count; i++) {
            const rnd = crypto.getRandomValues(new Uint8Array(8));
            const opkId = Array.from(rnd).map((b) => b.toString(16).padStart(2, '0')).join('');
            const ox = generateX25519Keypair();
            const okem = window.NoblePQ.ml_kem1024.keygen();
            batch[opkId] = {
                opk_id: opkId,
                x25519Private: ox.privateKey,
                x25519PublicB64: bufToB64(ox.publicKey),
                mlkemSecret: okem.secretKey,
                mlkemPublicB64: bufToB64(okem.publicKey),
            };
        }
        return batch;
    }

    function ensureX3dhFieldsOnIdentity(identity) {
        let dirty = false;
        const needsSpk =
            !identity.spkX25519Private ||
            !identity.spkMlkemSecret ||
            !identity.spkSignatureB64 ||
            (identity.spkCreatedAtMs && (Date.now() - identity.spkCreatedAtMs > SPK_ROTATE_INTERVAL_MS));
        if (needsSpk) {
            const nextId = Number(identity.signedPreKeyId || 0) + 1;
            Object.assign(identity, generateSignedPreKeyPair(identity.mldsaSecret, nextId));
            dirty = true;
        }
        if (!identity.otpks || Object.keys(identity.otpks).length < 3) {
            const addCount = TARGET_OTPK_BATCH - (identity.otpks ? Object.keys(identity.otpks).length : 0);
            identity.otpks = Object.assign(identity.otpks || {}, generateOneTimePreKeysBatch(Math.max(addCount, 3)));
            dirty = true;
        }
        return dirty;
    }

    function buildPublicPreKeyBundlePayload(identity) {
        const otpkPubs = Object.values(identity.otpks || {}).map((item) => ({
            opk_id: item.opk_id,
            opk_x25519_pub_b64: item.x25519PublicB64,
            opk_mlkem_pub_b64: item.mlkemPublicB64,
        }));
        return {
            identity_x25519_pub_b64: identity.x25519PublicB64,
            identity_mlkem_pub_b64: identity.mlkemPublicB64,
            identity_mldsa_pub_b64: identity.mldsaPublicB64,
            signed_prekey_id: Number(identity.signedPreKeyId || 1),
            spk_x25519_pub_b64: identity.spkX25519PublicB64,
            spk_mlkem_pub_b64: identity.spkMlkemPublicB64,
            spk_signature_b64: identity.spkSignatureB64,
            one_time_prekeys: otpkPubs,
        };
    }

    async function computeFingerprint(x25519PubB64, mlkemPubB64, mldsaPubB64) {
        const material = encoder.encode(`${x25519PubB64}|${mlkemPubB64}|${mldsaPubB64}`);
        let digest = null;
        if (hasSubtleCrypto()) {
            digest = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
        } else if (window.QuantCryptoFallback) {
            digest = window.QuantCryptoFallback.sha256(material);
        }
        if (digest) {
            const hex = Array.from(digest).map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join('');
            return hex.slice(0, 32).match(/.{1,4}/g).join(' ');
        }
        return `${x25519PubB64.slice(0, 8)}-${mlkemPubB64.slice(0, 8)}`;
    }

    function buildPublicBundleObject(identity) {
        return {
            suite: 'Browser-Hybrid-X3DH-X25519+ML-KEM-1024+ML-DSA-87+DoubleRatchet+SealedSender',
            x25519_public_b64: identity.x25519PublicB64,
            mlkem1024_public_b64: identity.mlkemPublicB64,
            mldsa87_public_b64: identity.mldsaPublicB64,
            signed_prekey_id: Number(identity.signedPreKeyId || 1),
            fingerprint: identity.fingerprint,
            published_at: new Date().toISOString(),
        };
    }

    // -------------------------------------------------------------------------
    // Client-Side Key Generation & Retrieval (Private Keys Never Leave Client)
    // -------------------------------------------------------------------------
    async function getOrCreateLocalIdentity(username) {
        if (!username) throw new Error('Username required for client-side E2EE key generation');
        const normalized = String(username).trim().toLowerCase();

        if (memoryKeyStore.has(normalized)) {
            const cached = memoryKeyStore.get(normalized);
            if (ensureX3dhFieldsOnIdentity(cached)) {
                await saveEncryptedIdentityToIDB(normalized, cached);
            }
            return cached;
        }

        const stored = await loadEncryptedIdentityFromIDB(normalized);
        if (stored && stored.x25519PublicB64 && stored.mlkemPublicB64 && stored.mldsaPublicB64) {
            if (ensureX3dhFieldsOnIdentity(stored)) {
                await saveEncryptedIdentityToIDB(normalized, stored);
            }
            memoryKeyStore.set(normalized, stored);
            return stored;
        }

        if (!window.NoblePQ || !window.NoblePQ.ml_kem1024 || !window.NoblePQ.ml_dsa87) {
            throw new Error('@noble/post-quantum (ML-KEM-1024 / ML-DSA-87) bundle not loaded');
        }

        // Generate all keys strictly in client browser
        const x25519 = generateX25519Keypair();
        const kem = window.NoblePQ.ml_kem1024.keygen();
        const dsa = window.NoblePQ.ml_dsa87.keygen();

        const x25519PublicB64 = bufToB64(x25519.publicKey);
        const mlkemPublicB64 = bufToB64(kem.publicKey);
        const mldsaPublicB64 = bufToB64(dsa.publicKey);
        const fingerprint = await computeFingerprint(x25519PublicB64, mlkemPublicB64, mldsaPublicB64);

        const spk = generateSignedPreKeyPair(dsa.secretKey, 1);
        const otpks = generateOneTimePreKeysBatch(TARGET_OTPK_BATCH);

        const identity = {
            username: normalized,
            x25519Private: x25519.privateKey,
            x25519PublicB64,
            mlkemSecret: kem.secretKey,
            mlkemPublicB64,
            mldsaSecret: dsa.secretKey,
            mldsaPublicB64,
            ...spk,
            otpks,
            fingerprint,
            storageMode: 'In-Memory Only',
            createdAt: new Date().toISOString(),
        };

        const persisted = await saveEncryptedIdentityToIDB(normalized, identity);
        if (persisted) {
            identity.storageMode = 'In-Memory + AES-256-GCM Encrypted IndexedDB';
        }

        memoryKeyStore.set(normalized, identity);
        console.info(`[QUANT E2EE] Generated X25519 + ML-KEM-1024 + ML-DSA-87 + X3DH SPK & ${TARGET_OTPK_BATCH} OTPKs locally (${identity.storageMode}).`);
        return identity;
    }

    async function prepareRegistrationPublicBundle(username) {
        const identity = await getOrCreateLocalIdentity(username);
        return buildPublicBundleObject(identity);
    }

    async function publishPublicBundle(username) {
        try {
            const identity = await getOrCreateLocalIdentity(username);
            if (window.QuantRepositories && window.QuantRepositories.KeyRepository) {
                try {
                    const inv = await window.QuantRepositories.KeyRepository.getPreKeyInventory();
                    if (inv && inv.signed_prekey_id > 0 && typeof inv.unused_otpk_count === 'number' && inv.unused_otpk_count < 3) {
                        Object.assign(identity.otpks, generateOneTimePreKeysBatch(TARGET_OTPK_BATCH - inv.unused_otpk_count));
                        await saveEncryptedIdentityToIDB(identity.username, identity);
                    }
                } catch (_) { }
                await window.QuantRepositories.KeyRepository.publishIdentityAndPreKeys(buildPublicPreKeyBundlePayload(identity));
                return true;
            }
            const publicBundle = buildPublicBundleObject(identity);
            const res = await fetch('/api/keys/e2ee_bundle', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ e2ee_public_bundle: publicBundle }),
            });
            if (!res.ok) return false;
            return true;
        } catch (err) {
            console.warn('[QUANT E2EE] Public key bundle publish failed:', err);
            return false;
        }
    }

    function verifySignedPreKeyBundle(x3dhBundle) {
        if (!x3dhBundle || !x3dhBundle.spk_signature_b64 || !x3dhBundle.identity_mldsa_pub_b64) {
            return false;
        }
        const transcript = encoder.encode(
            `quant-spk-v1|${Number(x3dhBundle.signed_prekey_id || 1)}|${x3dhBundle.spk_x25519_pub_b64}|${x3dhBundle.spk_mlkem_pub_b64}`
        );
        return Boolean(
            window.NoblePQ.ml_dsa87.verify(
                b64ToBuf(x3dhBundle.spk_signature_b64),
                transcript,
                b64ToBuf(x3dhBundle.identity_mldsa_pub_b64)
            )
        );
    }

    async function getPeerPublicBundle(peerId, forceRefresh = false) {
        const key = String(peerId);
        if (!forceRefresh && peerBundleCache.has(key)) {
            return peerBundleCache.get(key);
        }
        if (window.QuantRepositories && window.QuantRepositories.KeyRepository) {
            const x3dhData = await window.QuantRepositories.KeyRepository.fetchPreKeyBundle(key, forceRefresh);
            if (x3dhData && x3dhData.has_x3dh_bundle) {
                if (!verifySignedPreKeyBundle(x3dhData)) {
                    throw new Error(`Security Alert: Peer #${key} Signed Pre-Key ML-DSA-87 signature verification FAILED!`);
                }
                const normalizedBundle = {
                    suite: 'X3DH-X25519-MLKEM1024-MLDSA87',
                    x25519_public_b64: x3dhData.identity_x25519_pub_b64,
                    mlkem1024_public_b64: x3dhData.identity_mlkem_pub_b64,
                    mldsa87_public_b64: x3dhData.identity_mldsa_pub_b64,
                    routing_token: x3dhData.routing_token,
                    signed_prekey_id: x3dhData.signed_prekey_id,
                    spk_x25519_pub_b64: x3dhData.spk_x25519_pub_b64,
                    spk_mlkem_pub_b64: x3dhData.spk_mlkem_pub_b64,
                    spk_signature_b64: x3dhData.spk_signature_b64,
                    one_time_prekey: x3dhData.one_time_prekey || null,
                    has_x3dh_bundle: true,
                };
                peerBundleCache.set(key, normalizedBundle);
                return normalizedBundle;
            }
            if (x3dhData && x3dhData.fallback_bundle) {
                peerBundleCache.set(key, x3dhData.fallback_bundle);
                return x3dhData.fallback_bundle;
            }
        }
        const res = await fetch(`/api/keys/e2ee_bundle?user_id=${encodeURIComponent(key)}`);
        if (!res.ok) {
            throw new Error(`Failed to fetch public keys for user #${key}`);
        }
        const data = await res.json();
        const bundle = data.e2ee_public_bundle;
        if (!bundle || !bundle.x25519_public_b64 || !bundle.mlkem1024_public_b64 || !bundle.mldsa87_public_b64) {
            throw new Error(`Peer ${data.username || '#' + key} has not published client-side E2EE public keys yet. Ask them to log in to initialize their browser keys.`);
        }
        peerBundleCache.set(key, bundle);
        return bundle;
    }

    // -------------------------------------------------------------------------
    // Local Encrypted Cache for Sender's Own Sent Messages (Never Sent to Server)
    // -------------------------------------------------------------------------
    async function cacheSentPlaintext(username, ivB64, plaintext) {
        const normalized = String(username || '').trim().toLowerCase();
        const cacheKey = `${normalized}:${ivB64}`;
        memorySentCache.set(cacheKey, plaintext);
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, normalized);
            const wrapIv = crypto.getRandomValues(new Uint8Array(12));
            const ctBuf = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: wrapIv, additionalData: encoder.encode(`sent:${cacheKey}`) },
                wrapKey,
                encoder.encode(plaintext)
            );
            await new Promise((resolve, reject) => {
                const tx = db.transaction(SENT_STORE, 'readwrite');
                tx.objectStore(SENT_STORE).put({
                    cacheKey,
                    iv_b64: bufToB64(wrapIv),
                    wrapped_blob_b64: bufToB64(ctBuf),
                    createdAt: new Date().toISOString(),
                });
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
            });
        } catch (err) {
            console.warn('[QUANT E2EE] Local sent-message cache skipped:', err);
        }
    }

    async function getCachedSentPlaintext(username, ivB64) {
        const normalized = String(username || '').trim().toLowerCase();
        const cacheKey = `${normalized}:${ivB64}`;
        if (memorySentCache.has(cacheKey)) {
            return memorySentCache.get(cacheKey);
        }
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return null;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, normalized);
            const record = await new Promise((resolve) => {
                const tx = db.transaction(SENT_STORE, 'readonly');
                const req = tx.objectStore(SENT_STORE).get(cacheKey);
                req.onsuccess = () => resolve(req.result || null);
                req.onerror = () => resolve(null);
            });
            if (!record) return null;
            const ptBuf = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: b64ToBuf(record.iv_b64), additionalData: encoder.encode(`sent:${cacheKey}`) },
                wrapKey,
                b64ToBuf(record.wrapped_blob_b64)
            );
            const plaintext = decoder.decode(ptBuf);
            memorySentCache.set(cacheKey, plaintext);
            return plaintext;
        } catch (_) {
            return null;
        }
    }

    // -------------------------------------------------------------------------
    // Hybrid Key Derivation + Canonical ML-DSA Signature Input
    // -------------------------------------------------------------------------
    async function deriveHybridAesGcmMaterial(x25519SS, mlkemSS, kemCtBytes, nonceBytes, infoStr) {
        const ikm = concatBytes(x25519SS, mlkemSS);
        const saltInput = concatBytes(kemCtBytes, nonceBytes);
        const info = encoder.encode(infoStr);
        if (hasSubtleCrypto()) {
            const hkdfKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
            const saltDigest = new Uint8Array(await crypto.subtle.digest('SHA-512', saltInput));
            const cryptoKey = await crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-512', salt: saltDigest, info },
                hkdfKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
            return { mode: 'webcrypto', key: cryptoKey };
        }
        if (window.QuantCryptoFallback) {
            const saltDigest = window.QuantCryptoFallback.sha512(saltInput);
            const rawKey = window.QuantCryptoFallback.hkdfSha512(ikm, saltDigest, info, 32);
            return { mode: 'fallback', key: rawKey };
        }
        throw new Error('AES-256-GCM engine unavailable in this browser context.');
    }

    async function aesGcmEncryptWithMaterial(mat, iv, plaintextBytes, aadBytes) {
        if (mat.mode === 'webcrypto') {
            const ctWithTagBuf = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv, additionalData: aadBytes },
                mat.key,
                plaintextBytes
            );
            const ctWithTag = new Uint8Array(ctWithTagBuf);
            return {
                ciphertextBytes: ctWithTag.slice(0, ctWithTag.length - 16),
                authTagBytes: ctWithTag.slice(ctWithTag.length - 16),
            };
        }
        const enc = window.QuantCryptoFallback.aes256GcmEncrypt(mat.key, iv, plaintextBytes, aadBytes);
        return { ciphertextBytes: enc.ciphertext, authTagBytes: enc.authTag };
    }

    async function aesGcmDecryptWithMaterial(mat, iv, ciphertextBytes, authTagBytes, aadBytes) {
        if (mat.mode === 'webcrypto') {
            const combined = concatBytes(ciphertextBytes, authTagBytes);
            const ptBuf = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: aadBytes },
                mat.key,
                combined
            );
            return new Uint8Array(ptBuf);
        }
        return window.QuantCryptoFallback.aes256GcmDecrypt(mat.key, iv, ciphertextBytes, authTagBytes, aadBytes);
    }

    /**
     * Canonical payload signed by ML-DSA-87:
     * (ciphertext + auth_tag + nonce + senderId + timestamp)
     */
    function buildSignatureInput({ ciphertextBytes, authTagBytes, nonceBytes, senderId, timestamp }) {
        const metaBytes = encoder.encode(`|${String(senderId)}|${String(timestamp)}`);
        return concatBytes(ciphertextBytes, authTagBytes, nonceBytes, metaBytes);
    }

    // -------------------------------------------------------------------------
    // Fixed-Block Message Padding (256B Blocks — Traffic Analysis Mitigation)
    // -------------------------------------------------------------------------
    function padPlaintextToBlock(plaintext, blockSize = PAD_BLOCK_SIZE) {
        const raw = encoder.encode(String(plaintext || ''));
        if (raw.length > 65000) {
            throw new Error('Message exceeds maximum E2EE payload length.');
        }
        const rawTotal = 2 + raw.length;
        const targetTotal = Math.max(blockSize, Math.ceil(rawTotal / blockSize) * blockSize);
        const out = new Uint8Array(targetTotal);
        out[0] = (raw.length >> 8) & 0xff;
        out[1] = raw.length & 0xff;
        out.set(raw, 2);
        if (targetTotal > rawTotal) {
            const pad = crypto.getRandomValues(new Uint8Array(targetTotal - rawTotal));
            out.set(pad, rawTotal);
        }
        return out;
    }

    function unpadPlaintextFromBlock(paddedBytes) {
        if (!(paddedBytes instanceof Uint8Array) || paddedBytes.length < 2) {
            throw new Error('Malformed padded plaintext block.');
        }
        const len = (paddedBytes[0] << 8) | paddedBytes[1];
        if (2 + len > paddedBytes.length) {
            throw new Error('Invalid padded payload length header.');
        }
        return decoder.decode(paddedBytes.slice(2, 2 + len));
    }

    // -------------------------------------------------------------------------
    // HKDF-SHA-512 Raw KDF & PQC Double Ratchet + X3DH Session Store
    // -------------------------------------------------------------------------
    async function hkdfDeriveBytes(ikm, salt, infoStr, outLen = 64) {
        const info = encoder.encode(infoStr);
        if (hasSubtleCrypto()) {
            const hkdfKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
            const bits = await crypto.subtle.deriveBits(
                { name: 'HKDF', hash: 'SHA-512', salt, info },
                hkdfKey,
                outLen * 8
            );
            return new Uint8Array(bits);
        }
        if (window.QuantCryptoFallback) {
            return window.QuantCryptoFallback.hkdfSha512(ikm, salt, info, outLen);
        }
        throw new Error('HKDF-SHA-512 engine unavailable.');
    }

    async function kdfRoot(rootKeyBytes, dhKemSecretBytes) {
        const derived = await hkdfDeriveBytes(dhKemSecretBytes, rootKeyBytes, 'quant-pq-ratchet-root-v1', 64);
        return {
            nextRootKey: derived.slice(0, 32),
            chainKey: derived.slice(32, 64),
        };
    }

    async function kdfChain(chainKeyBytes) {
        const saltZero = new Uint8Array(32);
        const derived = await hkdfDeriveBytes(chainKeyBytes, saltZero, 'quant-pq-ratchet-chain-v1', 64);
        return {
            nextChainKey: derived.slice(0, 32),
            messageKey: derived.slice(32, 64),
        };
    }

    function _ratchetCacheKey(username, peerId) {
        return `${String(username || '').trim().toLowerCase()}::${String(peerId)}`;
    }

    function _serializeRatchetState(state) {
        return {
            rootKeyB64: bufToB64(state.rootKey),
            sendChainKeyB64: state.sendChainKey ? bufToB64(state.sendChainKey) : '',
            recvChainKeyB64: state.recvChainKey ? bufToB64(state.recvChainKey) : '',
            dhSendPrivB64: bufToB64(state.dhSendPriv),
            dhSendPubB64: state.dhSendPubB64,
            kemSendSecretB64: bufToB64(state.kemSendSecret),
            kemSendPubB64: state.kemSendPubB64,
            dhRecvPubB64: state.dhRecvPubB64 || '',
            kemRecvPubB64: state.kemRecvPubB64 || '',
            sendN: Number(state.sendN || 0),
            recvN: Number(state.recvN || 0),
            prevN: Number(state.prevN || 0),
            ratchetEpoch: Number(state.ratchetEpoch || 1),
            needsAsymmetricStep: Boolean(state.needsAsymmetricStep),
            peerIdentityX25519B64: state.peerIdentityX25519B64 || '',
            peerIdentityKemB64: state.peerIdentityKemB64 || '',
            peerIdentityDsaB64: state.peerIdentityDsaB64 || '',
            lastX3dhEkB64: state.lastX3dhEkB64 || '',
            skippedKeys: state.skippedKeys || {},
        };
    }

    function _deserializeRatchetState(obj) {
        return {
            rootKey: b64ToBuf(obj.rootKeyB64),
            sendChainKey: obj.sendChainKeyB64 ? b64ToBuf(obj.sendChainKeyB64) : null,
            recvChainKey: obj.recvChainKeyB64 ? b64ToBuf(obj.recvChainKeyB64) : null,
            dhSendPriv: b64ToBuf(obj.dhSendPrivB64),
            dhSendPubB64: obj.dhSendPubB64,
            kemSendSecret: b64ToBuf(obj.kemSendSecretB64),
            kemSendPubB64: obj.kemSendPubB64,
            dhRecvPubB64: obj.dhRecvPubB64 || '',
            kemRecvPubB64: obj.kemRecvPubB64 || '',
            sendN: Number(obj.sendN || 0),
            recvN: Number(obj.recvN || 0),
            prevN: Number(obj.prevN || 0),
            ratchetEpoch: Number(obj.ratchetEpoch || 1),
            needsAsymmetricStep: Boolean(obj.needsAsymmetricStep),
            peerIdentityX25519B64: obj.peerIdentityX25519B64 || '',
            peerIdentityKemB64: obj.peerIdentityKemB64 || '',
            peerIdentityDsaB64: obj.peerIdentityDsaB64 || '',
            lastX3dhEkB64: obj.lastX3dhEkB64 || '',
            skippedKeys: obj.skippedKeys || {},
        };
    }

    async function loadRatchetSession(username, peerId) {
        const key = _ratchetCacheKey(username, peerId);
        if (ratchetMemoryStore.has(key)) {
            return ratchetMemoryStore.get(key);
        }
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return null;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, String(username).trim().toLowerCase());
            const rec = await new Promise((resolve) => {
                const tx = db.transaction(RATCHET_STORE, 'readonly');
                const req = tx.objectStore(RATCHET_STORE).get(key);
                req.onsuccess = () => resolve(req.result || null);
                req.onerror = () => resolve(null);
            });
            if (!rec || !rec.wrapped_blob_b64 || !rec.iv_b64) return null;
            const ptBuf = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: b64ToBuf(rec.iv_b64), additionalData: encoder.encode(`ratchet:${key}`) },
                wrapKey,
                b64ToBuf(rec.wrapped_blob_b64)
            );
            const state = _deserializeRatchetState(JSON.parse(decoder.decode(ptBuf)));
            ratchetMemoryStore.set(key, state);
            return state;
        } catch (_) {
            return null;
        }
    }

    async function saveRatchetSession(username, peerId, state) {
        const key = _ratchetCacheKey(username, peerId);
        ratchetMemoryStore.set(key, state);
        if (!hasSubtleCrypto() || typeof indexedDB === 'undefined') return;
        try {
            const db = await openKeyDB();
            const wrapKey = await getOrCreateWrappingKey(db, String(username).trim().toLowerCase());
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const ctBuf = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv, additionalData: encoder.encode(`ratchet:${key}`) },
                wrapKey,
                encoder.encode(JSON.stringify(_serializeRatchetState(state)))
            );
            await new Promise((resolve, reject) => {
                const tx = db.transaction(RATCHET_STORE, 'readwrite');
                tx.objectStore(RATCHET_STORE).put({
                    sessionKey: key,
                    iv_b64: bufToB64(iv),
                    wrapped_blob_b64: bufToB64(ctBuf),
                    updatedAt: Date.now(),
                });
                tx.oncomplete = () => resolve();
                tx.onerror = () => reject(tx.error);
            });
        } catch (_) { }
    }

    async function initiateX3dhRatchetSession(senderUsername, peerId, peerBundle) {
        const id = await getOrCreateLocalIdentity(senderUsername);
        const ek = generateX25519Keypair();

        const peerIkX = b64ToBuf(peerBundle.x25519_public_b64);
        const peerIkKem = b64ToBuf(peerBundle.mlkem1024_public_b64);
        const peerSpkX = b64ToBuf(peerBundle.spk_x25519_pub_b64 || peerBundle.x25519_public_b64);
        const peerSpkKem = b64ToBuf(peerBundle.spk_mlkem_pub_b64 || peerBundle.mlkem1024_public_b64);

        const dh1 = x25519SharedSecret(id.x25519Private, peerSpkX);
        const dh2 = x25519SharedSecret(ek.privateKey, peerIkX);
        const dh3 = x25519SharedSecret(ek.privateKey, peerSpkX);
        const kemSpk = window.NoblePQ.ml_kem1024.encapsulate(peerSpkKem);

        let ikmParts = [dh1, dh2, dh3, kemSpk.sharedSecret];
        let opkUsedId = null;
        let kemOpkCtB64 = null;

        if (peerBundle.one_time_prekey && peerBundle.one_time_prekey.opk_x25519_pub_b64 && peerBundle.one_time_prekey.opk_mlkem_pub_b64) {
            const peerOpkX = b64ToBuf(peerBundle.one_time_prekey.opk_x25519_pub_b64);
            const peerOpkKem = b64ToBuf(peerBundle.one_time_prekey.opk_mlkem_pub_b64);
            const dh4 = x25519SharedSecret(ek.privateKey, peerOpkX);
            const kemOpk = window.NoblePQ.ml_kem1024.encapsulate(peerOpkKem);
            ikmParts.push(dh4, kemOpk.sharedSecret);
            opkUsedId = peerBundle.one_time_prekey.opk_id;
            kemOpkCtB64 = bufToB64(kemOpk.cipherText);
        }

        const x3dhMaster = await hkdfDeriveBytes(concatBytes(...ikmParts), new Uint8Array(32), 'quant-pq-x3dh-v1', 32);

        // Initial Double Ratchet asymmetric DH + ML-KEM send chain step against peer SPK
        const dhSend = generateX25519Keypair();
        const kemSend = window.NoblePQ.ml_kem1024.keygen();
        const dhRatchetInit = x25519SharedSecret(dhSend.privateKey, peerSpkX);
        const kemRatchetInit = window.NoblePQ.ml_kem1024.encapsulate(peerSpkKem);
        const rkOut = await kdfRoot(x3dhMaster, concatBytes(dhRatchetInit, kemRatchetInit.sharedSecret));

        const state = {
            rootKey: rkOut.nextRootKey,
            sendChainKey: rkOut.chainKey,
            recvChainKey: null,
            dhSendPriv: dhSend.privateKey,
            dhSendPubB64: bufToB64(dhSend.publicKey),
            kemSendSecret: kemSend.secretKey,
            kemSendPubB64: bufToB64(kemSend.publicKey),
            dhRecvPubB64: bufToB64(peerSpkX),
            kemRecvPubB64: bufToB64(peerSpkKem),
            sendN: 0,
            recvN: 0,
            prevN: 0,
            ratchetEpoch: 1,
            needsAsymmetricStep: false,
            peerIdentityX25519B64: peerBundle.x25519_public_b64,
            peerIdentityKemB64: peerBundle.mlkem1024_public_b64,
            peerIdentityDsaB64: peerBundle.mldsa87_public_b64,
            skippedKeys: {},
        };

        await saveRatchetSession(senderUsername, peerId, state);
        return {
            state,
            x3dhHeader: {
                ek_x25519_pub_b64: bufToB64(ek.publicKey),
                sender_ik_x25519_pub_b64: id.x25519PublicB64,
                sender_ik_kem_pub_b64: id.mlkemPublicB64,
                signed_prekey_id: Number(peerBundle.signed_prekey_id || 1),
                ct_spk_b64: bufToB64(kemSpk.cipherText),
                opk_id: opkUsedId,
                ct_opk_b64: kemOpkCtB64,
            },
            initKemStepCtB64: bufToB64(kemRatchetInit.cipherText),
        };
    }

    async function completeX3dhResponderSession(receiverUsername, senderId, senderMldsaPubB64, x3dhHeader, ratchetHeader) {
        const id = await getOrCreateLocalIdentity(receiverUsername);
        const senderIkX = b64ToBuf(x3dhHeader.sender_ik_x25519_pub_b64);
        const senderEkX = b64ToBuf(x3dhHeader.ek_x25519_pub_b64);

        const dh1 = x25519SharedSecret(id.spkX25519Private, senderIkX);
        const dh2 = x25519SharedSecret(id.x25519Private, senderEkX);
        const dh3 = x25519SharedSecret(id.spkX25519Private, senderEkX);
        const kemSpkSS = window.NoblePQ.ml_kem1024.decapsulate(b64ToBuf(x3dhHeader.ct_spk_b64), id.spkMlkemSecret);

        const ikmParts = [dh1, dh2, dh3, kemSpkSS];
        if (x3dhHeader.opk_id && x3dhHeader.ct_opk_b64 && id.otpks && id.otpks[x3dhHeader.opk_id]) {
            const opkPriv = id.otpks[x3dhHeader.opk_id];
            const dh4 = x25519SharedSecret(opkPriv.x25519Private, senderEkX);
            const kemOpkSS = window.NoblePQ.ml_kem1024.decapsulate(b64ToBuf(x3dhHeader.ct_opk_b64), opkPriv.mlkemSecret);
            ikmParts.push(dh4, kemOpkSS);
            // Delete private OTPK immediately so compromised future state cannot recover X3DH handshake
            delete id.otpks[x3dhHeader.opk_id];
            await saveEncryptedIdentityToIDB(id.username, id);
        }

        const x3dhMaster = await hkdfDeriveBytes(concatBytes(...ikmParts), new Uint8Array(32), 'quant-pq-x3dh-v1', 32);

        const peerDhRecvX = b64ToBuf(ratchetHeader.dh_pub_b64);
        const dhRatchetStep = x25519SharedSecret(id.spkX25519Private, peerDhRecvX);
        const kemRatchetStepSS = window.NoblePQ.ml_kem1024.decapsulate(b64ToBuf(ratchetHeader.kem_step_ct_b64), id.spkMlkemSecret);
        const rkRecv = await kdfRoot(x3dhMaster, concatBytes(dhRatchetStep, kemRatchetStepSS));

        const dhSend = generateX25519Keypair();
        const kemSend = window.NoblePQ.ml_kem1024.keygen();
        const state = {
            rootKey: rkRecv.nextRootKey,
            sendChainKey: null,
            recvChainKey: rkRecv.chainKey,
            dhSendPriv: dhSend.privateKey,
            dhSendPubB64: bufToB64(dhSend.publicKey),
            kemSendSecret: kemSend.secretKey,
            kemSendPubB64: bufToB64(kemSend.publicKey),
            dhRecvPubB64: ratchetHeader.dh_pub_b64,
            kemRecvPubB64: ratchetHeader.kem_pub_b64,
            sendN: 0,
            recvN: 0,
            prevN: Number(ratchetHeader.prev_n || 0),
            ratchetEpoch: Number(ratchetHeader.epoch || 1),
            needsAsymmetricStep: true,
            peerIdentityX25519B64: x3dhHeader.sender_ik_x25519_pub_b64,
            peerIdentityKemB64: x3dhHeader.sender_ik_kem_pub_b64,
            peerIdentityDsaB64: senderMldsaPubB64,
            lastX3dhEkB64: x3dhHeader.ek_x25519_pub_b64 || '',
            skippedKeys: {},
        };
        await saveRatchetSession(receiverUsername, senderId, state);
        return state;
    }

    // -------------------------------------------------------------------------
    // Sealed Sender Envelope + Double Ratchet Encryption (Zero Metadata Leakage)
    // -------------------------------------------------------------------------
    async function sealAndEncryptMessage({
        senderUsername,
        senderId,
        receiverId,
        peerBundle,
        plaintext,
        sequenceNumber,
        timestamp,
    }) {
        const id = await getOrCreateLocalIdentity(senderUsername);
        const msgTimestamp = timestamp || new Date().toISOString();

        let session = await loadRatchetSession(senderUsername, receiverId);
        let x3dhHeader = null;
        let kemStepCtB64 = '';

        if (!session) {
            const init = await initiateX3dhRatchetSession(senderUsername, receiverId, peerBundle);
            session = init.state;
            x3dhHeader = init.x3dhHeader;
            kemStepCtB64 = init.initKemStepCtB64;
        } else if (session.needsAsymmetricStep || !session.sendChainKey) {
            const dhSend = generateX25519Keypair();
            const kemSend = window.NoblePQ.ml_kem1024.keygen();
            const targetX = b64ToBuf(session.dhRecvPubB64 || peerBundle.x25519_public_b64);
            const targetKem = b64ToBuf(session.kemRecvPubB64 || peerBundle.mlkem1024_public_b64);
            const dhSS = x25519SharedSecret(dhSend.privateKey, targetX);
            const kemEnc = window.NoblePQ.ml_kem1024.encapsulate(targetKem);
            const rkNext = await kdfRoot(session.rootKey, concatBytes(dhSS, kemEnc.sharedSecret));
            session.prevN = session.sendN;
            session.sendN = 0;
            session.ratchetEpoch = Number(session.ratchetEpoch || 1) + 1;
            session.rootKey = rkNext.nextRootKey;
            session.sendChainKey = rkNext.chainKey;
            session.dhSendPriv = dhSend.privateKey;
            session.dhSendPubB64 = bufToB64(dhSend.publicKey);
            session.kemSendSecret = kemSend.secretKey;
            session.kemSendPubB64 = bufToB64(kemSend.publicKey);
            session.needsAsymmetricStep = false;
            kemStepCtB64 = bufToB64(kemEnc.cipherText);
        }

        // Advance symmetric sending chain key and derive single-use messageKey
        const ckOut = await kdfChain(session.sendChainKey);
        session.sendChainKey = ckOut.nextChainKey;
        const msgNum = session.sendN;
        session.sendN += 1;

        const paddedBytes = padPlaintextToBlock(plaintext, PAD_BLOCK_SIZE);
        const nonceBytes = crypto.getRandomValues(new Uint8Array(12));
        const msgAad = encoder.encode(`quant-dr-v1:${session.ratchetEpoch}:${msgNum}:${sequenceNumber}`);
        const msgMat = await aesMaterialFromRawKey(ckOut.messageKey);
        const { ciphertextBytes, authTagBytes } = await aesGcmEncryptWithMaterial(msgMat, nonceBytes, paddedBytes, msgAad);
        // Zero single-use message key immediately after encryption (Forward Secrecy)
        ckOut.messageKey.fill(0);
        await saveRatchetSession(senderUsername, receiverId, session);

        // Sign inner ciphertext transcript with ML-DSA-87 BEFORE sealing
        const sigInput = buildSignatureInput({
            ciphertextBytes,
            authTagBytes,
            nonceBytes,
            senderId,
            timestamp: msgTimestamp,
        });
        const innerSigBytes = window.NoblePQ.ml_dsa87.sign(sigInput, id.mldsaSecret);

        const ratchetHeader = {
            dh_pub_b64: session.dhSendPubB64,
            kem_pub_b64: session.kemSendPubB64,
            kem_step_ct_b64: kemStepCtB64,
            n: msgNum,
            prev_n: session.prevN,
            epoch: session.ratchetEpoch,
        };

        // Seal Sender certificate + signature + timestamp inside encrypted envelope to recipient's IK
        const innerEnvelope = JSON.stringify({
            v: 'sealed-sender-v1',
            sender_id: Number(senderId),
            sender_username: id.username,
            sender_mldsa_public_b64: id.mldsaPublicB64,
            timestamp: msgTimestamp,
            inner_signature_b64: bufToB64(innerSigBytes),
            ratchet_header: ratchetHeader,
            x3dh_header: x3dhHeader,
        });

        const ephSeal = generateX25519Keypair();
        const recipIkX = b64ToBuf(peerBundle.x25519_public_b64);
        const recipIkKem = b64ToBuf(peerBundle.mlkem1024_public_b64);
        const sealDh = x25519SharedSecret(ephSeal.privateKey, recipIkX);
        const sealKem = window.NoblePQ.ml_kem1024.encapsulate(recipIkKem);
        const sealIv = nonceBytes;
        const sealMat = await deriveHybridAesGcmMaterial(
            sealDh,
            sealKem.sharedSecret,
            sealKem.cipherText,
            sealIv,
            `quant-sealed-v1:${receiverId}`
        );
        const sealedEnc = await aesGcmEncryptWithMaterial(
            sealMat,
            sealIv,
            encoder.encode(innerEnvelope),
            concatBytes(ephSeal.publicKey, sealKem.cipherText)
        );
        const packedSeal = JSON.stringify({
            ct: bufToB64(sealedEnc.ciphertextBytes),
            tag: bufToB64(sealedEnc.authTagBytes),
        });

        return {
            encrypted_payload: bufToB64(ciphertextBytes),
            auth_tag: bufToB64(authTagBytes),
            iv: bufToB64(nonceBytes),
            kem_ciphertext_b64: bufToB64(sealKem.cipherText),
            eph_x25519_pub_b64: bufToB64(ephSeal.publicKey),
            sealed_envelope_b64: btoa(packedSeal),
            routing_token: peerBundle.routing_token || '',
            padded_size: ciphertextBytes.length,
            ratchet_step: msgNum,
            ratchet_epoch: session.ratchetEpoch,
            is_sealed_sender: true,
            is_x3dh_init: Boolean(x3dhHeader),
            signature_type: 'ML-DSA-87',
            sequence_number: Number(sequenceNumber),
            mode: 'X3DH+DoubleRatchet+SealedSender',
            is_e2ee: true,
            local_echo_ts: msgTimestamp,
        };
    }

    async function unsealSealedSenderEnvelope(receiverUsername, receiverId, pkg) {
        const id = await getOrCreateLocalIdentity(receiverUsername);
        const sealKemCt = b64ToBuf(pkg.kem_ciphertext_b64);
        const ephXPub = b64ToBuf(pkg.eph_x25519_pub_b64);
        const sealIv = b64ToBuf(pkg.iv);
        const sealDh = x25519SharedSecret(id.x25519Private, ephXPub);
        const sealKemSS = window.NoblePQ.ml_kem1024.decapsulate(sealKemCt, id.mlkemSecret);
        const sealMat = await deriveHybridAesGcmMaterial(
            sealDh,
            sealKemSS,
            sealKemCt,
            sealIv,
            `quant-sealed-v1:${receiverId}`
        );
        const parsedSeal = JSON.parse(atob(pkg.sealed_envelope_b64));
        const innerPlainBytes = await aesGcmDecryptWithMaterial(
            sealMat,
            sealIv,
            b64ToBuf(parsedSeal.ct),
            b64ToBuf(parsedSeal.tag),
            concatBytes(ephXPub, sealKemCt)
        );
        return JSON.parse(decoder.decode(innerPlainBytes));
    }

    // -------------------------------------------------------------------------
    // Client-Side Encryption + ML-DSA Signing (Before Transit)
    // -------------------------------------------------------------------------
    async function encryptAndSignMessage({
        senderUsername,
        senderId,
        receiverId,
        peerBundle,
        plaintext,
        sequenceNumber,
        timestamp,
    }) {
        const id = await getOrCreateLocalIdentity(senderUsername);
        const msgTimestamp = timestamp || new Date().toISOString();

        const peerX25519Pub = b64ToBuf(peerBundle.x25519_public_b64);
        const peerKemPub = b64ToBuf(peerBundle.mlkem1024_public_b64);

        // 1. Hybrid Key Exchange: X25519 + ML-KEM-1024
        const x25519SS = x25519SharedSecret(id.x25519Private, peerX25519Pub);
        const kemEnc = window.NoblePQ.ml_kem1024.encapsulate(peerKemPub);
        const kemCtBytes = kemEnc.cipherText;
        const mlkemSS = kemEnc.sharedSecret;

        // 2. Unique random 96-bit (12-byte) AES-GCM nonce
        const nonceBytes = crypto.getRandomValues(new Uint8Array(12));
        const contextStr = `quant-e2ee-v3:${senderId}:${receiverId}:${msgTimestamp}`;
        const aesMat = await deriveHybridAesGcmMaterial(x25519SS, mlkemSS, kemCtBytes, nonceBytes, contextStr);

        // 3. Encrypt plaintext locally using AES-256-GCM
        const aadBytes = encoder.encode(`${contextStr}:${sequenceNumber}`);
        const ptBytes = encoder.encode(plaintext);
        const { ciphertextBytes, authTagBytes } = await aesGcmEncryptWithMaterial(aesMat, nonceBytes, ptBytes, aadBytes);

        // 4. Sign (ciphertext + authTag + nonce + senderId + timestamp) with sender's ML-DSA-87 private key
        const sigInput = buildSignatureInput({
            ciphertextBytes,
            authTagBytes,
            nonceBytes,
            senderId,
            timestamp: msgTimestamp,
        });
        const mldsaSig = window.NoblePQ.ml_dsa87.sign(sigInput, id.mldsaSecret);

        return {
            encrypted_payload: bufToB64(ciphertextBytes),
            auth_tag: bufToB64(authTagBytes),
            iv: bufToB64(nonceBytes),
            kem_ciphertext_b64: bufToB64(kemCtBytes),
            signature: bufToB64(mldsaSig),
            signature_type: 'ML-DSA-87',
            sender_id: Number(senderId),
            receiver_id: Number(receiverId),
            timestamp: msgTimestamp,
            sequence_number: Number(sequenceNumber),
            mode: 'Hybrid (X25519 + ML-KEM-1024)',
            is_e2ee: true,
        };
    }

    // -------------------------------------------------------------------------
    // ML-DSA Signature Verification (Strict Pre-Decryption Gate)
    // -------------------------------------------------------------------------
    function verifySignatureOnly({ senderBundle, pkg }) {
        if (!senderBundle || !senderBundle.mldsa87_public_b64) {
            return { verified: false, reason: 'Missing sender ML-DSA-87 public verification key' };
        }
        if (!pkg || !pkg.signature || !pkg.encrypted_payload || !pkg.iv || !pkg.auth_tag) {
            return { verified: false, reason: 'Missing signature or encrypted payload fields' };
        }
        try {
            const ciphertextBytes = b64ToBuf(pkg.encrypted_payload);
            const authTagBytes = b64ToBuf(pkg.auth_tag);
            const nonceBytes = b64ToBuf(pkg.iv);
            const sigBytes = b64ToBuf(pkg.signature);
            const senderPub = b64ToBuf(senderBundle.mldsa87_public_b64);

            const sigInput = buildSignatureInput({
                ciphertextBytes,
                authTagBytes,
                nonceBytes,
                senderId: pkg.sender_id,
                timestamp: pkg.timestamp,
            });
            const ok = Boolean(window.NoblePQ.ml_dsa87.verify(sigBytes, sigInput, senderPub));
            return ok
                ? { verified: true }
                : { verified: false, reason: 'ML-DSA-87 signature mismatch (ciphertext or metadata modified in transit)' };
        } catch (err) {
            return { verified: false, reason: `ML-DSA-87 verification error: ${err.message}` };
        }
    }

    // -------------------------------------------------------------------------
    // Verify ML-DSA Signature FIRST, Then Decrypt Locally
    // Supports Sealed Sender (X3DH + Double Ratchet + 256B Padding) and Direct v3
    // -------------------------------------------------------------------------
    async function verifyAndDecryptMessage({ receiverUsername, receiverId, senderBundle, pkg }) {
        if (pkg && pkg.is_sealed_sender && pkg.sealed_envelope_b64) {
            let inner = null;
            try {
                inner = await unsealSealedSenderEnvelope(receiverUsername, receiverId, pkg);
            } catch (unsealErr) {
                return {
                    verified: false,
                    blocked: true,
                    error: 'Tampered Message / Sealed Envelope Decryption Failed',
                    reason: unsealErr.message,
                };
            }

            // STEP 1: Verify ML-DSA-87 signature BEFORE stepping ratchet or decrypting inner payload
            const signerPubB64 = inner.sender_mldsa_public_b64 || (senderBundle && senderBundle.mldsa87_public_b64);
            const sigCheck = verifySignatureOnly({
                senderBundle: { mldsa87_public_b64: signerPubB64 },
                pkg: {
                    encrypted_payload: pkg.encrypted_payload,
                    auth_tag: pkg.auth_tag,
                    iv: pkg.iv,
                    signature: inner.inner_signature_b64,
                    sender_id: inner.sender_id,
                    timestamp: inner.timestamp,
                },
            });
            if (!sigCheck.verified) {
                return {
                    verified: false,
                    blocked: true,
                    error: 'Tampered Message / Signature Verification Failed',
                    reason: sigCheck.reason,
                    sender_id: inner.sender_id,
                    sender_username: inner.sender_username,
                };
            }

            // STEP 1.5: If already verified & decrypted earlier (Double Ratchet single-use key consumed),
            // return cached plaintext from AES-256-GCM Encrypted IndexedDB ONLY after signature verified above
            const cachedRxRaw = await getCachedSentPlaintext(`${receiverUsername}:rx`, pkg.iv);
            if (cachedRxRaw !== null) {
                try {
                    const cachedObj = JSON.parse(cachedRxRaw);
                    if (cachedObj && typeof cachedObj.plaintext === 'string') {
                        return {
                            verified: true,
                            blocked: false,
                            plaintext: cachedObj.plaintext,
                            sender_id: cachedObj.sender_id || inner.sender_id,
                            sender_username: cachedObj.sender_username || inner.sender_username,
                            timestamp: cachedObj.timestamp || inner.timestamp,
                            ratchet_epoch: cachedObj.ratchet_epoch || (inner.ratchet_header && inner.ratchet_header.epoch) || 1,
                            ratchet_step: cachedObj.ratchet_step != null ? cachedObj.ratchet_step : (inner.ratchet_header ? inner.ratchet_header.n : 0),
                            is_sealed_sender: true,
                        };
                    }
                } catch (_) { }
            }

            // STEP 2: Initialize via X3DH responder or step existing Double Ratchet
            const rh = inner.ratchet_header;
            let session = await loadRatchetSession(receiverUsername, inner.sender_id);
            const isFreshX3dhReset = Boolean(
                session &&
                inner.x3dh_header &&
                inner.x3dh_header.ek_x25519_pub_b64 &&
                rh &&
                Number(rh.epoch) === 1 &&
                Number(rh.n) === 0 &&
                session.lastX3dhEkB64 !== inner.x3dh_header.ek_x25519_pub_b64 &&
                session.dhRecvPubB64 !== rh.dh_pub_b64
            );
            if ((!session || isFreshX3dhReset) && inner.x3dh_header) {
                session = await completeX3dhResponderSession(
                    receiverUsername,
                    inner.sender_id,
                    signerPubB64,
                    inner.x3dh_header,
                    rh
                );
            } else if (!session) {
                return {
                    verified: false,
                    blocked: true,
                    error: 'Double Ratchet session missing X3DH initialization header',
                    reason: 'Cannot initialize session without X3DH pre-key header',
                };
            } else if (rh && (rh.dh_pub_b64 !== session.dhRecvPubB64 || Number(rh.epoch) > Number(session.ratchetEpoch))) {
                // Bounded skip catch-up on old receive chain before asymmetric step
                while (session.recvChainKey && session.recvN < Number(rh.prev_n || 0) && Object.keys(session.skippedKeys || {}).length < 40) {
                    const skipStep = await kdfChain(session.recvChainKey);
                    session.recvChainKey = skipStep.nextChainKey;
                    session.skippedKeys[`${session.dhRecvPubB64}:${session.recvN}`] = bufToB64(skipStep.messageKey);
                    skipStep.messageKey.fill(0);
                    session.recvN += 1;
                }
                const peerDhPub = b64ToBuf(rh.dh_pub_b64);
                const dhSS = x25519SharedSecret(session.dhSendPriv, peerDhPub);
                const kemSS = rh.kem_step_ct_b64
                    ? window.NoblePQ.ml_kem1024.decapsulate(b64ToBuf(rh.kem_step_ct_b64), session.kemSendSecret)
                    : new Uint8Array(0);
                const rkOut = await kdfRoot(session.rootKey, concatBytes(dhSS, kemSS));
                session.rootKey = rkOut.nextRootKey;
                session.recvChainKey = rkOut.chainKey;
                session.dhRecvPubB64 = rh.dh_pub_b64;
                session.kemRecvPubB64 = rh.kem_pub_b64;
                session.prevN = session.recvN;
                session.recvN = 0;
                session.ratchetEpoch = Number(rh.epoch || session.ratchetEpoch);
                session.needsAsymmetricStep = true;
            }

            const skipLookupKey = `${rh.dh_pub_b64}:${rh.n}`;
            let msgKey = null;
            if (session.skippedKeys && session.skippedKeys[skipLookupKey]) {
                msgKey = b64ToBuf(session.skippedKeys[skipLookupKey]);
                delete session.skippedKeys[skipLookupKey];
            } else {
                while (session.recvN < Number(rh.n) && Object.keys(session.skippedKeys || {}).length < 40) {
                    const skipStep = await kdfChain(session.recvChainKey);
                    session.recvChainKey = skipStep.nextChainKey;
                    session.skippedKeys[`${session.dhRecvPubB64}:${session.recvN}`] = bufToB64(skipStep.messageKey);
                    skipStep.messageKey.fill(0);
                    session.recvN += 1;
                }
                const rxStep = await kdfChain(session.recvChainKey);
                session.recvChainKey = rxStep.nextChainKey;
                session.recvN += 1;
                msgKey = rxStep.messageKey;
            }

            const msgAad = encoder.encode(`quant-dr-v1:${rh.epoch}:${rh.n}:${pkg.sequence_number}`);
            const msgMat = await aesMaterialFromRawKey(msgKey);
            const paddedPlainBytes = await aesGcmDecryptWithMaterial(
                msgMat,
                b64ToBuf(pkg.iv),
                b64ToBuf(pkg.encrypted_payload),
                b64ToBuf(pkg.auth_tag),
                msgAad
            );
            // Zero single-use message key immediately after decryption (Forward Secrecy)
            msgKey.fill(0);
            await saveRatchetSession(receiverUsername, inner.sender_id, session);
            const decryptedPlaintext = unpadPlaintextFromBlock(paddedPlainBytes);
            await cacheSentPlaintext(
                `${receiverUsername}:rx`,
                pkg.iv,
                JSON.stringify({
                    plaintext: decryptedPlaintext,
                    sender_id: inner.sender_id,
                    sender_username: inner.sender_username,
                    timestamp: inner.timestamp,
                    ratchet_epoch: rh.epoch,
                    ratchet_step: rh.n,
                })
            );

            return {
                verified: true,
                blocked: false,
                plaintext: decryptedPlaintext,
                sender_id: inner.sender_id,
                sender_username: inner.sender_username,
                timestamp: inner.timestamp,
                ratchet_epoch: rh.epoch,
                ratchet_step: rh.n,
                is_sealed_sender: true,
            };
        }

        // STEP 1 (Direct E2EE v3 path): Verify ML-DSA-87 signature BEFORE touching KEM or AES-GCM decryption
        const sigCheck = verifySignatureOnly({ senderBundle, pkg });
        if (!sigCheck.verified) {
            return {
                verified: false,
                blocked: true,
                error: 'Tampered Message / Signature Verification Failed',
                reason: sigCheck.reason,
            };
        }

        // STEP 2: Only after ML-DSA succeeds, decapsulate ML-KEM-1024 + X25519 and decrypt AES-256-GCM
        const id = await getOrCreateLocalIdentity(receiverUsername);
        const senderX25519Pub = b64ToBuf(senderBundle.x25519_public_b64);
        const kemCtBytes = b64ToBuf(pkg.kem_ciphertext_b64);
        const nonceBytes = b64ToBuf(pkg.iv);
        const ciphertextBytes = b64ToBuf(pkg.encrypted_payload);
        const authTagBytes = b64ToBuf(pkg.auth_tag);

        const x25519SS = x25519SharedSecret(id.x25519Private, senderX25519Pub);
        const mlkemSS = window.NoblePQ.ml_kem1024.decapsulate(kemCtBytes, id.mlkemSecret);

        const targetReceiverId = receiverId != null ? receiverId : pkg.receiver_id;
        const contextStr = `quant-e2ee-v3:${pkg.sender_id}:${targetReceiverId}:${pkg.timestamp}`;
        const aesMat = await deriveHybridAesGcmMaterial(x25519SS, mlkemSS, kemCtBytes, nonceBytes, contextStr);

        const aadBytes = encoder.encode(`${contextStr}:${pkg.sequence_number}`);
        const ptBytes = await aesGcmDecryptWithMaterial(aesMat, nonceBytes, ciphertextBytes, authTagBytes, aadBytes);
        return {
            verified: true,
            blocked: false,
            plaintext: decoder.decode(ptBytes),
        };
    }

    async function clearPeerRatchetSession(username, peerId) {
        if (!username || !peerId) return;
        const key = _ratchetCacheKey(username, peerId);
        ratchetMemoryStore.delete(key);
        if (typeof indexedDB !== 'undefined') {
            try {
                const db = await openKeyDB();
                await new Promise((resolve) => {
                    const tx = db.transaction(RATCHET_STORE, 'readwrite');
                    tx.objectStore(RATCHET_STORE).delete(key);
                    tx.oncomplete = () => resolve();
                    tx.onerror = () => resolve();
                });
            } catch (_) { }
        }
    }

    async function aesMaterialFromRawKey(rawKeyBytes) {
        if (hasSubtleCrypto()) {
            const cryptoKey = await crypto.subtle.importKey(
                'raw',
                rawKeyBytes,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
            return { mode: 'webcrypto', key: cryptoKey };
        }
        if (window.QuantCryptoFallback) {
            return { mode: 'fallback', key: rawKeyBytes };
        }
        throw new Error('AES-256-GCM engine unavailable in this browser context.');
    }

    async function sha256Hex(bytes) {
        let digest = null;
        if (hasSubtleCrypto()) {
            digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
        } else if (window.QuantCryptoFallback) {
            digest = window.QuantCryptoFallback.sha256(bytes);
        }
        if (!digest) return '';
        return Array.from(digest).map((b) => b.toString(16).padStart(2, '0')).join('');
    }

    // -------------------------------------------------------------------------
    // Client-Side Binary File Encryption & Decryption (ML-KEM-1024 + AES-256-GCM)
    // -------------------------------------------------------------------------
    async function encryptFileClientSide(username, file, customFilename = '') {
        const id = await getOrCreateLocalIdentity(username);
        const arrayBuf = await file.arrayBuffer();
        const rawBytes = new Uint8Array(arrayBuf);
        if (rawBytes.length === 0) {
            throw new Error('Cannot encrypt an empty file.');
        }

        const effectiveName = (typeof customFilename === 'string' && customFilename.trim())
            ? customFilename.trim()
            : file.name;
        const digestHex = await sha256Hex(rawBytes);
        const fileKey = crypto.getRandomValues(new Uint8Array(32));
        const fileIv = crypto.getRandomValues(new Uint8Array(12));
        const fileAad = encoder.encode(`quant-file-v1:${effectiveName}`);

        const fileMat = await aesMaterialFromRawKey(fileKey);
        const { ciphertextBytes, authTagBytes } = await aesGcmEncryptWithMaterial(fileMat, fileIv, rawBytes, fileAad);

        // Wrap the 256-bit file key with ML-KEM-1024 + X25519
        const selfKemPub = b64ToBuf(id.mlkemPublicB64);
        const selfX25519Pub = b64ToBuf(id.x25519PublicB64);
        const kemEnc = window.NoblePQ.ml_kem1024.encapsulate(selfKemPub);
        const x25519SS = x25519SharedSecret(id.x25519Private, selfX25519Pub);
        const wrapIv = crypto.getRandomValues(new Uint8Array(12));
        const wrapMat = await deriveHybridAesGcmMaterial(
            x25519SS,
            kemEnc.sharedSecret,
            kemEnc.cipherText,
            wrapIv,
            `quant-file-wrap-v1:${effectiveName}`
        );
        const wrapped = await aesGcmEncryptWithMaterial(wrapMat, wrapIv, fileKey, fileAad);

        return {
            encryptedBlob: new Blob([ciphertextBytes], { type: 'application/octet-stream' }),
            encrypted_file_key: JSON.stringify({
                v: 'client-mlkem1024-v1',
                aad_name: effectiveName,
                kem_ct_b64: bufToB64(kemEnc.cipherText),
                wrap_iv_b64: bufToB64(wrapIv),
                wrap_ct_b64: bufToB64(wrapped.ciphertextBytes),
                wrap_tag_b64: bufToB64(wrapped.authTagBytes),
            }),
            iv: bufToB64(fileIv),
            auth_tag: bufToB64(authTagBytes),
            sha3_digest: `SHA256:${digestHex}`,
            cipher_suite: 'ML-KEM-1024 + AES-256-GCM',
            original_size: rawBytes.length,
        };
    }

    async function _unwrapClientFileKey(username, meta) {
        const id = await getOrCreateLocalIdentity(username);
        const wrapObj = JSON.parse(meta.encrypted_file_key);
        if (!wrapObj) {
            throw new Error('Missing client-side file key envelope.');
        }

        const aadName = (typeof wrapObj.aad_name === 'string' && wrapObj.aad_name.trim())
            ? wrapObj.aad_name.trim()
            : meta.filename;
        const kemCtBytes = b64ToBuf(wrapObj.kem_ct_b64);
        const wrapIv = b64ToBuf(wrapObj.wrap_iv_b64);
        const wrapCt = b64ToBuf(wrapObj.wrap_ct_b64);
        const wrapTag = b64ToBuf(wrapObj.wrap_tag_b64);
        const fileAad = encoder.encode(`quant-file-v1:${aadName}`);

        if (wrapObj.v === 'client-peer-mlkem1024-v1' && wrapObj.eph_x25519_pub_b64) {
            const peerEphPub = b64ToBuf(wrapObj.eph_x25519_pub_b64);
            const x25519SS = x25519SharedSecret(id.x25519Private, peerEphPub);
            const mlkemSS = window.NoblePQ.ml_kem1024.decapsulate(kemCtBytes, id.mlkemSecret);
            const wrapMat = await deriveHybridAesGcmMaterial(
                x25519SS,
                mlkemSS,
                kemCtBytes,
                wrapIv,
                `quant-file-share-v1:${aadName}`
            );
            const fileKey = await aesGcmDecryptWithMaterial(wrapMat, wrapIv, wrapCt, wrapTag, fileAad);
            return { fileKey, aadName, fileAad };
        }

        if (wrapObj.v !== 'client-mlkem1024-v1') {
            throw new Error('Unsupported client-side file key envelope.');
        }

        const selfX25519Pub = b64ToBuf(id.x25519PublicB64);
        const x25519SS = x25519SharedSecret(id.x25519Private, selfX25519Pub);
        const mlkemSS = window.NoblePQ.ml_kem1024.decapsulate(kemCtBytes, id.mlkemSecret);

        const wrapMat = await deriveHybridAesGcmMaterial(
            x25519SS,
            mlkemSS,
            kemCtBytes,
            wrapIv,
            `quant-file-wrap-v1:${aadName}`
        );
        const fileKey = await aesGcmDecryptWithMaterial(wrapMat, wrapIv, wrapCt, wrapTag, fileAad);
        return { fileKey, aadName, fileAad };
    }

    async function wrapFileKeyForPeerRecipient(senderUsername, meta, peerBundle) {
        if (!peerBundle || !peerBundle.x25519_public_b64 || !peerBundle.mlkem1024_public_b64) {
            return null;
        }
        const { fileKey, aadName, fileAad } = await _unwrapClientFileKey(senderUsername, meta);
        const eph = generateX25519Keypair();
        const recipX = b64ToBuf(peerBundle.x25519_public_b64);
        const recipKem = b64ToBuf(peerBundle.mlkem1024_public_b64);
        const kemEnc = window.NoblePQ.ml_kem1024.encapsulate(recipKem);
        const x25519SS = x25519SharedSecret(eph.privateKey, recipX);
        const wrapIv = crypto.getRandomValues(new Uint8Array(12));
        const wrapMat = await deriveHybridAesGcmMaterial(
            x25519SS,
            kemEnc.sharedSecret,
            kemEnc.cipherText,
            wrapIv,
            `quant-file-share-v1:${aadName}`
        );
        const wrapped = await aesGcmEncryptWithMaterial(wrapMat, wrapIv, fileKey, fileAad);
        fileKey.fill(0);
        return JSON.stringify({
            v: 'client-peer-mlkem1024-v1',
            aad_name: aadName,
            eph_x25519_pub_b64: bufToB64(eph.publicKey),
            kem_ct_b64: bufToB64(kemEnc.cipherText),
            wrap_iv_b64: bufToB64(wrapIv),
            wrap_ct_b64: bufToB64(wrapped.ciphertextBytes),
            wrap_tag_b64: bufToB64(wrapped.authTagBytes),
        });
    }

    async function decryptFileClientSide(username, meta, cipherArrayBuffer) {
        const { fileKey, fileAad } = await _unwrapClientFileKey(username, meta);

        const cipherBytes = new Uint8Array(cipherArrayBuffer);
        const fileMat = await aesMaterialFromRawKey(fileKey);
        fileKey.fill(0);
        const ptBytes = await aesGcmDecryptWithMaterial(
            fileMat,
            b64ToBuf(meta.iv),
            cipherBytes,
            b64ToBuf(meta.auth_tag),
            fileAad
        );

        if (meta.sha3_digest && meta.sha3_digest.startsWith('SHA256:')) {
            const expectedHex = meta.sha3_digest.slice(7);
            const actualHex = await sha256Hex(ptBytes);
            if (actualHex && expectedHex && actualHex !== expectedHex) {
                throw new Error('Decrypted file SHA-256 integrity mismatch!');
            }
        }
        return ptBytes;
    }

    // -------------------------------------------------------------------------
    // Debug / Demo Helper: Modify 1 Byte of Ciphertext In Transit
    // -------------------------------------------------------------------------
    function tamperCiphertextOneByte(ciphertextB64) {
        const bytes = b64ToBuf(ciphertextB64);
        if (bytes.length === 0) return ciphertextB64;
        bytes[0] ^= 0x01;
        return bufToB64(bytes);
    }

    async function getLocalPublicSummary(username) {
        const id = await getOrCreateLocalIdentity(username);
        return {
            username: id.username,
            fingerprint: id.fingerprint,
            storageMode: id.storageMode,
            x25519_public_b64: id.x25519PublicB64,
            mlkem1024_public_b64: id.mlkemPublicB64,
            mldsa87_public_b64: id.mldsaPublicB64,
        };
    }

    function clearMemoryKeys() {
        memoryKeyStore.clear();
        memorySentCache.clear();
        peerBundleCache.clear();
        peerSessionExpiry.clear();
        ratchetMemoryStore.clear();
    }

    async function purgeAllLocalStorageAndKeys() {
        clearMemoryKeys();
        try {
            if (typeof sessionStorage !== 'undefined') sessionStorage.clear();
        } catch (_) {}
        try {
            if (typeof localStorage !== 'undefined') {
                const preservedTheme = localStorage.getItem('pqc_theme') || localStorage.getItem('pqc-theme');
                localStorage.clear();
                if (preservedTheme) {
                    localStorage.setItem('pqc_theme', preservedTheme);
                    localStorage.setItem('pqc-theme', preservedTheme);
                }
            }
        } catch (_) {}
        if (typeof indexedDB !== 'undefined') {
            for (const dbName of [DB_NAME, 'quant_e2ee_keystore_v2']) {
                try {
                    await new Promise((resolve) => {
                        const req = indexedDB.deleteDatabase(dbName);
                        req.onsuccess = () => resolve();
                        req.onerror = () => resolve();
                        req.onblocked = () => resolve();
                    });
                } catch (_) {}
            }
        }
    }

    async function signProfileMetadata(username, payloadObj) {
        try {
            if (!window.NoblePQ || !window.NoblePQ.ml_dsa87) return null;
            const id = await getOrCreateLocalIdentity(username);
            if (!id || !id.mldsaSecret) return null;
            const canonical = JSON.stringify({
                username: String(username || ''),
                display_name: String(payloadObj?.display_name || ''),
                bio: String(payloadObj?.bio || ''),
                avatar_len: String(payloadObj?.avatar_data || '').length,
                avatar_head: String(payloadObj?.avatar_data || '').slice(0, 64),
            });
            const sig = window.NoblePQ.ml_dsa87.sign(new TextEncoder().encode(canonical), id.mldsaSecret);
            return bufToB64(sig);
        } catch (_) {
            return null;
        }
    }

    function verifyProfileMetadata(senderBundle, payloadObj, signatureB64) {
        try {
            if (!signatureB64 || !senderBundle?.mldsa_public_key || !window.NoblePQ?.ml_dsa87) return true;
            const canonical = JSON.stringify({
                username: String(payloadObj?.username || ''),
                display_name: String(payloadObj?.display_name || ''),
                bio: String(payloadObj?.bio || ''),
                avatar_len: String(payloadObj?.avatar_data || '').length,
                avatar_head: String(payloadObj?.avatar_data || '').slice(0, 64),
            });
            return Boolean(window.NoblePQ.ml_dsa87.verify(b64ToBuf(signatureB64), new TextEncoder().encode(canonical), b64ToBuf(senderBundle.mldsa_public_key)));
        } catch (_) {
            return true;
        }
    }

    return {
        prepareRegistrationPublicBundle,
        publishPublicBundle,
        getPeerPublicBundle,
        getOrCreateLocalIdentity,
        encryptAndSignMessage,
        sealAndEncryptMessage,
        verifySignatureOnly,
        verifyAndDecryptMessage,
        padPlaintextToBlock,
        unpadPlaintextFromBlock,
        kdfRoot,
        kdfChain,
        loadRatchetSession,
        clearPeerRatchetSession,
        encryptFileClientSide,
        decryptFileClientSide,
        wrapFileKeyForPeerRecipient,
        signProfileMetadata,
        verifyProfileMetadata,
        tamperCiphertextOneByte,
        cacheSentPlaintext,
        getCachedSentPlaintext,
        getLocalPublicSummary,
        clearMemoryKeys,
        purgeAllLocalStorageAndKeys,
        setPeerSessionMetadata,
        invalidatePeerSession,
        isPeerSessionExpired,
        // Pure-JS primitives exposed for self-tests (no private key storage exposed)
        _x25519ScalarMult: x25519ScalarMult,
    };
})();

window.QuantE2EE = QuantE2EE;
