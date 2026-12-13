/**
 * QUANT Server-Ready Repository Layer & Dual-Mode Transport Adapters
 *
 * Strict Data Separation:
 *  - Public/Server-Bound Data (AuthRepository, KeyRepository, MessageRepository, FileWalletRepository):
 *    user profiles, password auth, public identity/SPK/OTPK bundles, sealed ciphertext envelopes,
 *    and encrypted file blobs flow exclusively through this repository boundary.
 *  - Device-Only Data:
 *    private identity keys, SPK/OTPK private halves, Double Ratchet root/chain/message keys,
 *    and decrypted plaintext caches stay strictly isolated in QuantE2EE (memory + WebCrypto-wrapped IndexedDB).
 *
 * Default toggle: USE_REMOTE_SERVER = false -> LocalMockAdapter for standalone/local mock testing;
 * set USE_REMOTE_SERVER = true (or supply VITE_API_BASE_URL / NEXT_PUBLIC_API_URL) -> RemoteServerAdapter.
 */

const QuantRepositories = (() => {
    const DEFAULT_CONFIG = {
        USE_REMOTE_SERVER: false,
        VITE_API_BASE_URL: '',
        NEXT_PUBLIC_API_URL: '',
    };

    const MOCK_DB_KEY = 'quant_mock_server_store_v1';
    const DEVICE_CONFIG_KEY = 'quant_transport_override_v1';

    function resolveConfig(overrides = {}) {
        const runtime = (typeof window !== 'undefined' && window.__QUANT_REPO_CONFIG__) || {};
        const envBase =
            (typeof window !== 'undefined' && (window.VITE_API_BASE_URL || window.NEXT_PUBLIC_API_URL)) ||
            runtime.VITE_API_BASE_URL ||
            runtime.NEXT_PUBLIC_API_URL ||
            DEFAULT_CONFIG.VITE_API_BASE_URL ||
            '';

        let useRemote = DEFAULT_CONFIG.USE_REMOTE_SERVER;
        if (typeof overrides.USE_REMOTE_SERVER === 'boolean') {
            useRemote = overrides.USE_REMOTE_SERVER;
        } else {
            try {
                const stored = typeof localStorage !== 'undefined' ? localStorage.getItem(DEVICE_CONFIG_KEY) : null;
                if (stored === 'remote') useRemote = true;
                else if (stored === 'mock') useRemote = false;
                else if (typeof runtime.USE_REMOTE_SERVER === 'boolean') useRemote = runtime.USE_REMOTE_SERVER;
                else if (runtime.SERVED_BY_FLASK) useRemote = true;
            } catch (_) {
                if (typeof runtime.USE_REMOTE_SERVER === 'boolean') useRemote = runtime.USE_REMOTE_SERVER;
            }
        }

        return {
            USE_REMOTE_SERVER: Boolean(useRemote),
            API_BASE_URL: String(overrides.API_BASE_URL || envBase || '').replace(/\/+$/, ''),
        };
    }

    function _delay(ms = 45) {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    function _deepClone(obj) {
        return obj == null ? obj : JSON.parse(JSON.stringify(obj));
    }

    async function _hashCredentialDigest(password) {
        const bytes = new TextEncoder().encode(String(password || ''));
        if (typeof crypto !== 'undefined' && crypto.subtle) {
            const buf = await crypto.subtle.digest('SHA-256', bytes);
            return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
        }
        return `fallback_${bytes.length}`;
    }

    function _stripForbiddenFields(payload) {
        if (!payload || typeof payload !== 'object') return payload;
        const forbidden = ['private', 'secret', 'plaintext', 'decrypted_content', 'message', 'subject', 'preview'];
        for (const k of Object.keys(payload)) {
            const lower = k.toLowerCase();
            if (forbidden.some((f) => lower.includes(f)) && lower !== 'is_encrypted' && lower !== 'encrypted_payload' && lower !== 'encrypted_file_key') {
                throw new Error(`Security barrier: "${k}" is strictly prohibited from leaving the client device.`);
            }
        }
        return payload;
    }

    // =========================================================================
    // Adapter 1: LocalMockAdapter (Simulated REST + WebSocket over Browser Storage)
    // =========================================================================
    function createLocalMockAdapter() {
        const listeners = new Map();

        function _loadDb() {
            try {
                const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(MOCK_DB_KEY) : null;
                if (raw) return JSON.parse(raw);
            } catch (_) { }
            return {
                nextId: 1,
                currentUserId: null,
                users: [],
                prekeyBundles: {},
                oneTimePreKeys: {},
                messages: [],
                files: [],
                fileBlobs: {},
            };
        }

        function _saveDb(state) {
            try {
                if (typeof localStorage !== 'undefined') {
                    localStorage.setItem(MOCK_DB_KEY, JSON.stringify(state));
                }
            } catch (_) { }
        }

        function _emitLocal(eventName, payload) {
            const cbs = listeners.get(eventName) || [];
            cbs.forEach((cb) => {
                try { cb(_deepClone(payload)); } catch (_) { }
            });
        }

        function onEvent(eventName, handler) {
            if (!listeners.has(eventName)) listeners.set(eventName, []);
            listeners.get(eventName).push(handler);
            return () => {
                const list = listeners.get(eventName) || [];
                listeners.set(eventName, list.filter((fn) => fn !== handler));
            };
        }

        const auth = {
            async register({ username, password, displayName = '', prekeyBundle = null }) {
                await _delay(55);
                const dbState = _loadDb();
                const uname = String(username || '').trim().toLowerCase();
                if (!uname || !password) throw new Error('Username and password required.');
                if (dbState.users.some((u) => u.username === uname)) {
                    throw new Error('Quantum handle already exists.');
                }
                const uid = dbState.nextId++;
                const pwHash = await _hashCredentialDigest(password);
                const userRec = {
                    id: uid,
                    user_id: uid,
                    username: uname,
                    display_name: displayName || uname,
                    email: `${uname}@pqc.local`,
                    bio: 'Quantum Encrypted Identity',
                    avatar_data: '',
                    avatar_url: '',
                    avatar_updated_at: 0,
                    profile_version: 1,
                    password_hash: pwHash,
                    is_online: false,
                    created_at: new Date().toISOString(),
                };
                dbState.users.push(userRec);
                _saveDb(dbState);
                if (prekeyBundle) {
                    dbState.currentUserId = uid;
                    _saveDb(dbState);
                    await keys.publishIdentityAndPreKeys(prekeyBundle, uid);
                    const fresh = _loadDb();
                    fresh.currentUserId = null;
                    _saveDb(fresh);
                }
                return { message: `Account @${uname} created.`, user: _deepClone(userRec) };
            },

            async login({ username, password }) {
                await _delay(50);
                const dbState = _loadDb();
                const uname = String(username || '').trim().toLowerCase();
                const pwHash = await _hashCredentialDigest(password);
                const user = dbState.users.find((u) => u.username === uname && u.password_hash === pwHash);
                if (!user) throw new Error('Invalid credentials.');
                user.is_online = true;
                dbState.currentUserId = user.id;
                _saveDb(dbState);
                _emitLocal('user_online', { user_id: user.id, is_online: true });
                const safeUser = _deepClone(user);
                delete safeUser.password_hash;
                return { user: safeUser, csrf_token: `mock-csrf-${user.id}` };
            },

            async me() {
                await _delay(25);
                const dbState = _loadDb();
                const u = dbState.users.find((x) => x.id === dbState.currentUserId);
                if (!u) return { authenticated: false };
                const safeUser = _deepClone(u);
                delete safeUser.password_hash;
                return { authenticated: true, user: safeUser };
            },

            async logout() {
                await _delay(30);
                const dbState = _loadDb();
                const u = dbState.users.find((x) => x.id === dbState.currentUserId);
                if (u) {
                    u.is_online = false;
                    _emitLocal('user_offline', { user_id: u.id, is_online: false });
                }
                dbState.currentUserId = null;
                _saveDb(dbState);
                return { message: 'Logged out cleanly.' };
            },

            async getUsers() {
                await _delay(35);
                const dbState = _loadDb();
                return dbState.users
                    .filter((u) => u.id !== dbState.currentUserId)
                    .map((u) => {
                        const c = _deepClone(u);
                        delete c.password_hash;
                        return c;
                    });
            },

            async updateProfile(payload) {
                await _delay(40);
                const dbState = _loadDb();
                const u = dbState.users.find((x) => x.id === dbState.currentUserId);
                if (!u) throw new Error('Unauthorized.');
                if (payload.display_name !== undefined) u.display_name = String(payload.display_name).trim();
                if (payload.bio !== undefined) u.bio = String(payload.bio).trim();
                if (payload.avatar_data !== undefined) {
                    u.avatar_data = String(payload.avatar_data || '');
                    u.avatar_updated_at = Date.now();
                    u.avatar_url = u.avatar_data;
                }
                u.profile_version = (u.profile_version || 1) + 1;
                _saveDb(dbState);
                const safeUser = _deepClone(u);
                delete safeUser.password_hash;
                _emitLocal('PROFILE_UPDATED', { user_id: u.id, ...safeUser });
                return { user: safeUser };
            },
        };

        const keys = {
            async publishIdentityAndPreKeys(bundle, explicitUserId = null) {
                await _delay(45);
                _stripForbiddenFields(bundle);
                const dbState = _loadDb();
                const uid = explicitUserId || dbState.currentUserId;
                if (!uid) throw new Error('Unauthorized.');
                const routingToken = `rt_${uid}_${String(bundle.identity_x25519_pub_b64 || '').slice(0, 12)}`;
                dbState.prekeyBundles[String(uid)] = {
                    user_id: uid,
                    routing_token: routingToken,
                    identity_x25519_pub_b64: bundle.identity_x25519_pub_b64,
                    identity_mlkem_pub_b64: bundle.identity_mlkem_pub_b64,
                    identity_mldsa_pub_b64: bundle.identity_mldsa_pub_b64,
                    signed_prekey_id: bundle.signed_prekey_id || 1,
                    spk_x25519_pub_b64: bundle.spk_x25519_pub_b64,
                    spk_mlkem_pub_b64: bundle.spk_mlkem_pub_b64,
                    spk_signature_b64: bundle.spk_signature_b64,
                    updated_at: new Date().toISOString(),
                };
                const existing = dbState.oneTimePreKeys[String(uid)] || [];
                const seen = new Set(existing.map((k) => k.opk_id));
                const incoming = Array.isArray(bundle.one_time_prekeys) ? bundle.one_time_prekeys : [];
                let added = 0;
                for (const item of incoming) {
                    if (!seen.has(item.opk_id)) {
                        existing.push({
                            opk_id: item.opk_id,
                            opk_x25519_pub_b64: item.opk_x25519_pub_b64,
                            opk_mlkem_pub_b64: item.opk_mlkem_pub_b64,
                            is_consumed: false,
                        });
                        seen.add(item.opk_id);
                        added++;
                    }
                }
                dbState.oneTimePreKeys[String(uid)] = existing;
                _saveDb(dbState);
                return {
                    routing_token: routingToken,
                    signed_prekey_id: bundle.signed_prekey_id || 1,
                    added_otpks: added,
                    unused_otpk_count: existing.filter((k) => !k.is_consumed).length,
                };
            },

            async fetchPreKeyBundle(peerId, consumeOtpk = true) {
                await _delay(40);
                const dbState = _loadDb();
                const pid = String(peerId);
                const rec = dbState.prekeyBundles[pid];
                if (!rec) {
                    return { user_id: Number(peerId), has_x3dh_bundle: false, one_time_prekey: null };
                }
                const otpks = dbState.oneTimePreKeys[pid] || [];
                const idx = otpks.findIndex((k) => !k.is_consumed);
                let popped = null;
                if (idx >= 0) {
                    popped = _deepClone(otpks[idx]);
                    if (consumeOtpk && Number(peerId) !== Number(dbState.currentUserId)) {
                        otpks[idx].is_consumed = true;
                        _saveDb(dbState);
                    }
                }
                return {
                    ..._deepClone(rec),
                    has_x3dh_bundle: true,
                    one_time_prekey: popped,
                };
            },

            async getPreKeyInventory() {
                await _delay(25);
                const dbState = _loadDb();
                const uid = String(dbState.currentUserId || '');
                const rec = dbState.prekeyBundles[uid];
                const otpks = dbState.oneTimePreKeys[uid] || [];
                return {
                    unused_otpk_count: otpks.filter((k) => !k.is_consumed).length,
                    signed_prekey_id: rec ? rec.signed_prekey_id : 0,
                    routing_token: rec ? rec.routing_token : '',
                };
            },
        };

        const messages = {
            async sendMessage(envelope) {
                await _delay(45);
                _stripForbiddenFields(envelope);
                const dbState = _loadDb();
                const uid = dbState.currentUserId;
                if (!uid) throw new Error('Unauthorized.');
                const msgId = dbState.nextId++;
                const stored = {
                    id: msgId,
                    sender_id: uid,
                    receiver_id: Number(envelope.peer_id || envelope.receiver_id),
                    routing_token: envelope.routing_token || null,
                    encrypted_payload: envelope.encrypted_payload,
                    sealed_envelope_b64: envelope.sealed_envelope_b64 || null,
                    eph_x25519_pub_b64: envelope.eph_x25519_pub_b64 || null,
                    kem_ciphertext_b64: envelope.kem_ciphertext_b64 || null,
                    iv: envelope.iv,
                    auth_tag: envelope.auth_tag,
                    signature: envelope.is_sealed_sender ? 'SEALED_INNER_MLDSA87' : (envelope.signature || ''),
                    signature_type: envelope.signature_type || 'ML-DSA-87',
                    mode: envelope.mode || 'Hybrid-E2EE',
                    sequence_number: Number(envelope.sequence_number || 1),
                    ratchet_step: Number(envelope.ratchet_step || 0),
                    padded_size: Number(envelope.padded_size || 0),
                    is_e2ee: true,
                    is_sealed_sender: Boolean(envelope.is_sealed_sender),
                    is_delivered: true,
                    is_read: false,
                    timestamp: envelope.is_sealed_sender ? null : (envelope.timestamp || new Date().toISOString()),
                };
                dbState.messages.push(stored);
                _saveDb(dbState);
                const rxCopy = _deepClone(stored);
                if (rxCopy.is_sealed_sender) {
                    rxCopy.sender_id = null;
                    rxCopy.sender_username = null;
                    rxCopy.signature = null;
                    rxCopy.timestamp = null;
                }
                _emitLocal('receive_message', rxCopy);
                return _deepClone(stored);
            },

            async fetchHistory({ peerId = null } = {}) {
                await _delay(40);
                const dbState = _loadDb();
                const uid = Number(dbState.currentUserId);
                return dbState.messages
                    .filter((m) =>
                        !peerId ||
                        (m.sender_id === uid && m.receiver_id === Number(peerId)) ||
                        (m.sender_id === Number(peerId) && m.receiver_id === uid)
                    )
                    .map((m) => {
                        const c = _deepClone(m);
                        if (c.is_sealed_sender && c.sender_id !== uid) {
                            c.sender_id = null;
                            c.sender_username = null;
                            c.signature = null;
                            c.timestamp = null;
                        }
                        return c;
                    });
            },

            async fetchSealedInbox() {
                await _delay(35);
                const dbState = _loadDb();
                const uid = Number(dbState.currentUserId);
                return dbState.messages
                    .filter((m) => m.receiver_id === uid && m.is_sealed_sender)
                    .map((m) => ({
                        ..._deepClone(m),
                        sender_id: null,
                        sender_username: null,
                        signature: null,
                        timestamp: null,
                    }));
            },
        };

        const files = {
            async uploadEncryptedFile({ filename, encryptedBlob, metadata = {} }) {
                await _delay(60);
                const dbState = _loadDb();
                const uid = dbState.currentUserId;
                if (!uid) throw new Error('Unauthorized.');
                const id = dbState.nextId++;
                const buf = new Uint8Array(await encryptedBlob.arrayBuffer());
                let bin = '';
                for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
                dbState.fileBlobs[String(id)] = btoa(bin);
                const metaRec = {
                    id,
                    owner_id: uid,
                    filename: String(filename || 'vault_file.bin').replace(/\s+/g, '_'),
                    file_size: Number(metadata.original_size || buf.length),
                    encrypted_size: buf.length,
                    is_client_e2ee: true,
                    cipher_suite: metadata.cipher_suite || 'ML-KEM-1024 + AES-256-GCM',
                    encrypted_file_key: metadata.encrypted_file_key || '',
                    iv: metadata.iv || '',
                    auth_tag: metadata.auth_tag || '',
                    sha3_digest: metadata.sha3_digest || '',
                    timestamp: new Date().toISOString(),
                };
                dbState.files.push(metaRec);
                _saveDb(dbState);
                return { attachment: _deepClone(metaRec) };
            },

            async listFiles() {
                await _delay(35);
                const dbState = _loadDb();
                const uid = dbState.currentUserId;
                return dbState.files.filter((f) => f.owner_id === uid).map((f) => {
                    const c = _deepClone(f);
                    delete c.encrypted_file_key;
                    return c;
                });
            },

            async getE2eeMeta(fileId) {
                await _delay(25);
                const dbState = _loadDb();
                const rec = dbState.files.find((f) => Number(f.id) === Number(fileId));
                if (!rec) throw new Error('File not found.');
                return _deepClone(rec);
            },

            async downloadCiphertext(fileId) {
                await _delay(35);
                const dbState = _loadDb();
                const b64 = dbState.fileBlobs[String(fileId)];
                if (!b64) throw new Error('Encrypted blob missing.');
                const bin = atob(b64);
                const out = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
                return out.buffer;
            },

            async deleteFile(fileId) {
                await _delay(30);
                const dbState = _loadDb();
                dbState.files = dbState.files.filter((f) => Number(f.id) !== Number(fileId));
                delete dbState.fileBlobs[String(fileId)];
                _saveDb(dbState);
                return { deleted: true };
            },

            async renameFile(fileId, filename) {
                await _delay(30);
                const dbState = _loadDb();
                const rec = dbState.files.find((f) => Number(f.id) === Number(fileId));
                if (!rec) throw new Error('File not found.');
                rec.filename = String(filename || rec.filename).trim();
                _saveDb(dbState);
                return { renamed: true, attachment: _deepClone(rec) };
            },
        };

        return { mode: 'LocalMockAdapter', auth, keys, messages, files, onEvent };
    }

    // =========================================================================
    // Adapter 2: RemoteServerAdapter (Live REST + Socket.IO Backend Endpoints)
    // =========================================================================
    function createRemoteServerAdapter(baseUrl = '') {
        const apiBase = String(baseUrl || '').replace(/\/+$/, '');

        function _csrfHeaders(extra = {}) {
            const h = { ...extra };
            if (typeof window !== 'undefined' && window.__QUANT_CSRF_TOKEN) {
                h['X-CSRF-Token'] = window.__QUANT_CSRF_TOKEN;
            }
            return h;
        }

        function _assertSecureTransport(urlStr) {
            const cfg = (typeof window !== 'undefined' && window.__QUANT_REPO_CONFIG__) || {};
            if (cfg.ENFORCE_TLS && typeof window !== 'undefined' && window.location && window.location.protocol === 'https:') {
                if (/^http:\/\//i.test(urlStr) || /^ws:\/\//i.test(urlStr)) {
                    throw new Error('Transport Downgrade Blocked: Plain HTTP/WS connection forbidden under HTTPS.');
                }
            }
        }

        async function verifyTlsPinAttestation() {
            const cfg = (typeof window !== 'undefined' && window.__QUANT_REPO_CONFIG__) || {};
            if (!cfg.EXPECTED_SPKI_PIN) return { pinned: false, verified: true };
            const res = await fetch(`${apiBase}/api/security/tls_pin`, { credentials: 'include' });
            const info = await res.json().catch(() => ({}));
            if (!info.spki_sha256_pin || info.spki_sha256_pin !== cfg.EXPECTED_SPKI_PIN) {
                throw new Error('MITM Security Alert: Server SPKI Certificate Pin mismatch!');
            }
            return { pinned: true, verified: true, spki_sha256_pin: info.spki_sha256_pin };
        }

        async function _request(path, options = {}) {
            const url = `${apiBase}${path}`;
            _assertSecureTransport(url);
            const fetchOpts = {
                credentials: 'include',
                ...options,
                headers: _csrfHeaders(options.headers || {}),
            };
            const res = await fetch(url, fetchOpts);
            const data = await res.json().catch(() => ({}));
            if (!res.ok) {
                const msg = data.error || `Request failed (${res.status})`;
                throw new Error(msg);
            }
            return data;
        }

        const auth = {
            register: (payload) => _request('/auth/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            }),
            login: (payload) => _request('/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            }),
            me: () => _request('/auth/me'),
            logout: () => _request('/auth/logout', { method: 'POST' }),
            getUsers: () => _request('/api/users'),
            updateProfile: (payload) => _request('/auth/profile', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            }),
        };

        const keys = {
            publishIdentityAndPreKeys: (bundle) => {
                _stripForbiddenFields(bundle);
                return _request('/api/keys/prekey_bundle', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(bundle),
                });
            },
            fetchPreKeyBundle: (peerId, consumeOtpk = true) =>
                _request(`/api/keys/prekey_bundle/${Number(peerId)}?consume=${consumeOtpk ? 1 : 0}`),
            getPreKeyInventory: () => _request('/api/keys/prekey_inventory'),
        };

        const messages = {
            sendMessage: (envelope, socketRef = null) => {
                _stripForbiddenFields(envelope);
                if (socketRef && socketRef.connected) {
                    socketRef.emit('send_message', envelope);
                    return Promise.resolve({ relayed: 'websocket' });
                }
                return _request('/api/chat/send', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(envelope),
                });
            },
            fetchHistory: ({ peerId = null, groupId = null } = {}) => {
                const qs = peerId ? `peer_id=${Number(peerId)}` : `group_id=${Number(groupId)}`;
                return _request(`/api/chat/history?${qs}`);
            },
            fetchSealedInbox: () => _request('/api/chat/sealed_inbox'),
        };

        const files = {
            uploadEncryptedFile: ({ formData, onProgress }) =>
                new Promise((resolve, reject) => {
                    const xhr = new XMLHttpRequest();
                    xhr.open('POST', `${apiBase}/api/files/upload`, true);
                    xhr.withCredentials = true;
                    const h = _csrfHeaders();
                    Object.keys(h).forEach((k) => xhr.setRequestHeader(k, h[k]));
                    xhr.upload.onprogress = (ev) => {
                        if (typeof onProgress === 'function' && ev.lengthComputable) onProgress(ev);
                    };
                    xhr.onload = () => {
                        try {
                            const parsed = JSON.parse(xhr.responseText || '{}');
                            if (xhr.status >= 200 && xhr.status < 300) resolve(parsed);
                            else reject(new Error(parsed.error || `Upload failed (${xhr.status})`));
                        } catch (_) {
                            reject(new Error(`Upload failed (${xhr.status})`));
                        }
                    };
                    xhr.onerror = () => reject(new Error('Network error during encrypted upload.'));
                    xhr.send(formData);
                }),
            listFiles: () => _request('/api/files/list'),
            getE2eeMeta: (fileId) => _request(`/api/files/e2ee_meta/${Number(fileId)}`),
            downloadCiphertext: async (fileId) => {
                const res = await fetch(`${apiBase}/api/files/download/${Number(fileId)}`, { credentials: 'include' });
                if (!res.ok) throw new Error(`Download failed (${res.status})`);
                return res.arrayBuffer();
            },
            deleteFile: (fileId) => _request(`/api/files/delete/${Number(fileId)}`, { method: 'DELETE' }),
            renameFile: (fileId, filename) => _request(`/api/files/rename/${Number(fileId)}`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ filename }),
            }),
        };

        return { mode: 'RemoteServerAdapter', baseUrl: apiBase, auth, keys, messages, files, verifyTlsPinAttestation };
    }

    function createRepositories(overrides = {}) {
        const cfg = resolveConfig(overrides);
        return cfg.USE_REMOTE_SERVER
            ? createRemoteServerAdapter(cfg.API_BASE_URL)
            : createLocalMockAdapter();
    }

    function setUseRemoteServer(enabled) {
        try {
            if (typeof localStorage !== 'undefined') {
                localStorage.setItem(DEVICE_CONFIG_KEY, enabled ? 'remote' : 'mock');
            }
        } catch (_) { }
        return createRepositories({ USE_REMOTE_SERVER: Boolean(enabled) });
    }

    let activeRepo = createRepositories();

    return {
        DEFAULT_CONFIG,
        resolveConfig,
        createLocalMockAdapter,
        createRemoteServerAdapter,
        createRepositories,
        setUseRemoteServer,
        get active() { return activeRepo; },
        switchMode(useRemote, apiBaseUrl = '') {
            activeRepo = useRemote
                ? createRemoteServerAdapter(apiBaseUrl || resolveConfig().API_BASE_URL)
                : createLocalMockAdapter();
            return activeRepo;
        },
        get AuthRepository() { return activeRepo.auth; },
        get KeyRepository() { return activeRepo.keys; },
        get MessageRepository() { return activeRepo.messages; },
        get FileWalletRepository() { return activeRepo.files; },
    };
})();

if (typeof window !== 'undefined') {
    window.QuantRepositories = QuantRepositories;
}
