/**
 * Self-Hosted Pure-JS Cryptographic Fallback (NIST FIPS 180-4 SHA-256/SHA-512,
 * RFC 5869 HKDF-SHA-512, NIST FIPS 197 AES-256, NIST SP 800-38D GCM).
 * Used ONLY when `window.crypto.subtle` is unavailable (e.g., plain HTTP LAN
 * origins like http://10.67.252.87:5000 where browsers disable WebCrypto).
 */
const QuantCryptoFallback = (() => {
    function rotr32(x, n) {
        return (x >>> n) | (x << (32 - n));
    }

    // --- SHA-256 (FIPS 180-4) ---
    const K256 = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);

    function sha256(msg) {
        const len = msg.length;
        const bitLen = len * 8;
        const padLen = ((len + 9 + 63) & ~63);
        const buf = new Uint8Array(padLen);
        buf.set(msg);
        buf[len] = 0x80;
        const dv = new DataView(buf.buffer);
        dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
        dv.setUint32(padLen - 4, bitLen >>> 0, false);

        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        const w = new Uint32Array(64);

        for (let off = 0; off < padLen; off += 64) {
            for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
            for (let i = 16; i < 64; i++) {
                const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
                const ch = (e & f) ^ (~e & g);
                const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
                const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) >>> 0;
                h = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }
        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => odv.setUint32(idx * 4, v, false));
        return out;
    }

    // --- SHA-512 (FIPS 180-4) using BigInt 64-bit arithmetic ---
    const M64 = (1n << 64n) - 1n;
    function rotr64(x, n) {
        return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;
    }
    const K512 = [
        0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
        0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
        0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
        0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
        0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
        0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
        0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
        0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
        0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
        0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
        0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
        0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
        0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
        0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
        0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
        0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
        0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
        0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
        0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
        0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
    ];

    function sha512(msg) {
        const len = msg.length;
        const bitLen = BigInt(len) * 8n;
        const padLen = Math.ceil((len + 17) / 128) * 128;
        const buf = new Uint8Array(padLen);
        buf.set(msg);
        buf[len] = 0x80;
        for (let i = 0; i < 16; i++) {
            const shift = BigInt((15 - i) * 8);
            buf[padLen - 16 + i] = Number((bitLen >> shift) & 0xffn);
        }

        let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn, h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
        let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn, h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
        const w = new Array(80);

        for (let off = 0; off < padLen; off += 128) {
            for (let i = 0; i < 16; i++) {
                let v = 0n;
                for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(buf[off + i * 8 + j]);
                w[i] = v;
            }
            for (let i = 16; i < 80; i++) {
                const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7n);
                const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6n);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64;
            }
            let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (let i = 0; i < 80; i++) {
                const S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
                const ch = (e & f) ^ ((~e & M64) & g);
                const t1 = (h + S1 + ch + K512[i] + w[i]) & M64;
                const S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) & M64;
                h = g; g = f; f = e; e = (d + t1) & M64;
                d = c; c = b; b = a; a = (t1 + t2) & M64;
            }
            h0 = (h0 + a) & M64; h1 = (h1 + b) & M64; h2 = (h2 + c) & M64; h3 = (h3 + d) & M64;
            h4 = (h4 + e) & M64; h5 = (h5 + f) & M64; h6 = (h6 + g) & M64; h7 = (h7 + h) & M64;
        }
        const out = new Uint8Array(64);
        [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => {
            for (let j = 0; j < 8; j++) out[idx * 8 + (7 - j)] = Number((val >> BigInt(j * 8)) & 0xffn);
        });
        return out;
    }

    function hmacSha512(key, data) {
        const blockSize = 128;
        let k = key.length > blockSize ? sha512(key) : key;
        const kPad = new Uint8Array(blockSize);
        kPad.set(k);
        const oPad = new Uint8Array(blockSize);
        const iPad = new Uint8Array(blockSize);
        for (let i = 0; i < blockSize; i++) {
            oPad[i] = kPad[i] ^ 0x5c;
            iPad[i] = kPad[i] ^ 0x36;
        }
        const inner = new Uint8Array(blockSize + data.length);
        inner.set(iPad);
        inner.set(data, blockSize);
        const innerHash = sha512(inner);
        const outer = new Uint8Array(blockSize + 64);
        outer.set(oPad);
        outer.set(innerHash, blockSize);
        return sha512(outer);
    }

    function hkdfSha512(ikm, salt, info, length) {
        const effectiveSalt = (salt && salt.length > 0) ? salt : new Uint8Array(64);
        const prk = hmacSha512(effectiveSalt, ikm);
        const out = new Uint8Array(length);
        let prev = new Uint8Array(0);
        let offset = 0;
        let counter = 1;
        while (offset < length) {
            const input = new Uint8Array(prev.length + info.length + 1);
            input.set(prev, 0);
            input.set(info, prev.length);
            input[input.length - 1] = counter++;
            prev = hmacSha512(prk, input);
            const take = Math.min(prev.length, length - offset);
            out.set(prev.subarray(0, take), offset);
            offset += take;
        }
        return out;
    }

    // --- AES-256 Block Cipher (NIST FIPS 197) ---
    const SBOX = new Uint8Array([
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ]);
    const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

    function xtime(a) {
        return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
    }

    function aes256KeySchedule(key) {
        const w = new Uint8Array(240);
        w.set(key, 0);
        let bytes = 32;
        let rconIdx = 0;
        const temp = new Uint8Array(4);
        while (bytes < 240) {
            temp.set(w.subarray(bytes - 4, bytes));
            if (bytes % 32 === 0) {
                const t = temp[0];
                temp[0] = SBOX[temp[1]] ^ RCON[rconIdx++];
                temp[1] = SBOX[temp[2]];
                temp[2] = SBOX[temp[3]];
                temp[3] = SBOX[t];
            } else if (bytes % 32 === 16) {
                for (let i = 0; i < 4; i++) temp[i] = SBOX[temp[i]];
            }
            for (let i = 0; i < 4; i++) {
                w[bytes + i] = w[bytes - 32 + i] ^ temp[i];
            }
            bytes += 4;
        }
        return w;
    }

    function aes256EncryptBlock(block, rk) {
        const s = new Uint8Array(block);
        for (let i = 0; i < 16; i++) s[i] ^= rk[i];
        for (let round = 1; round <= 14; round++) {
            for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
            // ShiftRows
            let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
            t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
            t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
            if (round < 14) {
                for (let c = 0; c < 16; c += 4) {
                    const a0 = s[c], a1 = s[c+1], a2 = s[c+2], a3 = s[c+3];
                    const xor = a0 ^ a1 ^ a2 ^ a3;
                    s[c]   ^= xor ^ xtime(a0 ^ a1);
                    s[c+1] ^= xor ^ xtime(a1 ^ a2);
                    s[c+2] ^= xor ^ xtime(a2 ^ a3);
                    s[c+3] ^= xor ^ xtime(a3 ^ a0);
                }
            }
            const rOff = round * 16;
            for (let i = 0; i < 16; i++) s[i] ^= rk[rOff + i];
        }
        return s;
    }

    // --- GHASH in GF(2^128) (NIST SP 800-38D) ---
    function ghashMult(X, H) {
        const Z = new Uint8Array(16);
        const V = new Uint8Array(H);
        for (let i = 0; i < 16; i++) {
            const b = X[i];
            for (let bit = 7; bit >= 0; bit--) {
                if ((b >> bit) & 1) {
                    for (let k = 0; k < 16; k++) Z[k] ^= V[k];
                }
                const lsb = V[15] & 1;
                for (let k = 15; k > 0; k--) V[k] = (V[k] >>> 1) | ((V[k - 1] & 1) << 7);
                V[0] >>>= 1;
                if (lsb) V[0] ^= 0xe1;
            }
        }
        return Z;
    }

    function ghash(H, aad, ct) {
        let Y = new Uint8Array(16);
        function feed(buf) {
            for (let off = 0; off < buf.length; off += 16) {
                const blk = new Uint8Array(16);
                blk.set(buf.subarray(off, Math.min(off + 16, buf.length)));
                for (let i = 0; i < 16; i++) Y[i] ^= blk[i];
                Y = ghashMult(Y, H);
            }
        }
        if (aad && aad.length) feed(aad);
        if (ct && ct.length) feed(ct);
        const lenBlk = new Uint8Array(16);
        const dv = new DataView(lenBlk.buffer);
        const aadBits = (aad ? aad.length : 0) * 8;
        const ctBits = (ct ? ct.length : 0) * 8;
        dv.setUint32(0, Math.floor(aadBits / 0x100000000), false);
        dv.setUint32(4, aadBits >>> 0, false);
        dv.setUint32(8, Math.floor(ctBits / 0x100000000), false);
        dv.setUint32(12, ctBits >>> 0, false);
        for (let i = 0; i < 16; i++) Y[i] ^= lenBlk[i];
        return ghashMult(Y, H);
    }

    function inc32(counter) {
        const c = new Uint8Array(counter);
        for (let i = 15; i >= 12; i--) {
            c[i] = (c[i] + 1) & 0xff;
            if (c[i] !== 0) break;
        }
        return c;
    }

    function gcmCtr(rk, j0, data) {
        const out = new Uint8Array(data.length);
        let ctr = inc32(j0);
        for (let off = 0; off < data.length; off += 16) {
            const ks = aes256EncryptBlock(ctr, rk);
            const end = Math.min(off + 16, data.length);
            for (let i = off; i < end; i++) out[i] = data[i] ^ ks[i - off];
            ctr = inc32(ctr);
        }
        return out;
    }

    function aes256GcmEncrypt(key, iv, plaintext, aad) {
        if (iv.length !== 12) throw new Error('AES-GCM requires 96-bit (12-byte) nonce');
        const rk = aes256KeySchedule(key);
        const H = aes256EncryptBlock(new Uint8Array(16), rk);
        const j0 = new Uint8Array(16);
        j0.set(iv, 0);
        j0[15] = 1;
        const ct = gcmCtr(rk, j0, plaintext);
        const S = ghash(H, aad || new Uint8Array(0), ct);
        const tagMask = aes256EncryptBlock(j0, rk);
        const tag = new Uint8Array(16);
        for (let i = 0; i < 16; i++) tag[i] = S[i] ^ tagMask[i];
        return { ciphertext: ct, authTag: tag };
    }

    function aes256GcmDecrypt(key, iv, ciphertext, authTag, aad) {
        if (iv.length !== 12 || authTag.length !== 16) throw new Error('Invalid AES-GCM nonce/tag length');
        const rk = aes256KeySchedule(key);
        const H = aes256EncryptBlock(new Uint8Array(16), rk);
        const j0 = new Uint8Array(16);
        j0.set(iv, 0);
        j0[15] = 1;
        const S = ghash(H, aad || new Uint8Array(0), ciphertext);
        const tagMask = aes256EncryptBlock(j0, rk);
        let diff = 0;
        for (let i = 0; i < 16; i++) diff |= (S[i] ^ tagMask[i]) ^ authTag[i];
        if (diff !== 0) {
            throw new Error('AES-256-GCM authentication tag mismatch');
        }
        return gcmCtr(rk, j0, ciphertext);
    }

    return { sha256, sha512, hkdfSha512, aes256GcmEncrypt, aes256GcmDecrypt };
})();

window.QuantCryptoFallback = QuantCryptoFallback;
