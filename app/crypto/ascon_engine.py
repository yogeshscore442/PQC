"""
Pure-Python Ascon-128a (and NIST SP 800-232 compatible) AEAD engine.
Provides offline guaranteed support when the optional C/PyPI `ascon` module
is unavailable, with constant-time tag verification.
"""

from __future__ import annotations

import hmac


def _rotr(val: int, r: int) -> int:
    return ((val >> r) | (val << (64 - r))) & 0xFFFFFFFFFFFFFFFF


def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _int_to_bytes(val: int, length: int) -> bytes:
    return val.to_bytes(length, "big")


def _pad(n: int) -> int:
    return 0x80 << (8 * (7 - n))


def _ascon_permutation(S: list[int], rounds: int = 12) -> None:
    for r in range(12 - rounds, 12):
        # 1. Constant addition
        S[2] ^= (0xF0 - r * 0x10 + r * 0x01)
        # 2. Substitution layer (5-bit S-box)
        S[0] ^= S[4]
        S[4] ^= S[3]
        S[2] ^= S[1]
        T = [(S[i] ^ 0xFFFFFFFFFFFFFFFF) & S[(i + 1) % 5] for i in range(5)]
        for i in range(5):
            S[i] ^= T[(i + 1) % 5]
        S[1] ^= S[0]
        S[0] ^= S[4]
        S[3] ^= S[2]
        S[2] ^= 0xFFFFFFFFFFFFFFFF
        # 3. Linear diffusion layer
        S[0] ^= _rotr(S[0], 19) ^ _rotr(S[0], 28)
        S[1] ^= _rotr(S[1], 61) ^ _rotr(S[1], 39)
        S[2] ^= _rotr(S[2], 1) ^ _rotr(S[2], 6)
        S[3] ^= _rotr(S[3], 10) ^ _rotr(S[3], 17)
        S[4] ^= _rotr(S[4], 7) ^ _rotr(S[4], 41)


def _ascon_initialize(S: list[int], k: int, r_bytes: int, a: int, b: int, key: bytes, nonce: bytes) -> None:
    # IV = k || r || a || b || 0*... (64-bit big-endian for Ascon v1.2 / Ascon-128a)
    iv_zero_pad = b"\x00" * (16 - len(key))
    iv_int = (k << 56) | ((r_bytes * 8) << 48) | (a << 40) | (b << 32)
    initial_bytes = _int_to_bytes(iv_int, 8) + iv_zero_pad + key + nonce
    S[0] = _bytes_to_int(initial_bytes[0:8])
    S[1] = _bytes_to_int(initial_bytes[8:16])
    S[2] = _bytes_to_int(initial_bytes[16:24])
    S[3] = _bytes_to_int(initial_bytes[24:32])
    S[4] = _bytes_to_int(initial_bytes[32:40])

    _ascon_permutation(S, a)

    zero_key = _bytes_to_int((b"\x00" * (40 - len(key)) + key)[24:32])
    zero_key_low = _bytes_to_int((b"\x00" * (40 - len(key)) + key)[32:40])
    S[3] ^= zero_key
    S[4] ^= zero_key_low


def _ascon_process_ad(S: list[int], b: int, rate: int, ad: bytes) -> None:
    if len(ad) > 0:
        a_zeros = rate - (len(ad) % rate) - 1
        ad_padded = ad + b"\x80" + (b"\x00" * a_zeros)
        for block_start in range(0, len(ad_padded), rate):
            S[0] ^= _bytes_to_int(ad_padded[block_start:block_start + 8])
            if rate == 16:
                S[1] ^= _bytes_to_int(ad_padded[block_start + 8:block_start + 16])
            _ascon_permutation(S, b)
    S[4] ^= 1


def _ascon_process_plaintext(S: list[int], b: int, rate: int, pt: bytes) -> bytes:
    pt_len = len(pt)
    lastlen = pt_len % rate
    pt_padded = pt + b"\x80" + (b"\x00" * (rate - lastlen - 1))
    ct = bytearray()

    num_blocks = len(pt_padded) // rate
    for idx in range(num_blocks - 1):
        off = idx * rate
        S[0] ^= _bytes_to_int(pt_padded[off:off + 8])
        ct.extend(_int_to_bytes(S[0], 8))
        if rate == 16:
            S[1] ^= _bytes_to_int(pt_padded[off + 8:off + 16])
            ct.extend(_int_to_bytes(S[1], 8))
        _ascon_permutation(S, b)

    off = (num_blocks - 1) * rate
    if rate == 8:
        S[0] ^= _bytes_to_int(pt_padded[off:off + 8])
        ct.extend(_int_to_bytes(S[0], 8)[:lastlen])
    else:
        S[0] ^= _bytes_to_int(pt_padded[off:off + 8])
        S[1] ^= _bytes_to_int(pt_padded[off + 8:off + 16])
        ct.extend((_int_to_bytes(S[0], 8) + _int_to_bytes(S[1], 8))[:lastlen])
    return bytes(ct)


def _ascon_process_ciphertext(S: list[int], b: int, rate: int, ct: bytes) -> bytes:
    ct_len = len(ct)
    lastlen = ct_len % rate
    pt = bytearray()
    full_len = ct_len - lastlen

    for off in range(0, full_len, rate):
        c0 = _bytes_to_int(ct[off:off + 8])
        pt.extend(_int_to_bytes(S[0] ^ c0, 8))
        S[0] = c0
        if rate == 16:
            c1 = _bytes_to_int(ct[off + 8:off + 16])
            pt.extend(_int_to_bytes(S[1] ^ c1, 8))
            S[1] = c1
        _ascon_permutation(S, b)

    rem = ct[full_len:]
    if rate == 8:
        c0 = _bytes_to_int(rem.ljust(8, b"\x00"))
        p0 = _int_to_bytes(S[0] ^ c0, 8)[:lastlen]
        pt.extend(p0)
        mask = (1 << (8 * (8 - lastlen))) - 1 if lastlen < 8 else 0
        S[0] = (S[0] & mask) ^ c0 ^ _pad(lastlen)
    else:
        if lastlen < 8:
            c0 = _bytes_to_int(rem.ljust(8, b"\x00"))
            pt.extend(_int_to_bytes(S[0] ^ c0, 8)[:lastlen])
            mask = (1 << (8 * (8 - lastlen))) - 1
            S[0] = (S[0] & mask) ^ c0 ^ _pad(lastlen)
        else:
            c0 = _bytes_to_int(rem[:8])
            c1 = _bytes_to_int(rem[8:].ljust(8, b"\x00"))
            pt.extend(_int_to_bytes(S[0] ^ c0, 8))
            pt.extend(_int_to_bytes(S[1] ^ c1, 8)[:lastlen - 8])
            S[0] = c0
            rem1_len = lastlen - 8
            mask = (1 << (8 * (8 - rem1_len))) - 1 if rem1_len < 8 else 0
            S[1] = (S[1] & mask) ^ c1 ^ _pad(rem1_len)
    return bytes(pt)


def _ascon_finalize(S: list[int], k: int, a: int, rate: int, key: bytes) -> bytes:
    idx = rate // 8
    S[idx] ^= _bytes_to_int(key[0:8])
    S[idx + 1] ^= _bytes_to_int(key[8:16])
    _ascon_permutation(S, a)
    tag0 = S[3] ^ _bytes_to_int(key[0:8])
    tag1 = S[4] ^ _bytes_to_int(key[8:16])
    return _int_to_bytes(tag0, 8) + _int_to_bytes(tag1, 8)


def encrypt(key: bytes, nonce: bytes, associateddata: bytes, plaintext: bytes, variant: str = "Ascon-128a") -> bytes:
    """Encrypts plaintext under Ascon-128a or Ascon-128; returns ciphertext || 16-byte tag."""
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("Ascon-128a requires a 16-byte key and 16-byte nonce.")
    if variant not in ("Ascon-128a", "Ascon-128"):
        raise ValueError(f"Unsupported Ascon variant: {variant}")

    k = 128
    a = 12
    b = 8 if variant == "Ascon-128a" else 6
    rate = 16 if variant == "Ascon-128a" else 8

    S = [0, 0, 0, 0, 0]
    _ascon_initialize(S, k, rate, a, b, key, nonce)
    _ascon_process_ad(S, b, rate, associateddata)
    ct = _ascon_process_plaintext(S, b, rate, plaintext)
    tag = _ascon_finalize(S, k, a, rate, key)
    return ct + tag


def decrypt(key: bytes, nonce: bytes, associateddata: bytes, ciphertext: bytes, variant: str = "Ascon-128a") -> bytes | None:
    """Decrypts ciphertext || 16-byte tag using constant-time tag verification."""
    if len(key) != 16 or len(nonce) != 16 or len(ciphertext) < 16:
        return None
    if variant not in ("Ascon-128a", "Ascon-128"):
        return None

    k = 128
    a = 12
    b = 8 if variant == "Ascon-128a" else 6
    rate = 16 if variant == "Ascon-128a" else 8

    ct_body = ciphertext[:-16]
    received_tag = ciphertext[-16:]

    S = [0, 0, 0, 0, 0]
    _ascon_initialize(S, k, rate, a, b, key, nonce)
    _ascon_process_ad(S, b, rate, associateddata)
    pt = _ascon_process_ciphertext(S, b, rate, ct_body)
    expected_tag = _ascon_finalize(S, k, a, rate, key)

    if hmac.compare_digest(expected_tag, received_tag):
        return pt
    return None
