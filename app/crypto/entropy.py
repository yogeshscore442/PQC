"""
High-entropy randomness, Hash-DRBG entropy mixing, constant-time comparisons,
and best-effort memory zeroization utilities.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import secrets
import threading
import time


class EntropyPool:
    """
    Continuous Hash-DRBG (HMAC-SHA3-512) mixing multiple independent entropy sources:
      1. OS kernel CSPRNG (os.urandom / CryptGenRandom / getrandom)
      2. Python secrets module (OS CSPRNG)
      3. High-resolution monotonic timing jitter & process state
      4. OpenSSL PRNG bytes via cryptography/ssl when available
    Even if one source degrades, the HMAC-SHA3-512 extractor preserves unpredictability.
    """

    RESEED_INTERVAL = 512

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counter = 0
        self._state = self._harvest_entropy(b"quant-entropy-init-v1")

    @staticmethod
    def _harvest_entropy(personalization: bytes = b"") -> bytes:
        os_rand = os.urandom(64)
        if len(os_rand) != 64:
            raise RuntimeError("OS CSPRNG failed to supply 64 random bytes.")
        sec_rand = secrets.token_bytes(64)
        jitter = (
            f"{time.perf_counter_ns()}:{time.time_ns()}:{os.getpid()}:{threading.get_ident()}"
        ).encode("utf-8")

        openssl_rand = b""
        try:
            import ssl
            openssl_rand = ssl.RAND_bytes(32)
        except Exception:
            openssl_rand = os.urandom(32)

        return hashlib.sha3_512(
            os_rand + sec_rand + openssl_rand + jitter + personalization
        ).digest()

    def _reseed_locked(self, additional_input: bytes = b"") -> None:
        fresh = self._harvest_entropy(additional_input)
        self._state = hmac.new(self._state, fresh, hashlib.sha3_512).digest()
        self._counter = 0

    def random_bytes(self, length: int, context: bytes = b"") -> bytes:
        """Generates `length` unpredictable bytes with automatic reseeding and fresh OS mixing."""
        if length <= 0:
            raise ValueError("Requested random length must be positive.")

        with self._lock:
            self._counter += 1
            if self._counter >= self.RESEED_INTERVAL:
                self._reseed_locked(context)

            out = bytearray()
            block_idx = 0
            while len(out) < length:
                os_fresh = os.urandom(32)
                if len(os_fresh) != 32:
                    raise RuntimeError("OS CSPRNG failure during generation.")
                msg = (
                    self._state
                    + os_fresh
                    + context
                    + self._counter.to_bytes(8, "big")
                    + block_idx.to_bytes(4, "big")
                )
                digest = hmac.new(self._state, msg, hashlib.sha3_512).digest()
                out.extend(digest)
                # Forward-secure state chaining (backtracking resistance)
                self._state = hashlib.sha3_512(self._state + digest + os_fresh).digest()
                block_idx += 1

            result = bytes(out[:length])
            best_effort_zeroize(out)
            return result


_GLOBAL_ENTROPY_POOL = EntropyPool()


def secure_random_bytes(length: int, context: bytes = b"") -> bytes:
    """Returns `length` cryptographically secure random bytes from mixed DRBG pool."""
    return _GLOBAL_ENTROPY_POOL.random_bytes(length, context=context)


def constant_time_compare(a: bytes | str, b: bytes | str) -> bool:
    """Timing-attack-resistant equality comparison."""
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hmac.compare_digest(a, b)


def best_effort_zeroize(buf: bytearray | memoryview | None) -> None:
    """
    Overwrites a mutable bytearray buffer in memory with zeros.
    Note: Immutable Python `bytes`/`str` cannot be wiped deterministically in CPython;
    callers handling ephemeral secrets should clear mutable buffers as soon as possible.
    """
    if buf is None:
        return
    if isinstance(buf, bytearray):
        n = len(buf)
        if n > 0:
            c_buf = (ctypes.c_char * n).from_buffer(buf)
            ctypes.memset(c_buf, 0, n)
