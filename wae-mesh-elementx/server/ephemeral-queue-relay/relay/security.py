# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque


def canonical_ack_string(
    *,
    message_id: str,
    recipient_username: str,
    recipient_device_id: str,
    ciphertext_sha256: str,
    timestamp_ms: int,
    nonce: str,
) -> str:
    return (
        f"WAE_ACK_V1|{message_id}|{recipient_username}|{recipient_device_id}|"
        f"{ciphertext_sha256.lower()}|{timestamp_ms}|{nonce}"
    )


def sign_ack_hmac(
    ack_key: str,
    *,
    message_id: str,
    recipient_username: str,
    recipient_device_id: str,
    ciphertext_sha256: str,
    timestamp_ms: int,
    nonce: str,
) -> str:
    msg = canonical_ack_string(
        message_id=message_id,
        recipient_username=recipient_username,
        recipient_device_id=recipient_device_id,
        ciphertext_sha256=ciphertext_sha256,
        timestamp_ms=timestamp_ms,
        nonce=nonce,
    ).encode("utf-8")
    mac = hmac.new(ack_key.encode("utf-8"), msg, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def verify_ack_hmac(
    ack_key: str,
    signature_b64: str,
    *,
    message_id: str,
    recipient_username: str,
    recipient_device_id: str,
    ciphertext_sha256: str,
    timestamp_ms: int,
    nonce: str,
) -> bool:
    if not ack_key or not signature_b64 or not nonce:
        return False
    expected = sign_ack_hmac(
        ack_key,
        message_id=message_id,
        recipient_username=recipient_username,
        recipient_device_id=recipient_device_id,
        ciphertext_sha256=ciphertext_sha256,
        timestamp_ms=timestamp_ms,
        nonce=nonce,
    )
    return hmac.compare_digest(expected, signature_b64)


def count_leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
        else:
            for bit in range(7, -1, -1):
                if byte & (1 << bit):
                    return count
                count += 1
    return count


def verify_pow(challenge: str, nonce: str, difficulty_bits: int) -> bool:
    if difficulty_bits <= 0:
        return True
    if not challenge or not nonce:
        return False
    digest = hashlib.sha256(f"{challenge}:{nonce}".encode("utf-8")).digest()
    return count_leading_zero_bits(digest) >= difficulty_bits


def solve_pow(challenge: str, difficulty_bits: int) -> str:
    i = 0
    while True:
        cand = str(i)
        if verify_pow(challenge, cand, difficulty_bits):
            return cand
        i += 1


class EphemeralChallengeStore:
    """In-memory single-use SHA-256 Proof-of-Work challenge tracker."""

    def __init__(self, ttl_seconds: int = 120) -> None:
        self._ttl_ms = ttl_seconds * 1000
        self._lock = threading.Lock()
        self._challenges: dict[str, int] = {}

    def issue(self) -> tuple[str, int]:
        now = int(time.time() * 1000)
        exp = now + self._ttl_ms
        chal = secrets.token_hex(16)
        with self._lock:
            self._gc(now)
            self._challenges[chal] = exp
        return chal, exp

    def consume_and_verify(self, challenge: str, nonce: str, difficulty_bits: int) -> bool:
        if difficulty_bits <= 0:
            return True
        now = int(time.time() * 1000)
        with self._lock:
            self._gc(now)
            exp = self._challenges.pop(challenge, None)
        if exp is None or exp < now:
            return False
        return verify_pow(challenge, nonce, difficulty_bits)

    def _gc(self, now: int) -> None:
        expired = [k for k, v in self._challenges.items() if v < now]
        for k in expired:
            del self._challenges[k]


class SlidingWindowRateLimiter:
    """In-memory privacy-preserving rate limiter using ephemeral salted hashes."""

    def __init__(self, max_requests: int, window_seconds: int = 60, max_buckets: int = 8192) -> None:
        self._max = max_requests
        self._window = float(window_seconds)
        self._max_buckets = max_buckets
        self._salt = secrets.token_hex(16)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, raw_key: str) -> tuple[bool, int]:
        if self._max <= 0:
            return True, 0
        hashed = hashlib.sha256(f"{self._salt}:{raw_key}".encode("utf-8")).hexdigest()[:24]
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if len(self._buckets) > self._max_buckets:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            q = self._buckets[hashed]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._max:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0
