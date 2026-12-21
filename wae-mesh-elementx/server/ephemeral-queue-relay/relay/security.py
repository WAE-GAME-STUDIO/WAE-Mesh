# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque

# RFC 8410 ASN.1 DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# Permanent ASCII username policy: lowercase letters, digits, '.', '_', '-' (3..32 chars),
# preventing case-folding collisions and Unicode homoglyph impersonation.
USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{1,30}[a-z0-9])?$")
RESERVED_USERNAMES = frozenset({
    "admin", "administrator", "root", "system", "support", "security",
    "waemesh", "wae-mesh", "relay", "postmaster", "abuse", "null", "none",
})

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoEd25519PublicKey

    ED25519_BACKEND = "cryptography"
except ImportError:  # pragma: no cover - exercised when cryptography pip package is absent
    _CryptoInvalidSignature = Exception  # type: ignore[assignment,misc]
    _CryptoEd25519PublicKey = None  # type: ignore[assignment,misc]
    ED25519_BACKEND = "openssl-cli" if shutil.which("openssl") else "unavailable"


def normalize_and_validate_username(raw: str) -> tuple[str, bool, str]:
    """Validate permanent WAE Mesh username (strict ASCII lowercase, no homoglyphs)."""
    if not isinstance(raw, str):
        return "", False, "Username must be a string"
    trimmed = raw.strip()
    if trimmed != trimmed.lower():
        return trimmed.lower(), False, "Username must be lowercase ASCII only"
    if not (3 <= len(trimmed) <= 32):
        return trimmed, False, "Username must be 3 to 32 characters"
    if ".." in trimmed:
        return trimmed, False, "Username cannot contain consecutive dots"
    if not USERNAME_RE.match(trimmed):
        return trimmed, False, "Use only a-z, 0-9, '.', '_', '-', starting and ending with a-z or 0-9"
    if trimmed in RESERVED_USERNAMES:
        return trimmed, False, "Username is reserved"
    return trimmed, True, "ok"


def decode_fixed_b64(value: str, expected_len: int) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception:
        return None
    if len(raw) != expected_len:
        return None
    return raw


def key_fingerprint_sha256(raw_pubkey: bytes) -> str:
    return hashlib.sha256(raw_pubkey).hexdigest()


def verify_ed25519_raw(pubkey_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature using audited cryptography or OpenSSL 3.x CLI."""
    raw_pub = decode_fixed_b64(pubkey_b64, 32)
    raw_sig = decode_fixed_b64(signature_b64, 64)
    if raw_pub is None or raw_sig is None:
        return False

    if _CryptoEd25519PublicKey is not None:
        try:
            key = _CryptoEd25519PublicKey.from_public_bytes(raw_pub)
            key.verify(raw_sig, message)
            return True
        except _CryptoInvalidSignature:
            return False
        except Exception:
            return False

    if ED25519_BACKEND != "openssl-cli":
        raise RuntimeError("No audited Ed25519 verifier available (install cryptography or OpenSSL 3.x)")

    # Fixed argv invocation (never shell=True) with 0600 temp files.
    with tempfile.TemporaryDirectory() as tmp:
        pub_path = os.path.join(tmp, "pub.der")
        msg_path = os.path.join(tmp, "msg.bin")
        sig_path = os.path.join(tmp, "sig.bin")
        for path, payload in (
            (pub_path, ED25519_SPKI_PREFIX + raw_pub),
            (msg_path, message),
            (sig_path, raw_sig),
        ):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-keyform", "DER", "-inkey", pub_path,
                "-rawin", "-in", msg_path, "-sigfile", sig_path,
            ],
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0


def canonical_ack_string_v2(
    *,
    message_id: str,
    recipient_username: str,
    recipient_device_id: str,
    ciphertext_sha256: str,
    timestamp_ms: int,
    nonce: str,
) -> bytes:
    return (
        f"WAE_ACK_V2|{message_id}|{recipient_username}|{recipient_device_id}|"
        f"{ciphertext_sha256.lower()}|{timestamp_ms}|{nonce}"
    ).encode("utf-8")


def canonical_device_binding_v2(
    *,
    username: str,
    device_id: str,
    x25519_pubkey_b64: str,
    ed25519_ack_pubkey_b64: str,
) -> bytes:
    return (
        f"WAE_DEVICE_V2|{username}|{device_id}|{x25519_pubkey_b64}|{ed25519_ack_pubkey_b64}"
    ).encode("utf-8")


def canonical_revocation_v2(
    *,
    username: str,
    device_id: str,
    reason: str,
    timestamp_ms: int,
    nonce: str,
) -> bytes:
    return (
        f"WAE_REVOKE_V2|{username}|{device_id}|{reason}|{timestamp_ms}|{nonce}"
    ).encode("utf-8")


def canonical_replica_mac_v1(
    *,
    method: str,
    path: str,
    timestamp_ms: int,
    nonce: str,
    body_sha256: str,
) -> bytes:
    return (
        f"WAE_REPLICA_V1|{method.upper()}|{path}|{timestamp_ms}|{nonce}|{body_sha256.lower()}"
    ).encode("utf-8")


def sign_replica_request(
    secret: str,
    *,
    method: str,
    path: str,
    timestamp_ms: int,
    nonce: str,
    body_bytes: bytes,
) -> str:
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    msg = canonical_replica_mac_v1(
        method=method, path=path, timestamp_ms=timestamp_ms, nonce=nonce, body_sha256=body_sha
    )
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_replica_request(
    secret: str,
    signature_b64: str,
    *,
    method: str,
    path: str,
    timestamp_ms: int,
    nonce: str,
    body_bytes: bytes,
) -> bool:
    if not secret or len(secret) < 16 or not signature_b64 or not nonce:
        return False
    expected = sign_replica_request(
        secret, method=method, path=path, timestamp_ms=timestamp_ms, nonce=nonce, body_bytes=body_bytes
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


class EphemeralNonceCache:
    """In-memory TTL replay cache for replica request nonces."""

    def __init__(self, ttl_seconds: int = 120, max_entries: int = 16384) -> None:
        self._ttl_ms = ttl_seconds * 1000
        self._max = max_entries
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}

    def check_and_record(self, nonce: str) -> bool:
        if not nonce or len(nonce) > 128:
            return False
        now = int(time.time() * 1000)
        with self._lock:
            if len(self._seen) >= self._max:
                expired = [k for k, v in self._seen.items() if v < now]
                for k in expired:
                    del self._seen[k]
                if len(self._seen) >= self._max:
                    return False
            if nonce in self._seen and self._seen[nonce] >= now:
                return False
            self._seen[nonce] = now + self._ttl_ms
            return True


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
