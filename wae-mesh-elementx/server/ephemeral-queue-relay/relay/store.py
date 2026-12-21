# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any

from .security import (
    ED25519_BACKEND,
    canonical_ack_string_v2,
    canonical_device_binding_v2,
    canonical_revocation_v2,
    decode_fixed_b64,
    key_fingerprint_sha256,
    normalize_and_validate_username,
    verify_ed25519_raw,
)


def now_ms() -> int:
    return int(time.time() * 1000)


def hash_secret(value: str, salt_hex: str) -> str:
    return hashlib.sha256(f"{salt_hex}:{value}".encode("utf-8")).hexdigest()


def _harden_file_permissions(path: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        candidate = f"{path}{suffix}"
        if os.path.exists(candidate):
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass


class QueueError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class CapacityExceededError(QueueError):
    def __init__(self, message: str):
        super().__init__(message, status_code=507)


class AuthError(QueueError):
    def __init__(self, message: str = "Unauthorized", status_code: int = 401):
        super().__init__(message, status_code=status_code)


class ConflictError(QueueError):
    def __init__(self, message: str):
        super().__init__(message, status_code=409)


@dataclass(frozen=True)
class EnqueueResult:
    message_id: str
    recipient_device_id: str
    ciphertext_sha256: str
    expires_at_ms: int
    status: str


@dataclass(frozen=True)
class AckResult:
    message_id: str
    recipient_device_id: str
    deleted: bool
    status: str


class SqliteWalQueueStore:
    """Crash-durable SQLite WAL queue with permanent identities, Ed25519 ACKs, revocation & recovery."""

    def __init__(
        self,
        db_path: str,
        *,
        max_pending_messages: int,
        max_pending_bytes: int,
        max_payload_bytes: int,
        tombstone_ttl_seconds: int,
    ) -> None:
        self._db_path = db_path
        self._max_pending_messages = max_pending_messages
        self._max_pending_bytes = max_pending_bytes
        self._max_payload_bytes = max_payload_bytes
        self._tombstone_ttl_ms = tombstone_ttl_seconds * 1000
        self._lock = threading.RLock()
        self._delivered_total = 0
        self._expired_purged_total = 0

        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

        self._conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        _harden_file_permissions(self._db_path)

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA temp_store=MEMORY;")
            self._conn.execute("PRAGMA secure_delete=ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    username TEXT PRIMARY KEY NOT NULL,
                    identity_ed25519_pubkey_b64 TEXT NOT NULL,
                    recovery_salt TEXT NOT NULL,
                    recovery_hash TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    username TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    token_salt TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    x25519_pubkey_b64 TEXT NOT NULL,
                    ed25519_ack_pubkey_b64 TEXT NOT NULL,
                    device_key_signature_b64 TEXT NOT NULL,
                    authorized_by TEXT NOT NULL DEFAULT 'root_key',
                    created_at_ms INTEGER NOT NULL,
                    revoked_at_ms INTEGER,
                    revoked_reason TEXT,
                    PRIMARY KEY (username, device_id),
                    FOREIGN KEY (username) REFERENCES accounts(username)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queued_messages (
                    message_id TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    recipient_device_id TEXT NOT NULL,
                    sender_username TEXT NOT NULL,
                    sender_device_id TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    eph_pubkey_b64 TEXT NOT NULL,
                    ciphertext_sha256 TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    lease_until_ms INTEGER NOT NULL DEFAULT 0,
                    delivery_attempts INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (message_id, recipient_device_id)
                );
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_queue_recipient
                ON queued_messages (recipient_username, recipient_device_id, expires_at_ms, created_at_ms);
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ack_tombstones (
                    message_id TEXT NOT NULL,
                    recipient_device_id TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (message_id, recipient_device_id)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS used_nonces (
                    scope TEXT NOT NULL,
                    username TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (scope, username, device_id, nonce)
                );
                """
            )

    def check_username_availability(self, raw_username: str) -> dict[str, Any]:
        username, valid, reason = normalize_and_validate_username(raw_username)
        if not valid:
            return {"username": username, "valid": False, "available": False, "reason": reason}
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM accounts WHERE username=?", (username,)).fetchone()
        return {
            "username": username,
            "valid": True,
            "available": row is None,
            "reason": "available" if row is None else "already_taken_permanently",
        }

    def _validate_device_keys(
        self,
        *,
        username: str,
        device_id: str,
        auth_token: str,
        x25519_pubkey_b64: str,
        ed25519_ack_pubkey_b64: str,
    ) -> None:
        if not device_id or len(device_id) > 64:
            raise QueueError("device_id must be 1..64 characters")
        if len(auth_token) < 16:
            raise QueueError("auth_token must be at least 16 characters")
        if decode_fixed_b64(x25519_pubkey_b64, 32) is None:
            raise QueueError("x25519_pubkey_b64 must be a valid base64-encoded 32-byte X25519 public key")
        if decode_fixed_b64(ed25519_ack_pubkey_b64, 32) is None:
            raise QueueError("ed25519_ack_pubkey_b64 must be a valid base64-encoded 32-byte Ed25519 public key")

    def _validate_recovery_commitment(self, commitment_sha256: str) -> str:
        c = commitment_sha256.strip().lower()
        if len(c) != 64 or any(ch not in "0123456789abcdef" for ch in c):
            raise QueueError("recovery_commitment_sha256 must be a 64-char lowercase hex SHA-256 commitment")
        return c

    def register_identity(
        self,
        *,
        raw_username: str,
        identity_ed25519_pubkey_b64: str,
        recovery_commitment_sha256: str,
        device_id: str,
        auth_token: str,
        x25519_pubkey_b64: str,
        ed25519_ack_pubkey_b64: str,
        device_key_signature_b64: str,
    ) -> dict[str, Any]:
        username, valid, reason = normalize_and_validate_username(raw_username)
        if not valid:
            raise QueueError(reason, status_code=400)
        raw_id_pub = decode_fixed_b64(identity_ed25519_pubkey_b64, 32)
        if raw_id_pub is None:
            raise QueueError("identity_ed25519_pubkey_b64 must be a valid base64-encoded 32-byte Ed25519 public key")
        rec_commit = self._validate_recovery_commitment(recovery_commitment_sha256)
        self._validate_device_keys(
            username=username,
            device_id=device_id,
            auth_token=auth_token,
            x25519_pubkey_b64=x25519_pubkey_b64,
            ed25519_ack_pubkey_b64=ed25519_ack_pubkey_b64,
        )
        binding_msg = canonical_device_binding_v2(
            username=username,
            device_id=device_id,
            x25519_pubkey_b64=x25519_pubkey_b64,
            ed25519_ack_pubkey_b64=ed25519_ack_pubkey_b64,
        )
        if not verify_ed25519_raw(identity_ed25519_pubkey_b64, binding_msg, device_key_signature_b64):
            raise AuthError("Invalid root Ed25519 device binding signature", status_code=401)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute("SELECT 1 FROM accounts WHERE username=?", (username,)).fetchone()
                if existing is not None:
                    raise ConflictError("Username is already permanently claimed")
                rec_salt = secrets.token_hex(16)
                tok_salt = secrets.token_hex(16)
                ts = now_ms()
                self._conn.execute(
                    "INSERT INTO accounts (username, identity_ed25519_pubkey_b64, recovery_salt, recovery_hash, created_at_ms) VALUES (?, ?, ?, ?, ?)",
                    (username, identity_ed25519_pubkey_b64, rec_salt, hash_secret(rec_commit, rec_salt), ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO devices (
                        username, device_id, token_salt, token_hash,
                        x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64,
                        authorized_by, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'root_key', ?)
                    """,
                    (
                        username, device_id, tok_salt, hash_secret(auth_token, tok_salt),
                        x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64, ts,
                    ),
                )
                self._conn.execute("COMMIT;")
                _harden_file_permissions(self._db_path)
                return {
                    "username": username,
                    "device_id": device_id,
                    "identity_fingerprint_sha256": key_fingerprint_sha256(raw_id_pub),
                    "permanent": True,
                    "created": True,
                }
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def register_device(
        self,
        *,
        raw_username: str,
        device_id: str,
        auth_token: str,
        x25519_pubkey_b64: str,
        ed25519_ack_pubkey_b64: str,
        device_key_signature_b64: str,
        max_active_devices: int = 5,
    ) -> dict[str, Any]:
        username, valid, reason = normalize_and_validate_username(raw_username)
        if not valid:
            raise QueueError(reason, status_code=400)
        self._validate_device_keys(
            username=username,
            device_id=device_id,
            auth_token=auth_token,
            x25519_pubkey_b64=x25519_pubkey_b64,
            ed25519_ack_pubkey_b64=ed25519_ack_pubkey_b64,
        )

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                acct = self._conn.execute(
                    "SELECT identity_ed25519_pubkey_b64 FROM accounts WHERE username=?",
                    (username,),
                ).fetchone()
                if acct is None:
                    raise QueueError("Account does not exist; call /v1/identities/register first", status_code=404)
                binding_msg = canonical_device_binding_v2(
                    username=username,
                    device_id=device_id,
                    x25519_pubkey_b64=x25519_pubkey_b64,
                    ed25519_ack_pubkey_b64=ed25519_ack_pubkey_b64,
                )
                if not verify_ed25519_raw(acct["identity_ed25519_pubkey_b64"], binding_msg, device_key_signature_b64):
                    raise AuthError("Device registration must be signed by account root Ed25519 key", status_code=401)

                existing = self._conn.execute(
                    "SELECT token_salt, token_hash, revoked_at_ms FROM devices WHERE username=? AND device_id=?",
                    (username, device_id),
                ).fetchone()
                if existing is not None:
                    if existing["revoked_at_ms"] is not None:
                        raise AuthError("Device ID was permanently revoked and cannot be re-registered", status_code=403)
                    ok = hmac.compare_digest(existing["token_hash"], hash_secret(auth_token, existing["token_salt"]))
                    self._conn.execute("COMMIT;")
                    if not ok:
                        raise ConflictError("Device already registered with different credentials")
                    return {"username": username, "device_id": device_id, "created": False, "authorized_by": "root_key"}

                if max_active_devices > 0:
                    active_cnt = int(
                        self._conn.execute(
                            "SELECT COUNT(*) FROM devices WHERE username=? AND revoked_at_ms IS NULL",
                            (username,),
                        ).fetchone()[0]
                    )
                    if active_cnt >= max_active_devices:
                        raise QueueError(f"Active device quota exceeded (max {max_active_devices})", status_code=429)

                tok_salt = secrets.token_hex(16)
                self._conn.execute(
                    """
                    INSERT INTO devices (
                        username, device_id, token_salt, token_hash,
                        x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64,
                        authorized_by, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'root_key', ?)
                    """,
                    (
                        username, device_id, tok_salt, hash_secret(auth_token, tok_salt),
                        x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64, now_ms(),
                    ),
                )
                self._conn.execute("COMMIT;")
                return {"username": username, "device_id": device_id, "created": True, "authorized_by": "root_key"}
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_public_key_bundle(self, raw_username: str) -> dict[str, Any]:
        username, valid, reason = normalize_and_validate_username(raw_username)
        if not valid:
            raise QueueError(reason, status_code=400)
        with self._lock:
            acct = self._conn.execute(
                "SELECT username, identity_ed25519_pubkey_b64, created_at_ms FROM accounts WHERE username=?",
                (username,),
            ).fetchone()
            if acct is None:
                raise QueueError("Identity not found", status_code=404)
            rows = self._conn.execute(
                """
                SELECT device_id, x25519_pubkey_b64, ed25519_ack_pubkey_b64,
                       device_key_signature_b64, authorized_by, created_at_ms
                FROM devices
                WHERE username=? AND revoked_at_ms IS NULL
                ORDER BY created_at_ms ASC
                """,
                (username,),
            ).fetchall()
        id_raw = decode_fixed_b64(acct["identity_ed25519_pubkey_b64"], 32) or b""
        devices = []
        for r in rows:
            x_raw = decode_fixed_b64(r["x25519_pubkey_b64"], 32) or b""
            devices.append({
                "device_id": r["device_id"],
                "x25519_pubkey_b64": r["x25519_pubkey_b64"],
                "x25519_fingerprint_sha256": key_fingerprint_sha256(x_raw),
                "ed25519_ack_pubkey_b64": r["ed25519_ack_pubkey_b64"],
                "device_key_signature_b64": r["device_key_signature_b64"],
                "authorized_by": r["authorized_by"],
                "created_at_ms": int(r["created_at_ms"]),
            })
        return {
            "username": acct["username"],
            "identity_ed25519_pubkey_b64": acct["identity_ed25519_pubkey_b64"],
            "identity_fingerprint_sha256": key_fingerprint_sha256(id_raw),
            "devices": devices,
        }

    def get_account_created_at_ms(self, raw_username: str) -> int | None:
        username, valid, _ = normalize_and_validate_username(raw_username)
        if not valid:
            return None
        with self._lock:
            row = self._conn.execute("SELECT created_at_ms FROM accounts WHERE username=?", (username,)).fetchone()
            return int(row["created_at_ms"]) if row is not None else None

    def list_devices_for_moderation(self, raw_username: str) -> list[dict[str, Any]]:
        """Return active and revoked device metadata for moderation review (no token hashes or secrets)."""
        username, valid, _ = normalize_and_validate_username(raw_username)
        if not valid:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT device_id, authorized_by, created_at_ms, revoked_at_ms, revoked_reason
                FROM devices
                WHERE username=?
                ORDER BY created_at_ms ASC
                """,
                (username,),
            ).fetchall()
        return [
            {
                "device_id": r["device_id"],
                "authorized_by": r["authorized_by"],
                "created_at_ms": int(r["created_at_ms"]),
                "revoked": r["revoked_at_ms"] is not None,
                "revoked_at_ms": int(r["revoked_at_ms"]) if r["revoked_at_ms"] is not None else None,
                "revoked_reason": r["revoked_reason"],
            }
            for r in rows
        ]

    def search_accounts(self, query: str = "", *, limit: int = 25) -> list[dict[str, Any]]:
        """Search registered accounts for moderator review using parameterized LIKE (zero secrets)."""
        lim = max(1, min(100, int(limit)))
        clean = query.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{clean}%"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT a.username, a.identity_ed25519_pubkey_b64, a.created_at_ms,
                       SUM(CASE WHEN d.revoked_at_ms IS NULL AND d.device_id IS NOT NULL THEN 1 ELSE 0 END) AS active_devices,
                       SUM(CASE WHEN d.revoked_at_ms IS NOT NULL THEN 1 ELSE 0 END) AS revoked_devices
                FROM accounts a
                LEFT JOIN devices d ON d.username = a.username
                WHERE a.username LIKE ? ESCAPE '\\'
                GROUP BY a.username
                ORDER BY a.created_at_ms DESC
                LIMIT ?
                """,
                (pattern, lim),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            raw = decode_fixed_b64(r["identity_ed25519_pubkey_b64"], 32) or b""
            out.append({
                "username": str(r["username"]),
                "created_at_ms": int(r["created_at_ms"]),
                "identity_fingerprint_sha256": key_fingerprint_sha256(raw),
                "active_devices": int(r["active_devices"] or 0),
                "revoked_devices": int(r["revoked_devices"] or 0),
            })
        return out

    def is_existing_message_id(self, message_id: str, recipient_device_id: str) -> bool:
        with self._lock:
            if self._conn.execute(
                "SELECT 1 FROM queued_messages WHERE message_id=? AND recipient_device_id=?",
                (message_id, recipient_device_id),
            ).fetchone() is not None:
                return True
            if self._conn.execute(
                "SELECT 1 FROM ack_tombstones WHERE message_id=? AND recipient_device_id=?",
                (message_id, recipient_device_id),
            ).fetchone() is not None:
                return True
            return False

    def verify_device_token(self, raw_username: str, device_id: str, auth_token: str) -> bool:
        if not auth_token or not device_id:
            return False
        username, valid, _ = normalize_and_validate_username(raw_username)
        if not valid:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT token_salt, token_hash, revoked_at_ms FROM devices WHERE username=? AND device_id=?",
                (username, device_id),
            ).fetchone()
            if row is None:
                return False
            if row["revoked_at_ms"] is not None:
                raise AuthError("Device has been permanently revoked", status_code=403)
            return hmac.compare_digest(row["token_hash"], hash_secret(auth_token, row["token_salt"]))

    def revoke_device(
        self,
        *,
        raw_username: str,
        target_device_id: str,
        reason: str,
        timestamp_ms: int,
        nonce: str,
        signature_b64: str,
        max_skew_seconds: int = 300,
    ) -> dict[str, Any]:
        username, valid, err = normalize_and_validate_username(raw_username)
        if not valid:
            raise QueueError(err, status_code=400)
        if not target_device_id or not nonce or not signature_b64 or timestamp_ms <= 0:
            raise AuthError("Signed root-key revocation required", status_code=401)
        clean_reason = reason.strip()[:64] or "user_revoked"
        cur_ts = now_ms()
        if abs(cur_ts - timestamp_ms) > max_skew_seconds * 1000:
            raise AuthError("Revocation timestamp outside freshness window", status_code=401)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                acct = self._conn.execute(
                    "SELECT identity_ed25519_pubkey_b64 FROM accounts WHERE username=?",
                    (username,),
                ).fetchone()
                if acct is None:
                    raise QueueError("Identity not found", status_code=404)
                msg = canonical_revocation_v2(
                    username=username,
                    device_id=target_device_id,
                    reason=clean_reason,
                    timestamp_ms=timestamp_ms,
                    nonce=nonce,
                )
                if not verify_ed25519_raw(acct["identity_ed25519_pubkey_b64"], msg, signature_b64):
                    raise AuthError("Invalid root Ed25519 revocation signature", status_code=401)
                used = self._conn.execute(
                    "SELECT 1 FROM used_nonces WHERE scope='revoke' AND username=? AND device_id=? AND nonce=?",
                    (username, target_device_id, nonce),
                ).fetchone()
                if used is not None:
                    raise ConflictError("Revocation nonce already used")

                dev = self._conn.execute(
                    "SELECT revoked_at_ms FROM devices WHERE username=? AND device_id=?",
                    (username, target_device_id),
                ).fetchone()
                if dev is None:
                    raise QueueError("Target device not found", status_code=404)

                self._conn.execute(
                    "INSERT INTO used_nonces (scope, username, device_id, nonce, expires_at_ms) VALUES ('revoke', ?, ?, ?, ?)",
                    (username, target_device_id, nonce, cur_ts + max_skew_seconds * 2000),
                )
                purged = 0
                if dev["revoked_at_ms"] is None:
                    self._conn.execute(
                        "UPDATE devices SET revoked_at_ms=?, revoked_reason=? WHERE username=? AND device_id=?",
                        (cur_ts, clean_reason, username, target_device_id),
                    )
                    purged = int(
                        self._conn.execute(
                            "DELETE FROM queued_messages WHERE recipient_username=? AND recipient_device_id=?",
                            (username, target_device_id),
                        ).rowcount or 0
                    )
                self._conn.execute("COMMIT;")
                return {
                    "username": username,
                    "device_id": target_device_id,
                    "revoked": True,
                    "queued_messages_purged": purged,
                }
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def recover_account_with_code(
        self,
        *,
        raw_username: str,
        recovery_commitment_sha256: str,
        new_recovery_commitment_sha256: str,
        new_device_id: str,
        new_auth_token: str,
        new_x25519_pubkey_b64: str,
        new_ed25519_ack_pubkey_b64: str,
        device_key_signature_b64: str = "",
        revoke_device_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        username, valid, err = normalize_and_validate_username(raw_username)
        if not valid:
            raise QueueError(err, status_code=400)
        provided_commit = self._validate_recovery_commitment(recovery_commitment_sha256)
        next_commit = self._validate_recovery_commitment(new_recovery_commitment_sha256)
        if hmac.compare_digest(provided_commit, next_commit):
            raise QueueError("New recovery commitment must rotate to a fresh code")
        self._validate_device_keys(
            username=username,
            device_id=new_device_id,
            auth_token=new_auth_token,
            x25519_pubkey_b64=new_x25519_pubkey_b64,
            ed25519_ack_pubkey_b64=new_ed25519_ack_pubkey_b64,
        )

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                acct = self._conn.execute(
                    "SELECT identity_ed25519_pubkey_b64, recovery_salt, recovery_hash FROM accounts WHERE username=?",
                    (username,),
                ).fetchone()
                if acct is None:
                    raise AuthError("Invalid recovery credentials", status_code=401)
                if not hmac.compare_digest(acct["recovery_hash"], hash_secret(provided_commit, acct["recovery_salt"])):
                    raise AuthError("Invalid recovery credentials", status_code=401)

                authorized_by = "recovery_code"
                if device_key_signature_b64:
                    binding_msg = canonical_device_binding_v2(
                        username=username,
                        device_id=new_device_id,
                        x25519_pubkey_b64=new_x25519_pubkey_b64,
                        ed25519_ack_pubkey_b64=new_ed25519_ack_pubkey_b64,
                    )
                    if verify_ed25519_raw(acct["identity_ed25519_pubkey_b64"], binding_msg, device_key_signature_b64):
                        authorized_by = "root_key"

                existing = self._conn.execute(
                    "SELECT 1 FROM devices WHERE username=? AND device_id=?",
                    (username, new_device_id),
                ).fetchone()
                if existing is not None:
                    raise ConflictError("new_device_id already exists")

                cur_ts = now_ms()
                revoked_count = 0
                purged_count = 0
                for old_dev in revoke_device_ids or []:
                    old_dev = str(old_dev).strip()
                    if not old_dev:
                        continue
                    cur = self._conn.execute(
                        "UPDATE devices SET revoked_at_ms=?, revoked_reason='account_recovery' WHERE username=? AND device_id=? AND revoked_at_ms IS NULL",
                        (cur_ts, username, old_dev),
                    )
                    revoked_count += int(cur.rowcount or 0)
                    purged_count += int(
                        self._conn.execute(
                            "DELETE FROM queued_messages WHERE recipient_username=? AND recipient_device_id=?",
                            (username, old_dev),
                        ).rowcount or 0
                    )

                # Rotate single-use recovery code atomically.
                new_rec_salt = secrets.token_hex(16)
                self._conn.execute(
                    "UPDATE accounts SET recovery_salt=?, recovery_hash=? WHERE username=?",
                    (new_rec_salt, hash_secret(next_commit, new_rec_salt), username),
                )
                tok_salt = secrets.token_hex(16)
                self._conn.execute(
                    """
                    INSERT INTO devices (
                        username, device_id, token_salt, token_hash,
                        x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64,
                        authorized_by, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username, new_device_id, tok_salt, hash_secret(new_auth_token, tok_salt),
                        new_x25519_pubkey_b64, new_ed25519_ack_pubkey_b64, device_key_signature_b64,
                        authorized_by, cur_ts,
                    ),
                )
                self._conn.execute("COMMIT;")
                return {
                    "username": username,
                    "new_device_id": new_device_id,
                    "authorized_by": authorized_by,
                    "revoked_devices": revoked_count,
                    "queued_messages_purged": purged_count,
                    "recovery_code_rotated": True,
                    "peer_reverification_required": authorized_by != "root_key",
                }
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def enqueue(
        self,
        *,
        message_id: str,
        sender_username: str,
        sender_device_id: str,
        recipient_username: str,
        recipient_device_id: str,
        ciphertext_b64: str,
        nonce_b64: str,
        eph_pubkey_b64: str,
        ttl_seconds: int,
    ) -> EnqueueResult:
        try:
            raw_ct = base64.b64decode(ciphertext_b64, validate=True)
            base64.b64decode(nonce_b64, validate=True)
        except Exception as exc:
            raise QueueError("Invalid base64 encoding for ciphertext or nonce") from exc
        if decode_fixed_b64(eph_pubkey_b64, 32) is None:
            raise QueueError("eph_pubkey_b64 must be a valid 32-byte X25519 ephemeral public key")

        payload_bytes = len(raw_ct)
        if payload_bytes == 0 or payload_bytes > self._max_payload_bytes:
            raise QueueError(f"Ciphertext payload size out of bounds (1..{self._max_payload_bytes} bytes)")

        ct_sha256 = hashlib.sha256(raw_ct).hexdigest()
        cur_ts = now_ms()
        expires_at_ms = cur_ts + ttl_seconds * 1000

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                rec_dev = self._conn.execute(
                    "SELECT revoked_at_ms FROM devices WHERE username=? AND device_id=?",
                    (recipient_username, recipient_device_id),
                ).fetchone()
                if rec_dev is None:
                    raise QueueError("Recipient device is not registered", status_code=404)
                if rec_dev["revoked_at_ms"] is not None:
                    raise AuthError("Recipient device has been revoked; refusing enqueue", status_code=403)

                tomb = self._conn.execute(
                    "SELECT expires_at_ms FROM ack_tombstones WHERE message_id=? AND recipient_device_id=? AND expires_at_ms > ?",
                    (message_id, recipient_device_id, cur_ts),
                ).fetchone()
                if tomb is not None:
                    self._conn.execute("COMMIT;")
                    return EnqueueResult(message_id, recipient_device_id, ct_sha256, int(tomb["expires_at_ms"]), "already_delivered")

                existing = self._conn.execute(
                    "SELECT ciphertext_sha256, expires_at_ms FROM queued_messages WHERE message_id=? AND recipient_device_id=?",
                    (message_id, recipient_device_id),
                ).fetchone()
                if existing is not None:
                    self._conn.execute("COMMIT;")
                    if not hmac.compare_digest(existing["ciphertext_sha256"], ct_sha256):
                        raise ConflictError("message_id already queued with different ciphertext")
                    return EnqueueResult(message_id, recipient_device_id, ct_sha256, int(existing["expires_at_ms"]), "duplicate")

                stats = self._conn.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(SUM(payload_bytes), 0) AS bytes FROM queued_messages WHERE expires_at_ms > ?",
                    (cur_ts,),
                ).fetchone()
                if int(stats["cnt"]) >= self._max_pending_messages:
                    raise CapacityExceededError("Relay message capacity exceeded")
                if int(stats["bytes"]) + payload_bytes > self._max_pending_bytes:
                    raise CapacityExceededError("Relay byte capacity exceeded")

                self._conn.execute(
                    """
                    INSERT INTO queued_messages (
                        message_id, recipient_username, recipient_device_id,
                        sender_username, sender_device_id,
                        ciphertext_b64, nonce_b64, eph_pubkey_b64,
                        ciphertext_sha256, payload_bytes, created_at_ms, expires_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        message_id, recipient_username, recipient_device_id,
                        sender_username, sender_device_id,
                        ciphertext_b64, nonce_b64, eph_pubkey_b64,
                        ct_sha256, payload_bytes, cur_ts, expires_at_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
                _harden_file_permissions(self._db_path)
                return EnqueueResult(message_id, recipient_device_id, ct_sha256, expires_at_ms, "queued")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def fetch_pending(
        self,
        *,
        recipient_username: str,
        recipient_device_id: str,
        limit: int,
        lease_seconds: int,
    ) -> list[dict[str, Any]]:
        cur_ts = now_ms()
        lease_until = cur_ts + max(0, lease_seconds) * 1000
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                rows = self._conn.execute(
                    """
                    SELECT message_id, sender_username, sender_device_id, recipient_username, recipient_device_id,
                           ciphertext_b64, nonce_b64, eph_pubkey_b64, ciphertext_sha256,
                           created_at_ms, expires_at_ms, delivery_attempts
                    FROM queued_messages
                    WHERE recipient_username=? AND recipient_device_id=?
                      AND expires_at_ms > ? AND lease_until_ms <= ?
                    ORDER BY created_at_ms ASC
                    LIMIT ?
                    """,
                    (recipient_username, recipient_device_id, cur_ts, cur_ts, limit),
                ).fetchall()
                messages: list[dict[str, Any]] = []
                for r in rows:
                    attempts = int(r["delivery_attempts"]) + 1
                    self._conn.execute(
                        "UPDATE queued_messages SET lease_until_ms=?, delivery_attempts=? WHERE message_id=? AND recipient_device_id=?",
                        (lease_until, attempts, r["message_id"], r["recipient_device_id"]),
                    )
                    messages.append({
                        "message_id": r["message_id"],
                        "sender_username": r["sender_username"],
                        "sender_device_id": r["sender_device_id"],
                        "recipient_username": r["recipient_username"],
                        "recipient_device_id": r["recipient_device_id"],
                        "ciphertext_b64": r["ciphertext_b64"],
                        "nonce_b64": r["nonce_b64"],
                        "eph_pubkey_b64": r["eph_pubkey_b64"],
                        "ciphertext_sha256": r["ciphertext_sha256"],
                        "created_at_ms": int(r["created_at_ms"]),
                        "expires_at_ms": int(r["expires_at_ms"]),
                        "delivery_attempts": attempts,
                    })
                self._conn.execute("COMMIT;")
                return messages
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def acknowledge_and_delete(
        self,
        *,
        message_id: str,
        recipient_username: str,
        recipient_device_id: str,
        ciphertext_sha256: str,
        ack_signature_b64: str,
        ack_timestamp_ms: int,
        ack_nonce: str,
        max_skew_seconds: int = 300,
    ) -> AckResult:
        """Delete queued ciphertext ONLY after verifying a fresh, non-replayed Ed25519 device signature."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur_ts = now_ms()
                if not ack_signature_b64 or not ack_nonce or ack_timestamp_ms <= 0:
                    raise AuthError("Ed25519 signed ACK required (ack_signature_b64, ack_timestamp_ms, ack_nonce)", status_code=401)
                if abs(cur_ts - ack_timestamp_ms) > max_skew_seconds * 1000:
                    raise AuthError("Signed ACK timestamp outside freshness window", status_code=401)

                dev = self._conn.execute(
                    "SELECT ed25519_ack_pubkey_b64, revoked_at_ms FROM devices WHERE username=? AND device_id=?",
                    (recipient_username, recipient_device_id),
                ).fetchone()
                if dev is None:
                    raise AuthError("Device not registered; message retained", status_code=401)
                if dev["revoked_at_ms"] is not None:
                    raise AuthError("Device revoked; ACK rejected", status_code=403)

                ack_msg = canonical_ack_string_v2(
                    message_id=message_id,
                    recipient_username=recipient_username,
                    recipient_device_id=recipient_device_id,
                    ciphertext_sha256=ciphertext_sha256,
                    timestamp_ms=ack_timestamp_ms,
                    nonce=ack_nonce,
                )
                if not verify_ed25519_raw(dev["ed25519_ack_pubkey_b64"], ack_msg, ack_signature_b64):
                    raise AuthError("Invalid Ed25519 ACK signature; message retained", status_code=401)

                used = self._conn.execute(
                    "SELECT 1 FROM used_nonces WHERE scope='ack' AND username=? AND device_id=? AND nonce=?",
                    (recipient_username, recipient_device_id, ack_nonce),
                ).fetchone()
                if used is not None:
                    raise ConflictError("ACK nonce already used (replay rejected); message retained")

                row = self._conn.execute(
                    "SELECT recipient_username, ciphertext_sha256, expires_at_ms FROM queued_messages WHERE message_id=? AND recipient_device_id=?",
                    (message_id, recipient_device_id),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT;")
                    return AckResult(message_id, recipient_device_id, False, "already_deleted")
                if row["recipient_username"] != recipient_username:
                    raise AuthError("Recipient mismatch; message retained")
                if not hmac.compare_digest(row["ciphertext_sha256"], ciphertext_sha256):
                    raise ConflictError("ACK ciphertext_sha256 mismatch; message retained")

                self._conn.execute(
                    "INSERT INTO used_nonces (scope, username, device_id, nonce, expires_at_ms) VALUES ('ack', ?, ?, ?, ?)",
                    (recipient_username, recipient_device_id, ack_nonce, cur_ts + max_skew_seconds * 2000),
                )
                tomb_exp = max(cur_ts + self._tombstone_ttl_ms, int(row["expires_at_ms"]))
                self._conn.execute(
                    "INSERT OR REPLACE INTO ack_tombstones (message_id, recipient_device_id, expires_at_ms) VALUES (?, ?, ?)",
                    (message_id, recipient_device_id, tomb_exp),
                )
                self._conn.execute(
                    "DELETE FROM queued_messages WHERE message_id=? AND recipient_device_id=?",
                    (message_id, recipient_device_id),
                )
                self._delivered_total += 1
                self._conn.execute("COMMIT;")
                return AckResult(message_id, recipient_device_id, True, "deleted")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def sweep_expired(self) -> dict[str, int]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur_ts = now_ms()
                m = int(self._conn.execute("DELETE FROM queued_messages WHERE expires_at_ms <= ?", (cur_ts,)).rowcount or 0)
                t = int(self._conn.execute("DELETE FROM ack_tombstones WHERE expires_at_ms <= ?", (cur_ts,)).rowcount or 0)
                n = int(self._conn.execute("DELETE FROM used_nonces WHERE expires_at_ms <= ?", (cur_ts,)).rowcount or 0)
                self._expired_purged_total += m
                self._conn.execute("COMMIT;")
                return {"messages_purged": m, "tombstones_purged": t, "nonces_purged": n}
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def export_snapshot(self) -> dict[str, Any]:
        with self._lock:
            cur_ts = now_ms()
            accounts = [dict(r) for r in self._conn.execute("SELECT * FROM accounts").fetchall()]
            devices = [dict(r) for r in self._conn.execute("SELECT * FROM devices").fetchall()]
            messages = [dict(r) for r in self._conn.execute("SELECT * FROM queued_messages WHERE expires_at_ms > ?", (cur_ts,)).fetchall()]
            tombstones = [dict(r) for r in self._conn.execute("SELECT * FROM ack_tombstones WHERE expires_at_ms > ?", (cur_ts,)).fetchall()]
            payload = {"version": 3, "exported_at_ms": cur_ts, "accounts": accounts, "devices": devices, "messages": messages, "tombstones": tombstones}
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return {"payload": payload, "sha256": hashlib.sha256(canonical).hexdigest()}

    def import_snapshot(self, snapshot: dict[str, Any]) -> dict[str, int]:
        payload = snapshot.get("payload")
        digest = str(snapshot.get("sha256", "")).lower()
        if not isinstance(payload, dict) or not digest:
            raise QueueError("Snapshot requires payload object and sha256 digest")
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), digest):
            raise QueueError("Snapshot integrity checksum mismatch")

        cur_ts = now_ms()
        imp_a = imp_d = imp_m = imp_t = 0
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                for a in payload.get("accounts", []):
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO accounts (username, identity_ed25519_pubkey_b64, recovery_salt, recovery_hash, created_at_ms) VALUES (?, ?, ?, ?, ?)",
                        (a["username"], a["identity_ed25519_pubkey_b64"], a["recovery_salt"], a["recovery_hash"], int(a["created_at_ms"])),
                    )
                    imp_a += int(cur.rowcount or 0)
                for d in payload.get("devices", []):
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO devices (
                            username, device_id, token_salt, token_hash,
                            x25519_pubkey_b64, ed25519_ack_pubkey_b64, device_key_signature_b64,
                            authorized_by, created_at_ms, revoked_at_ms, revoked_reason
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            d["username"], d["device_id"], d["token_salt"], d["token_hash"],
                            d["x25519_pubkey_b64"], d["ed25519_ack_pubkey_b64"], d["device_key_signature_b64"],
                            d.get("authorized_by", "root_key"), int(d["created_at_ms"]),
                            d.get("revoked_at_ms"), d.get("revoked_reason"),
                        ),
                    )
                    imp_d += int(cur.rowcount or 0)
                for tb in payload.get("tombstones", []):
                    if int(tb["expires_at_ms"]) <= cur_ts:
                        continue
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO ack_tombstones (message_id, recipient_device_id, expires_at_ms) VALUES (?, ?, ?)",
                        (tb["message_id"], tb["recipient_device_id"], int(tb["expires_at_ms"])),
                    )
                    imp_t += int(cur.rowcount or 0)
                    self._conn.execute("DELETE FROM queued_messages WHERE message_id=? AND recipient_device_id=?", (tb["message_id"], tb["recipient_device_id"]))
                for m in payload.get("messages", []):
                    if int(m["expires_at_ms"]) <= cur_ts:
                        continue
                    tomb = self._conn.execute(
                        "SELECT 1 FROM ack_tombstones WHERE message_id=? AND recipient_device_id=? AND expires_at_ms > ?",
                        (m["message_id"], m["recipient_device_id"], cur_ts),
                    ).fetchone()
                    if tomb is not None:
                        continue
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO queued_messages (
                            message_id, recipient_username, recipient_device_id,
                            sender_username, sender_device_id,
                            ciphertext_b64, nonce_b64, eph_pubkey_b64,
                            ciphertext_sha256, payload_bytes, created_at_ms, expires_at_ms,
                            lease_until_ms, delivery_attempts
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            m["message_id"], m["recipient_username"], m["recipient_device_id"],
                            m["sender_username"], m["sender_device_id"],
                            m["ciphertext_b64"], m["nonce_b64"], m["eph_pubkey_b64"],
                            m["ciphertext_sha256"], int(m["payload_bytes"]), int(m["created_at_ms"]),
                            int(m["expires_at_ms"]), int(m.get("lease_until_ms", 0)), int(m.get("delivery_attempts", 0)),
                        ),
                    )
                    imp_m += int(cur.rowcount or 0)
                self._conn.execute("COMMIT;")
                return {"accounts_imported": imp_a, "devices_imported": imp_d, "messages_imported": imp_m, "tombstones_imported": imp_t}
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def health_stats(self) -> dict[str, Any]:
        with self._lock:
            cur_ts = now_ms()
            jm = self._conn.execute("PRAGMA journal_mode;").fetchone()[0]
            stats = self._conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(payload_bytes), 0) AS bytes, MIN(created_at_ms) AS oldest FROM queued_messages WHERE expires_at_ms > ?",
                (cur_ts,),
            ).fetchone()
            cnt = int(stats["cnt"])
            bts = int(stats["bytes"])
            oldest_age = 0.0 if stats["oldest"] is None else max(0.0, (cur_ts - int(stats["oldest"])) / 1000.0)
            util = round(max(cnt / max(1, self._max_pending_messages), bts / max(1, self._max_pending_bytes)) * 100.0, 2)
            return {
                "storage_backend": "sqlite-wal",
                "journal_mode": str(jm).lower(),
                "ack_signature_scheme": "ed25519",
                "ed25519_backend": ED25519_BACKEND,
                "pending_messages": cnt,
                "pending_bytes": bts,
                "max_pending_messages": self._max_pending_messages,
                "max_pending_bytes": self._max_pending_bytes,
                "utilization_pct": util,
                "oldest_pending_age_s": round(oldest_age, 2),
                "delivered_total": self._delivered_total,
                "expired_purged_total": self._expired_purged_total,
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
