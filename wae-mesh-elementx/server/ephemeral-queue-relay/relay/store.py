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

from .security import verify_ack_hmac


def now_ms() -> int:
    return int(time.time() * 1000)


def hash_token(token: str, salt_hex: str) -> str:
    return hashlib.sha256(f"{salt_hex}:{token}".encode("utf-8")).hexdigest()


def compute_ciphertext_sha256(ciphertext_b64: str) -> str:
    raw = base64.b64decode(ciphertext_b64, validate=True)
    return hashlib.sha256(raw).hexdigest()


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
    """Crash-durable SQLite WAL ephemeral queue with 0600 permissions and signed ACKs."""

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
                CREATE TABLE IF NOT EXISTS devices (
                    username TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    token_salt TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    ack_key TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (username, device_id)
                );
                """
            )
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(devices);").fetchall()}
            if "ack_key" not in cols:
                self._conn.execute("ALTER TABLE devices ADD COLUMN ack_key TEXT NOT NULL DEFAULT '';")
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
                CREATE TABLE IF NOT EXISTS ack_nonces (
                    recipient_username TEXT NOT NULL,
                    recipient_device_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (recipient_username, recipient_device_id, nonce)
                );
                """
            )

    def register_device(self, username: str, device_id: str, auth_token: str, ack_key: str = "") -> bool:
        if not username or not device_id or len(auth_token) < 16:
            raise QueueError("username, device_id, and auth_token (>=16 chars) are required")
        effective_ack_key = ack_key.strip() if ack_key else hashlib.sha256(f"waemesh-ack:{auth_token}".encode("utf-8")).hexdigest()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    "SELECT token_salt, token_hash FROM devices WHERE username=? AND device_id=?",
                    (username, device_id),
                ).fetchone()
                if existing is not None:
                    ok = hmac.compare_digest(existing["token_hash"], hash_token(auth_token, existing["token_salt"]))
                    self._conn.execute("COMMIT;")
                    if not ok:
                        raise ConflictError("Device already registered with a different token")
                    return False
                salt = secrets.token_hex(16)
                self._conn.execute(
                    "INSERT INTO devices (username, device_id, token_salt, token_hash, ack_key, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                    (username, device_id, salt, hash_token(auth_token, salt), effective_ack_key, now_ms()),
                )
                self._conn.execute("COMMIT;")
                return True
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def verify_device_token(self, username: str, device_id: str, auth_token: str) -> bool:
        if not auth_token:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT token_salt, token_hash FROM devices WHERE username=? AND device_id=?",
                (username, device_id),
            ).fetchone()
            if row is None:
                return False
            return hmac.compare_digest(row["token_hash"], hash_token(auth_token, row["token_salt"]))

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
            if eph_pubkey_b64:
                base64.b64decode(eph_pubkey_b64, validate=True)
        except Exception as exc:
            raise QueueError("Invalid base64 encoding for ciphertext, nonce, or eph_pubkey") from exc

        payload_bytes = len(raw_ct)
        if payload_bytes == 0 or payload_bytes > self._max_payload_bytes:
            raise QueueError(f"Ciphertext payload size out of bounds (1..{self._max_payload_bytes} bytes)")

        ct_sha256 = hashlib.sha256(raw_ct).hexdigest()
        cur_ts = now_ms()
        expires_at_ms = cur_ts + ttl_seconds * 1000

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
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
        require_signed_ack: bool = False,
        ack_signature_b64: str = "",
        ack_timestamp_ms: int = 0,
        ack_nonce: str = "",
        max_skew_seconds: int = 300,
    ) -> AckResult:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur_ts = now_ms()
                if require_signed_ack:
                    if not ack_signature_b64 or not ack_nonce or ack_timestamp_ms <= 0:
                        raise AuthError("Signed ACK required (ack_signature_b64, ack_timestamp_ms, ack_nonce)", status_code=401)
                    if abs(cur_ts - ack_timestamp_ms) > max_skew_seconds * 1000:
                        raise AuthError("Signed ACK timestamp outside freshness window", status_code=401)
                    dev = self._conn.execute(
                        "SELECT ack_key FROM devices WHERE username=? AND device_id=?",
                        (recipient_username, recipient_device_id),
                    ).fetchone()
                    if dev is None or not verify_ack_hmac(
                        dev["ack_key"],
                        ack_signature_b64,
                        message_id=message_id,
                        recipient_username=recipient_username,
                        recipient_device_id=recipient_device_id,
                        ciphertext_sha256=ciphertext_sha256,
                        timestamp_ms=ack_timestamp_ms,
                        nonce=ack_nonce,
                    ):
                        raise AuthError("Invalid ACK signature; message retained", status_code=401)
                    used = self._conn.execute(
                        "SELECT 1 FROM ack_nonces WHERE recipient_username=? AND recipient_device_id=? AND nonce=?",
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

                if require_signed_ack:
                    self._conn.execute(
                        "INSERT INTO ack_nonces (recipient_username, recipient_device_id, nonce, expires_at_ms) VALUES (?, ?, ?, ?)",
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
                n = int(self._conn.execute("DELETE FROM ack_nonces WHERE expires_at_ms <= ?", (cur_ts,)).rowcount or 0)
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
            devices = [dict(r) for r in self._conn.execute("SELECT username, device_id, token_salt, token_hash, ack_key, created_at_ms FROM devices").fetchall()]
            messages = [dict(r) for r in self._conn.execute("SELECT * FROM queued_messages WHERE expires_at_ms > ?", (cur_ts,)).fetchall()]
            tombstones = [dict(r) for r in self._conn.execute("SELECT * FROM ack_tombstones WHERE expires_at_ms > ?", (cur_ts,)).fetchall()]
            payload = {"version": 2, "exported_at_ms": cur_ts, "devices": devices, "messages": messages, "tombstones": tombstones}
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
        imp_d = imp_m = imp_t = 0
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                for d in payload.get("devices", []):
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO devices (username, device_id, token_salt, token_hash, ack_key, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                        (d["username"], d["device_id"], d["token_salt"], d["token_hash"], d.get("ack_key", ""), int(d["created_at_ms"])),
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
                            m["ciphertext_b64"], m["nonce_b64"], m.get("eph_pubkey_b64", ""),
                            m["ciphertext_sha256"], int(m["payload_bytes"]), int(m["created_at_ms"]),
                            int(m["expires_at_ms"]), int(m.get("lease_until_ms", 0)), int(m.get("delivery_attempts", 0)),
                        ),
                    )
                    imp_m += int(cur.rowcount or 0)
                self._conn.execute("COMMIT;")
                return {"devices_imported": imp_d, "messages_imported": imp_m, "tombstones_imported": imp_t}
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
