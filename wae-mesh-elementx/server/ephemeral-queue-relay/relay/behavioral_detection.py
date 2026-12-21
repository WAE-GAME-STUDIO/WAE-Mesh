# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

from .abuse_policy import AbusePolicy


class BehavioralDetector:
    """Metadata-only spam, flood, and Sybil detector.

    Never decrypts or inspects plaintext message contents. Exempts idempotent retries
    and never treats shared Wi-Fi / household IPs as proof of malicious identity linkage.
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock, policy: AbusePolicy) -> None:
        self._conn = conn
        self._lock = lock
        self._policy = policy
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS behavior_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    username TEXT NOT NULL,
                    device_id TEXT NOT NULL DEFAULT '',
                    recipient_username TEXT NOT NULL DEFAULT '',
                    message_id TEXT NOT NULL DEFAULT '',
                    ciphertext_fp TEXT NOT NULL DEFAULT '',
                    ip_hash TEXT NOT NULL DEFAULT '',
                    severity REAL NOT NULL DEFAULT 1.0,
                    created_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_behavior_user_type ON behavior_events (username, event_type, created_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_behavior_ip_type ON behavior_events (ip_hash, event_type, created_at_ms);"
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def record_event(
        self,
        *,
        event_type: str,
        username: str,
        device_id: str = "",
        recipient_username: str = "",
        message_id: str = "",
        ciphertext_sha256: str = "",
        ip_hash: str = "",
        severity: float = 1.0,
        created_at_ms: int | None = None,
    ) -> None:
        ts = created_at_ms if created_at_ms is not None else int(time.time() * 1000)
        # Only store a short prefix fingerprint of already-opaque ciphertext hash (never content).
        ct_fp = ciphertext_sha256.lower()[:16] if ciphertext_sha256 else ""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO behavior_events (
                    event_type, username, device_id, recipient_username,
                    message_id, ciphertext_fp, ip_hash, severity, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_type, username, device_id, recipient_username, message_id, ct_fp, ip_hash, float(severity), ts),
            )

    def evaluate_message_behavior(
        self,
        *,
        sender_username: str,
        sender_device_id: str,
        recipient_username: str,
        message_id: str,
        ciphertext_sha256: str,
        is_new_account: bool,
        is_retry: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Analyze opaque metadata for repeat ciphertext spam & recipient fan-out.

        Idempotent retries (same message_id) never increment spam/flood signals.
        """
        if is_retry:
            return {"flagged": False, "signals": [], "retry_exempt": True}

        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        p = self._policy
        ct_fp = ciphertext_sha256.lower()[:16]
        signals: list[str] = []
        with self._lock:
            # Repeated identical ciphertext hash to multiple recipients or repeatedly
            rep_cut = ts - p.repeat_ciphertext_window_seconds * 1000
            rep_cnt = int(
                self._conn.execute(
                    """
                    SELECT COUNT(*) FROM behavior_events
                    WHERE username=? AND event_type='msg_sent' AND ciphertext_fp=? AND message_id != ? AND created_at_ms > ?
                    """,
                    (sender_username, ct_fp, message_id, rep_cut),
                ).fetchone()[0]
            ) + 1
            if rep_cnt >= p.repeat_ciphertext_threshold:
                signals.append("repeated_ciphertext_flood")
                self.record_event(
                    event_type="signal_burst",
                    username=sender_username,
                    device_id=sender_device_id,
                    recipient_username=recipient_username,
                    severity=1.0,
                    created_at_ms=ts,
                )

            # Excessive unique recipient fan-out
            fan_cut = ts - p.fanout_window_seconds * 1000
            fan_rows = self._conn.execute(
                """
                SELECT COUNT(DISTINCT recipient_username) FROM behavior_events
                WHERE username=? AND event_type='msg_sent' AND created_at_ms > ?
                """,
                (sender_username, fan_cut),
            ).fetchone()[0]
            fan_cap = p.fanout_unique_recipients_new if is_new_account else p.fanout_unique_recipients_established
            if int(fan_rows) + 1 > fan_cap:
                signals.append("excessive_recipient_fanout")
                self.record_event(
                    event_type="signal_fanout",
                    username=sender_username,
                    device_id=sender_device_id,
                    recipient_username=recipient_username,
                    severity=1.0,
                    created_at_ms=ts,
                )

            # Coordinated targeting: many new distinct senders messaging one recipient
            if is_new_account:
                coord_cut = ts - p.coordinated_target_window_seconds * 1000
                coord_cnt = int(
                    self._conn.execute(
                        """
                        SELECT COUNT(DISTINCT username) FROM behavior_events
                        WHERE recipient_username=? AND event_type='msg_sent' AND created_at_ms > ?
                        """,
                        (recipient_username, coord_cut),
                    ).fetchone()[0]
                )
                if coord_cnt >= p.coordinated_target_unique_new_senders:
                    signals.append("coordinated_recipient_targeting")

            self.record_event(
                event_type="msg_sent",
                username=sender_username,
                device_id=sender_device_id,
                recipient_username=recipient_username,
                message_id=message_id,
                ciphertext_sha256=ciphertext_sha256,
                created_at_ms=ts,
            )
        return {"flagged": bool(signals), "signals": signals, "retry_exempt": False}

    def adaptive_pow_difficulty_for_ip(self, ip_hash: str, now_ms: int | None = None) -> int:
        """Escalate Proof-of-Work on bursty network hashes instead of banning shared Wi-Fi."""
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        p = self._policy
        if p.base_pow_difficulty_bits <= 0:
            return 0
        cut = ts - 3600 * 1000
        with self._lock:
            reg_cnt = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM behavior_events WHERE event_type='identity_registered' AND ip_hash=? AND created_at_ms > ?",
                    (ip_hash, cut),
                ).fetchone()[0]
            )
        if reg_cnt >= p.ip_reg_hard_threshold_per_hour:
            return min(p.max_pow_difficulty_bits, p.elevated_pow_difficulty_bits + 4)
        if reg_cnt >= p.ip_reg_soft_threshold_per_hour:
            return min(p.max_pow_difficulty_bits, p.elevated_pow_difficulty_bits)
        return p.base_pow_difficulty_bits

    def count_recent_events(
        self,
        *,
        event_type: str,
        username: str,
        window_seconds: int,
        now_ms: int | None = None,
    ) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        cut = ts - window_seconds * 1000
        with self._lock:
            return int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM behavior_events WHERE event_type=? AND username=? AND created_at_ms > ?",
                    (event_type, username, cut),
                ).fetchone()[0]
            )

    def fetch_user_signals(self, username: str, now_ms: int | None = None) -> list[dict[str, Any]]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        cut = ts - self._policy.behavior_event_retention_seconds * 1000
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT event_type, severity, created_at_ms FROM behavior_events
                WHERE username=? AND created_at_ms > ?
                  AND event_type IN ('signal_burst', 'signal_fanout', 'signal_contact_flood', 'signal_sybil_reg', 'signal_device_abuse')
                ORDER BY created_at_ms DESC
                """,
                (username, cut),
            ).fetchall()
            return [dict(r) for r in rows]

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        cut = ts - self._policy.behavior_event_retention_seconds * 1000
        with self._lock:
            return int(self._conn.execute("DELETE FROM behavior_events WHERE created_at_ms <= ?", (cut,)).rowcount or 0)
