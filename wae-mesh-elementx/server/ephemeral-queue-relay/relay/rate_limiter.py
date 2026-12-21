# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import hashlib
import math
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any

from .abuse_policy import AbusePolicy


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    scope: str
    retry_after_seconds: int = 0
    cooldown_level: int = 0
    reason: str = "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "scope": self.scope,
            "retry_after_seconds": self.retry_after_seconds,
            "cooldown_level": self.cooldown_level,
            "reason": self.reason,
        }


class PersistentAdaptiveRateLimiter:
    """SQLite-backed multi-level sliding-window rate limiter with progressive cooldowns.

    Shares the relay's primary SQLite WAL database so limits and cooldowns survive restarts
    and synchronize across replicas without introducing a second database.
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock, policy: AbusePolicy) -> None:
        self._conn = conn
        self._lock = lock
        self._policy = policy
        self._ip_salt_day = ""
        self._ip_salt = ""
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_hits (
                    scope TEXT NOT NULL,
                    bucket_key TEXT NOT NULL,
                    hit_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_hits_lookup ON rate_hits (scope, bucket_key, hit_at_ms);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cooldown_state (
                    scope TEXT NOT NULL,
                    bucket_key TEXT NOT NULL,
                    violation_count INTEGER NOT NULL DEFAULT 0,
                    cooldown_until_ms INTEGER NOT NULL DEFAULT 0,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (scope, bucket_key)
                );
                """
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def hash_ip(self, raw_ip: str) -> str:
        """Short-lived daily-salted IP hash so raw IP addresses are never stored on disk."""
        day = time.strftime("%Y-%m-%d", time.gmtime())
        if day != self._ip_salt_day:
            self._ip_salt_day = day
            self._ip_salt = secrets.token_hex(16)
        return hashlib.sha256(f"{self._ip_salt}:{raw_ip}".encode("utf-8")).hexdigest()[:24]

    def _check_and_record_one(
        self,
        *,
        scope: str,
        bucket_key: str,
        limit: int,
        window_seconds: int,
        now_ms: int,
        apply_progressive_cooldown: bool = True,
    ) -> RateLimitDecision:
        if limit <= 0:
            return RateLimitDecision(True, scope)
        window_ms = window_seconds * 1000
        cutoff_ms = now_ms - window_ms

        # Check active cooldown first
        cd = self._conn.execute(
            "SELECT violation_count, cooldown_until_ms FROM cooldown_state WHERE scope=? AND bucket_key=?",
            (scope, bucket_key),
        ).fetchone()
        if cd is not None and int(cd["cooldown_until_ms"]) > now_ms:
            retry_s = max(1, math.ceil((int(cd["cooldown_until_ms"]) - now_ms) / 1000.0))
            return RateLimitDecision(False, scope, retry_s, int(cd["violation_count"]), "cooldown_active")

        # Prune stale hits for this bucket
        self._conn.execute(
            "DELETE FROM rate_hits WHERE scope=? AND bucket_key=? AND hit_at_ms <= ?",
            (scope, bucket_key, cutoff_ms),
        )
        row = self._conn.execute(
            "SELECT COUNT(*) AS cnt, MIN(hit_at_ms) AS oldest FROM rate_hits WHERE scope=? AND bucket_key=?",
            (scope, bucket_key),
        ).fetchone()
        cnt = int(row["cnt"])
        if cnt >= limit:
            if apply_progressive_cooldown:
                prev_v = int(cd["violation_count"]) if cd is not None else 0
                new_v = prev_v + 1
                duration_s = min(
                    self._policy.max_cooldown_seconds,
                    int(self._policy.base_cooldown_seconds * (self._policy.cooldown_backoff_multiplier ** min(new_v - 1, 8))),
                )
                cd_until = now_ms + duration_s * 1000
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO cooldown_state (scope, bucket_key, violation_count, cooldown_until_ms, updated_at_ms)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (scope, bucket_key, new_v, cd_until, now_ms),
                )
                return RateLimitDecision(False, scope, duration_s, new_v, f"{scope}_rate_limited")
            oldest = int(row["oldest"]) if row["oldest"] is not None else now_ms
            retry_s = max(1, math.ceil((window_ms - (now_ms - oldest)) / 1000.0))
            return RateLimitDecision(False, scope, retry_s, 0, f"{scope}_rate_limited")

        self._conn.execute(
            "INSERT INTO rate_hits (scope, bucket_key, hit_at_ms) VALUES (?, ?, ?)",
            (scope, bucket_key, now_ms),
        )
        return RateLimitDecision(True, scope)

    def check_bucket(
        self,
        scope: str,
        bucket_key: str,
        limit: int,
        window_seconds: int = 60,
        *,
        apply_progressive_cooldown: bool = True,
        now_ms: int | None = None,
    ) -> RateLimitDecision:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                dec = self._check_and_record_one(
                    scope=scope,
                    bucket_key=bucket_key,
                    limit=limit,
                    window_seconds=window_seconds,
                    now_ms=ts,
                    apply_progressive_cooldown=apply_progressive_cooldown,
                )
                self._conn.execute("COMMIT;")
                return dec
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def check_message_submission(
        self,
        *,
        sender_username: str,
        sender_device_id: str,
        recipient_username: str,
        raw_ip: str,
        is_new_account: bool,
        now_ms: int | None = None,
    ) -> RateLimitDecision:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        p = self._policy
        ip_hash = self.hash_ip(raw_ip)
        burst_limit = p.msg_burst_limit_10s_new if is_new_account else p.msg_burst_limit_10s_established
        acct_limit = p.msg_limit_new_account_per_min if is_new_account else p.msg_limit_established_account_per_min
        checks = [
            ("msg_burst_10s", sender_username, burst_limit, 10),
            ("msg_account", sender_username, acct_limit, 60),
            ("msg_device", f"{sender_username}:{sender_device_id}", p.msg_limit_per_device_per_min, 60),
            ("msg_recipient", f"{sender_username}->{recipient_username}", p.msg_limit_per_recipient_per_min, 60),
            ("msg_ip", ip_hash, p.msg_limit_per_ip_per_min, 60),
        ]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                for scope, key, limit, win in checks:
                    dec = self._check_and_record_one(
                        scope=scope, bucket_key=key, limit=limit, window_seconds=win, now_ms=ts
                    )
                    if not dec.allowed:
                        self._conn.execute("COMMIT;")
                        return dec
                self._conn.execute("COMMIT;")
                return RateLimitDecision(True, "msg_submit")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        cutoff = ts - 24 * 3600 * 1000
        with self._lock:
            r1 = int(self._conn.execute("DELETE FROM rate_hits WHERE hit_at_ms <= ?", (cutoff,)).rowcount or 0)
            r2 = int(self._conn.execute("DELETE FROM cooldown_state WHERE cooldown_until_ms <= ? AND updated_at_ms <= ?", (ts, cutoff)).rowcount or 0)
            return r1 + r2

    def export_cooldowns(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            rows = self._conn.execute(
                "SELECT scope, bucket_key, violation_count, cooldown_until_ms, updated_at_ms FROM cooldown_state WHERE cooldown_until_ms > ?",
                (ts,),
            ).fetchall()
            return [dict(r) for r in rows]

    def import_cooldowns(self, items: list[dict[str, Any]], now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        imported = 0
        with self._lock:
            for item in items:
                if int(item["cooldown_until_ms"]) <= ts:
                    continue
                cur = self._conn.execute(
                    """
                    INSERT OR REPLACE INTO cooldown_state (scope, bucket_key, violation_count, cooldown_until_ms, updated_at_ms)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        str(item["scope"]),
                        str(item["bucket_key"]),
                        int(item["violation_count"]),
                        int(item["cooldown_until_ms"]),
                        int(item.get("updated_at_ms", ts)),
                    ),
                )
                imported += int(cur.rowcount or 0)
        return imported
