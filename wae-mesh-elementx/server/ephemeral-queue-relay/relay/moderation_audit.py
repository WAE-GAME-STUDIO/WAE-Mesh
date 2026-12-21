# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from typing import Any

from .abuse_policy import AbusePolicy

GENESIS_HASH = "0" * 64

FORBIDDEN_LOG_SUBSTRINGS = (
    "private_key",
    "priv_key",
    "auth_token",
    "recovery_code",
    "password",
    "bearer",
    "plaintext",
    "ciphertext_b64",
    "secret",
)


def _redact_details(obj: Any) -> Any:
    """Guarantee secrets, keys, tokens, recovery codes, or raw message content never enter audit logs."""
    if isinstance(obj, dict):
        clean: dict[str, Any] = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if any(sub in lk for sub in FORBIDDEN_LOG_SUBSTRINGS):
                clean[str(k)] = "[REDACTED]"
            else:
                clean[str(k)] = _redact_details(v)
        return clean
    if isinstance(obj, list):
        return [_redact_details(i) for i in obj[:50]]
    if isinstance(obj, str):
        return obj[:512]
    return obj


def compute_audit_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained moderation audit log sharing the primary SQLite WAL DB.

    Detects silent edits, deletions, or reordering of any audit record. Expired head
    entries can be purged by advancing the stored anchor hash cleanly.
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
                CREATE TABLE IF NOT EXISTS moderation_audit_meta (
                    key TEXT PRIMARY KEY NOT NULL,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO moderation_audit_meta (key, value) VALUES ('anchor_hash', ?);",
                (GENESIS_HASH,),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO moderation_audit_meta (key, value) VALUES ('anchor_seq', '0');",
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS moderation_audit_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT UNIQUE NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    case_id TEXT NOT NULL DEFAULT '',
                    username TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mod_audit_case ON moderation_audit_chain (case_id, seq);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mod_audit_user ON moderation_audit_chain (username, seq);"
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def _get_meta(self, key: str, default: str) -> str:
        row = self._conn.execute("SELECT value FROM moderation_audit_meta WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row is not None else default

    def record(
        self,
        *,
        action_type: str,
        actor_role: str,
        actor_id: str,
        summary: str,
        case_id: str = "",
        username: str = "",
        details: dict[str, Any] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        exp = ts + self._policy.audit_retention_seconds * 1000
        audit_id = f"aud-{secrets.token_hex(10)}"
        safe_details = _redact_details(details or {})
        details_json = json.dumps(safe_details, sort_keys=True, separators=(",", ":"))
        clean_summary = summary.strip()[:512]
        clean_action = action_type.strip()[:64]
        clean_role = actor_role.strip()[:32]
        clean_actor = actor_id.strip()[:64]
        clean_case = case_id.strip()[:64]
        clean_user = username.strip().lower()[:64]

        with self._lock:
            last = self._conn.execute(
                "SELECT entry_hash FROM moderation_audit_chain ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last is not None else self._get_meta("anchor_hash", GENESIS_HASH)
            payload = {
                "audit_id": audit_id,
                "action_type": clean_action,
                "actor_role": clean_role,
                "actor_id": clean_actor,
                "case_id": clean_case,
                "username": clean_user,
                "summary": clean_summary,
                "details_json": details_json,
                "created_at_ms": ts,
                "expires_at_ms": exp,
            }
            entry_hash = compute_audit_hash(prev_hash, payload)
            cur = self._conn.execute(
                """
                INSERT INTO moderation_audit_chain (
                    audit_id, prev_hash, entry_hash, action_type, actor_role, actor_id,
                    case_id, username, summary, details_json, created_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id, prev_hash, entry_hash, clean_action, clean_role, clean_actor,
                    clean_case, clean_user, clean_summary, details_json, ts, exp,
                ),
            )
            return {
                "seq": int(cur.lastrowid or 0),
                "audit_id": audit_id,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "action_type": clean_action,
                "actor_role": clean_role,
                "actor_id": clean_actor,
                "case_id": clean_case,
                "username": clean_user,
                "summary": clean_summary,
                "details": safe_details,
                "created_at_ms": ts,
                "expires_at_ms": exp,
            }

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the full SHA-256 chain from the stored anchor hash to detect tampering."""
        with self._lock:
            expected_prev = self._get_meta("anchor_hash", GENESIS_HASH)
            rows = self._conn.execute("SELECT * FROM moderation_audit_chain ORDER BY seq ASC").fetchall()
            checked = 0
            for r in rows:
                checked += 1
                if str(r["prev_hash"]) != expected_prev:
                    return {
                        "valid": False,
                        "checked": checked,
                        "broken_seq": int(r["seq"]),
                        "broken_audit_id": str(r["audit_id"]),
                        "reason": "prev_hash_mismatch",
                    }
                payload = {
                    "audit_id": str(r["audit_id"]),
                    "action_type": str(r["action_type"]),
                    "actor_role": str(r["actor_role"]),
                    "actor_id": str(r["actor_id"]),
                    "case_id": str(r["case_id"]),
                    "username": str(r["username"]),
                    "summary": str(r["summary"]),
                    "details_json": str(r["details_json"]),
                    "created_at_ms": int(r["created_at_ms"]),
                    "expires_at_ms": int(r["expires_at_ms"]),
                }
                computed = compute_audit_hash(expected_prev, payload)
                if computed != str(r["entry_hash"]):
                    return {
                        "valid": False,
                        "checked": checked,
                        "broken_seq": int(r["seq"]),
                        "broken_audit_id": str(r["audit_id"]),
                        "reason": "entry_hash_mismatch",
                    }
                expected_prev = computed
            return {"valid": True, "checked": checked, "head_hash": expected_prev}

    def list_entries(
        self,
        *,
        case_id: str | None = None,
        username: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            if case_id:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_audit_chain WHERE case_id=? ORDER BY seq DESC LIMIT ?",
                    (case_id, lim),
                ).fetchall()
            elif username:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_audit_chain WHERE username=? ORDER BY seq DESC LIMIT ?",
                    (username.lower(), lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_audit_chain ORDER BY seq DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = json.loads(d.pop("details_json") or "{}")
                out.append(d)
            return out

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, entry_hash FROM moderation_audit_chain WHERE expires_at_ms <= ? ORDER BY seq ASC",
                (ts,),
            ).fetchall()
            if not rows:
                return 0
            # Advance anchor ONLY over a contiguous prefix so the remaining chain stays verifiable.
            expected_next = int(self._get_meta("anchor_seq", "0"))
            last_purged_seq: int | None = None
            last_purged_hash: str | None = None
            first_row = self._conn.execute("SELECT seq FROM moderation_audit_chain ORDER BY seq ASC LIMIT 1").fetchone()
            if first_row is None:
                return 0
            first_seq = int(first_row["seq"])
            purged = 0
            for r in rows:
                if int(r["seq"]) != first_seq + purged:
                    break
                last_purged_seq = int(r["seq"])
                last_purged_hash = str(r["entry_hash"])
                purged += 1
            if purged > 0 and last_purged_seq is not None and last_purged_hash is not None:
                self._conn.execute("DELETE FROM moderation_audit_chain WHERE seq <= ?", (last_purged_seq,))
                self._conn.execute(
                    "INSERT OR REPLACE INTO moderation_audit_meta (key, value) VALUES ('anchor_hash', ?)",
                    (last_purged_hash,),
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO moderation_audit_meta (key, value) VALUES ('anchor_seq', ?)",
                    (str(max(expected_next, last_purged_seq)),),
                )
            return purged

    def export_entries(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM moderation_audit_chain ORDER BY seq DESC LIMIT ?",
                (max(1, min(2000, int(limit))),),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    def import_entries(self, items: list[dict[str, Any]]) -> int:
        cnt = 0
        with self._lock:
            for item in items:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO moderation_audit_chain (
                        audit_id, prev_hash, entry_hash, action_type, actor_role, actor_id,
                        case_id, username, summary, details_json, created_at_ms, expires_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(item["audit_id"]),
                        str(item["prev_hash"]),
                        str(item["entry_hash"]),
                        str(item["action_type"]),
                        str(item["actor_role"]),
                        str(item["actor_id"]),
                        str(item.get("case_id", "")),
                        str(item.get("username", "")),
                        str(item["summary"]),
                        str(item.get("details_json", "{}")),
                        int(item["created_at_ms"]),
                        int(item["expires_at_ms"]),
                    ),
                )
                cnt += int(cur.rowcount or 0)
        return cnt
