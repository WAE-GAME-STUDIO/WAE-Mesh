# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from typing import Any

VALID_DYNAMIC_ROLES = frozenset({"reviewer", "moderator", "owner"})


class OperatorRbacStore:
    """Owner-managed dynamic operator permissions and persisted policy overrides.

    Stores only salted SHA-256 token hashes (never plaintext tokens). Uses the
    primary relay SQLite DB and lock so grants/revocations and policy updates
    survive restarts and replicate safely without duplicating identity storage.
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS operator_grants (
                    operator_id TEXT PRIMARY KEY NOT NULL,
                    role TEXT NOT NULL,
                    token_salt TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    granted_by TEXT NOT NULL,
                    revoked_at_ms INTEGER,
                    revoked_by TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS moderation_policy_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    overrides_json TEXT NOT NULL DEFAULT '{}',
                    version_num INTEGER NOT NULL DEFAULT 1,
                    updated_by TEXT NOT NULL DEFAULT 'system',
                    updated_at_ms INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO moderation_policy_state (id, overrides_json, version_num, updated_by, updated_at_ms) VALUES (1, '{}', 1, 'system', 0);"
            )

    @staticmethod
    def _hash_token(token: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{token}".encode("utf-8")).hexdigest()

    def grant_operator(
        self,
        *,
        operator_id: str,
        role: str,
        bearer_token: str,
        granted_by: str,
        actor_is_owner: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        oid = "".join(ch for ch in operator_id.strip() if ch.isalnum() or ch in "-_.")[:48]
        if not oid:
            raise ValueError("Valid operator_id is required")
        clean_role = role.strip().lower()
        if clean_role not in VALID_DYNAMIC_ROLES:
            raise ValueError(f"role must be one of {sorted(VALID_DYNAMIC_ROLES)}")
        if clean_role == "owner" and not actor_is_owner:
            raise PermissionError("Only the owner can grant owner privileges")
        tok = bearer_token.strip()
        if len(tok) < 16:
            raise ValueError("Operator bearer token must be at least 16 characters")
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        salt = secrets.token_hex(16)
        tok_hash = self._hash_token(tok, salt)
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO operator_grants (
                    operator_id, role, token_salt, token_hash, granted_by,
                    revoked_at_ms, revoked_by, created_at_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                (oid, clean_role, salt, tok_hash, granted_by[:48], ts, ts),
            )
        return {
            "operator_id": oid,
            "role": clean_role,
            "granted_by": granted_by[:48],
            "active": True,
            "created_at_ms": ts,
        }

    def revoke_operator(
        self,
        *,
        operator_id: str,
        revoked_by: str,
        actor_is_owner: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        oid = operator_id.strip()
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute(
                "SELECT operator_id, role, revoked_at_ms FROM operator_grants WHERE operator_id=?",
                (oid,),
            ).fetchone()
            if row is None:
                return None
            if str(row["role"]) == "owner" and not actor_is_owner:
                raise PermissionError("Only the owner can revoke owner privileges")
            self._conn.execute(
                "UPDATE operator_grants SET revoked_at_ms=?, revoked_by=?, updated_at_ms=? WHERE operator_id=?",
                (ts, revoked_by[:48], ts, oid),
            )
        return {
            "operator_id": oid,
            "role": str(row["role"]),
            "active": False,
            "revoked_by": revoked_by[:48],
            "revoked_at_ms": ts,
        }

    def authenticate_dynamic(self, bearer_token: str) -> tuple[str, str] | None:
        """Return (role, operator_id) for an active dynamic operator grant, or None."""
        tok = bearer_token.strip()
        if not tok:
            return None
        with self._lock:
            rows = self._conn.execute(
                "SELECT operator_id, role, token_salt, token_hash FROM operator_grants WHERE revoked_at_ms IS NULL"
            ).fetchall()
        for r in rows:
            candidate = self._hash_token(tok, str(r["token_salt"]))
            if hmac.compare_digest(candidate, str(r["token_hash"])):
                return str(r["role"]), str(r["operator_id"])
        return None

    def list_operators(self) -> list[dict[str, Any]]:
        """List operator permissions without exposing token salts or hashes."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT operator_id, role, granted_by, revoked_at_ms, revoked_by, created_at_ms, updated_at_ms
                FROM operator_grants ORDER BY created_at_ms ASC
                """
            ).fetchall()
        return [
            {
                "operator_id": str(r["operator_id"]),
                "role": str(r["role"]),
                "granted_by": str(r["granted_by"]),
                "active": r["revoked_at_ms"] is None,
                "revoked_at_ms": int(r["revoked_at_ms"]) if r["revoked_at_ms"] is not None else None,
                "revoked_by": r["revoked_by"],
                "created_at_ms": int(r["created_at_ms"]),
                "updated_at_ms": int(r["updated_at_ms"]),
            }
            for r in rows
        ]

    def load_policy_overrides(self) -> tuple[dict[str, Any], int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT overrides_json, version_num FROM moderation_policy_state WHERE id=1"
            ).fetchone()
            if row is None:
                return {}, 1
            try:
                data = json.loads(row["overrides_json"] or "{}")
            except ValueError:
                data = {}
            return (data if isinstance(data, dict) else {}), int(row["version_num"])

    def save_policy_overrides(self, overrides: dict[str, Any], *, updated_by: str, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute("SELECT version_num FROM moderation_policy_state WHERE id=1").fetchone()
            next_ver = (int(row["version_num"]) if row is not None else 1) + 1
            self._conn.execute(
                """
                INSERT OR REPLACE INTO moderation_policy_state (id, overrides_json, version_num, updated_by, updated_at_ms)
                VALUES (1, ?, ?, ?, ?)
                """,
                (json.dumps(overrides, sort_keys=True), next_ver, updated_by[:48], ts),
            )
            return next_ver

    def clear_policy_overrides(self, *, updated_by: str, now_ms: int | None = None) -> int:
        return self.save_policy_overrides({}, updated_by=updated_by, now_ms=now_ms)

    def export_state(self) -> dict[str, Any]:
        with self._lock:
            op_rows = [dict(r) for r in self._conn.execute("SELECT * FROM operator_grants").fetchall()]
            pol = self._conn.execute("SELECT * FROM moderation_policy_state WHERE id=1").fetchone()
            return {
                "operators": op_rows,
                "policy_state": dict(pol) if pol is not None else None,
            }

    def import_state(self, state: dict[str, Any]) -> int:
        cnt = 0
        with self._lock:
            for op in state.get("operators", []):
                oid = str(op.get("operator_id", "")).strip()
                if not oid:
                    continue
                inc_ts = int(op.get("updated_at_ms", 0))
                cur = self._conn.execute(
                    "SELECT updated_at_ms FROM operator_grants WHERE operator_id=?",
                    (oid,),
                ).fetchone()
                if cur is not None and inc_ts < int(cur["updated_at_ms"]):
                    continue
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO operator_grants (
                        operator_id, role, token_salt, token_hash, granted_by,
                        revoked_at_ms, revoked_by, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        oid, str(op["role"]), str(op["token_salt"]), str(op["token_hash"]),
                        str(op.get("granted_by", "owner")), op.get("revoked_at_ms"),
                        op.get("revoked_by"), int(op["created_at_ms"]), inc_ts,
                    ),
                )
                cnt += 1
            pol = state.get("policy_state")
            if isinstance(pol, dict):
                cur_p = self._conn.execute("SELECT version_num FROM moderation_policy_state WHERE id=1").fetchone()
                inc_v = int(pol.get("version_num", 1))
                cur_v = int(cur_p["version_num"]) if cur_p is not None else 0
                if inc_v > cur_v:
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO moderation_policy_state (id, overrides_json, version_num, updated_by, updated_at_ms)
                        VALUES (1, ?, ?, ?, ?)
                        """,
                        (str(pol.get("overrides_json", "{}")), inc_v, str(pol.get("updated_by", "owner")), int(pol.get("updated_at_ms", 0))),
                    )
                    cnt += 1
        return cnt
