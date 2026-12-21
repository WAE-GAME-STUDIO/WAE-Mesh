# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

VALID_CONTACT_POLICIES = frozenset({"everyone", "contacts_only", "nobody"})
VALID_PEER_PERMS = frozenset({"allow", "block", "contact_only"})


class RecipientProtectionEngine:
    """Server-enforced account-level blocking, contact permissions & unknown-sender controls.

    Blocking applies across ALL devices of the blocked account (including newly added devices)
    and never discloses the block reason to the blocked sender.
    """

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recipient_policies (
                    username TEXT PRIMARY KEY NOT NULL,
                    contact_policy TEXT NOT NULL DEFAULT 'everyone',
                    allow_unknown_senders INTEGER NOT NULL DEFAULT 1,
                    allow_invitations INTEGER NOT NULL DEFAULT 1,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recipient_blocks (
                    owner_username TEXT NOT NULL,
                    blocked_username TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (owner_username, blocked_username)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recipient_peer_permissions (
                    owner_username TEXT NOT NULL,
                    peer_username TEXT NOT NULL,
                    permission TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (owner_username, peer_username)
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS contact_requests (
                    sender_username TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (sender_username, recipient_username)
                );
                """
            )

    def block_user(self, owner: str, target: str) -> dict[str, Any]:
        ts = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO recipient_blocks (owner_username, blocked_username, created_at_ms) VALUES (?, ?, ?)",
                (owner, target, ts),
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO recipient_peer_permissions (owner_username, peer_username, permission, updated_at_ms) VALUES (?, ?, 'block', ?)",
                (owner, target, ts),
            )
            self._conn.execute(
                "DELETE FROM contact_requests WHERE sender_username=? AND recipient_username=?",
                (target, owner),
            )
        return {"owner": owner, "blocked_username": target, "blocked": True}

    def unblock_user(self, owner: str, target: str) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                "DELETE FROM recipient_blocks WHERE owner_username=? AND blocked_username=?",
                (owner, target),
            )
            self._conn.execute(
                "DELETE FROM recipient_peer_permissions WHERE owner_username=? AND peer_username=? AND permission='block'",
                (owner, target),
            )
        return {"owner": owner, "blocked_username": target, "blocked": False}

    def list_blocks(self, owner: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT blocked_username, created_at_ms FROM recipient_blocks WHERE owner_username=? ORDER BY created_at_ms DESC",
                (owner,),
            ).fetchall()
            return [dict(r) for r in rows]

    def set_peer_permission(self, owner: str, peer: str, permission: str) -> dict[str, Any]:
        if permission not in VALID_PEER_PERMS:
            raise ValueError(f"permission must be one of {sorted(VALID_PEER_PERMS)}")
        if permission == "block":
            return self.block_user(owner, peer)
        ts = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("DELETE FROM recipient_blocks WHERE owner_username=? AND blocked_username=?", (owner, peer))
            self._conn.execute(
                "INSERT OR REPLACE INTO recipient_peer_permissions (owner_username, peer_username, permission, updated_at_ms) VALUES (?, ?, ?, ?)",
                (owner, peer, permission, ts),
            )
            if permission == "allow":
                self._conn.execute(
                    "INSERT OR REPLACE INTO contact_requests (sender_username, recipient_username, status, attempts, created_at_ms, updated_at_ms) VALUES (?, ?, 'accepted', 1, ?, ?)",
                    (peer, owner, ts, ts),
                )
        return {"owner": owner, "peer_username": peer, "permission": permission}

    def set_policy(
        self,
        owner: str,
        *,
        contact_policy: str = "everyone",
        allow_unknown_senders: bool = True,
        allow_invitations: bool = True,
    ) -> dict[str, Any]:
        if contact_policy not in VALID_CONTACT_POLICIES:
            raise ValueError(f"contact_policy must be one of {sorted(VALID_CONTACT_POLICIES)}")
        ts = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO recipient_policies (username, contact_policy, allow_unknown_senders, allow_invitations, updated_at_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (owner, contact_policy, 1 if allow_unknown_senders else 0, 1 if allow_invitations else 0, ts),
            )
        return self.get_policy(owner)

    def get_policy(self, owner: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT contact_policy, allow_unknown_senders, allow_invitations, updated_at_ms FROM recipient_policies WHERE username=?",
                (owner,),
            ).fetchone()
            if row is None:
                return {
                    "username": owner,
                    "contact_policy": "everyone",
                    "allow_unknown_senders": True,
                    "allow_invitations": True,
                }
            return {
                "username": owner,
                "contact_policy": row["contact_policy"],
                "allow_unknown_senders": bool(row["allow_unknown_senders"]),
                "allow_invitations": bool(row["allow_invitations"]),
            }

    def can_deliver_message(self, sender: str, recipient: str) -> bool:
        """Return False without leaking why (blocked vs contacts_only vs nobody)."""
        if sender == recipient:
            return True
        with self._lock:
            blk = self._conn.execute(
                "SELECT 1 FROM recipient_blocks WHERE owner_username=? AND blocked_username=?",
                (recipient, sender),
            ).fetchone()
            if blk is not None:
                return False
            perm = self._conn.execute(
                "SELECT permission FROM recipient_peer_permissions WHERE owner_username=? AND peer_username=?",
                (recipient, sender),
            ).fetchone()
            if perm is not None:
                if perm["permission"] == "block":
                    return False
                if perm["permission"] == "allow":
                    return True
            pol = self._conn.execute(
                "SELECT contact_policy, allow_unknown_senders FROM recipient_policies WHERE username=?",
                (recipient,),
            ).fetchone()
            if pol is None:
                return True
            if pol["contact_policy"] == "nobody":
                return False
            if pol["contact_policy"] == "contacts_only" or not bool(pol["allow_unknown_senders"]):
                cr = self._conn.execute(
                    "SELECT status FROM contact_requests WHERE sender_username=? AND recipient_username=?",
                    (sender, recipient),
                ).fetchone()
                return cr is not None and cr["status"] == "accepted"
            return True

    def submit_contact_request(self, sender: str, recipient: str) -> dict[str, Any]:
        """Record a contact request without disclosing block/policy details to sender."""
        ts = int(time.time() * 1000)
        with self._lock:
            blk = self._conn.execute(
                "SELECT 1 FROM recipient_blocks WHERE owner_username=? AND blocked_username=?",
                (recipient, sender),
            ).fetchone()
            pol = self._conn.execute(
                "SELECT contact_policy, allow_invitations FROM recipient_policies WHERE username=?",
                (recipient,),
            ).fetchone()
            if blk is not None or (pol is not None and (pol["contact_policy"] == "nobody" or not bool(pol["allow_invitations"]))):
                # Generic non-disclosing rejection.
                return {"accepted": False, "status": "unavailable", "repeated_attempt": False}
            existing = self._conn.execute(
                "SELECT status, attempts FROM contact_requests WHERE sender_username=? AND recipient_username=?",
                (sender, recipient),
            ).fetchone()
            if existing is not None:
                attempts = int(existing["attempts"]) + 1
                self._conn.execute(
                    "UPDATE contact_requests SET attempts=?, updated_at_ms=? WHERE sender_username=? AND recipient_username=?",
                    (attempts, ts, sender, recipient),
                )
                return {"accepted": True, "status": existing["status"], "repeated_attempt": True, "attempts": attempts}
            self._conn.execute(
                "INSERT INTO contact_requests (sender_username, recipient_username, status, attempts, created_at_ms, updated_at_ms) VALUES (?, ?, 'pending', 1, ?, ?)",
                (sender, recipient, ts, ts),
            )
            return {"accepted": True, "status": "pending", "repeated_attempt": False, "attempts": 1}

    def export_state(self, *, replace_blocks_for_owner: str | None = None) -> dict[str, Any]:
        with self._lock:
            out: dict[str, Any] = {
                "policies": [dict(r) for r in self._conn.execute("SELECT * FROM recipient_policies").fetchall()],
                "blocks": [dict(r) for r in self._conn.execute("SELECT * FROM recipient_blocks").fetchall()],
                "permissions": [dict(r) for r in self._conn.execute("SELECT * FROM recipient_peer_permissions").fetchall()],
            }
            if replace_blocks_for_owner:
                out["replace_blocks_for_owner"] = replace_blocks_for_owner
            return out

    def import_state(self, state: dict[str, Any]) -> int:
        cnt = 0
        replace_owner = str(state.get("replace_blocks_for_owner", "")).strip().lower()
        with self._lock:
            if replace_owner:
                self._conn.execute("DELETE FROM recipient_blocks WHERE owner_username=?", (replace_owner,))
                self._conn.execute(
                    "DELETE FROM recipient_peer_permissions WHERE owner_username=? AND permission='block'",
                    (replace_owner,),
                )
            for p in state.get("policies", []):
                self._conn.execute(
                    "INSERT OR REPLACE INTO recipient_policies (username, contact_policy, allow_unknown_senders, allow_invitations, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
                    (p["username"], p["contact_policy"], int(p["allow_unknown_senders"]), int(p["allow_invitations"]), int(p["updated_at_ms"])),
                )
                cnt += 1
            for b in state.get("blocks", []):
                self._conn.execute(
                    "INSERT OR IGNORE INTO recipient_blocks (owner_username, blocked_username, created_at_ms) VALUES (?, ?, ?)",
                    (b["owner_username"], b["blocked_username"], int(b["created_at_ms"])),
                )
                cnt += 1
            for pm in state.get("permissions", []):
                self._conn.execute(
                    "INSERT OR REPLACE INTO recipient_peer_permissions (owner_username, peer_username, permission, updated_at_ms) VALUES (?, ?, ?, ?)",
                    (pm["owner_username"], pm["peer_username"], pm["permission"], int(pm["updated_at_ms"])),
                )
                cnt += 1
        return cnt
