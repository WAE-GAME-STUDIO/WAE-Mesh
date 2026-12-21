# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from typing import Any

from .abuse_policy import AbusePolicy

VALID_REVIEW_STATUSES = frozenset({
    "awaiting_review",
    "under_review",
    "needs_more_info",
    "escalated",
    "dismissed",
    "resolved_restored",
    "resolved_upheld",
    "resolved_permanent",
})

VALID_CASE_ORIGINS = frozenset({
    "AUTOMATED",
    "HUMAN_MODERATOR",
    "OWNER_ADMINISTRATOR",
    "USER_COMPLAINT",
})

VALID_APPEAL_STATUSES = frozenset({
    "open",
    "needs_more_info",
    "accepted",
    "rejected",
})

ENFORCEMENT_TYPE_LABELS = {
    0: "none",
    1: "warning",
    2: "messaging_cooldown",
    3: "contact_request_restriction",
    4: "temporary_suspension",
    5: "human_moderation_review",
    6: "permanent_suspension",
}


class ModerationCaseEngine:
    """Persistent moderation cases, review workflows, and user appeals sharing the primary SQLite DB."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock, policy: AbusePolicy) -> None:
        self._conn = conn
        self._lock = lock
        self._policy = policy
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS moderation_case_seq (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    next_num INTEGER NOT NULL DEFAULT 1001
                );
                """
            )
            self._conn.execute("INSERT OR IGNORE INTO moderation_case_seq (id, next_num) VALUES (1, 1001);")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS moderation_cases (
                    case_id TEXT PRIMARY KEY NOT NULL,
                    username TEXT NOT NULL,
                    identity_fingerprint_sha256 TEXT NOT NULL DEFAULT '',
                    device_ids_json TEXT NOT NULL DEFAULT '[]',
                    enforcement_level INTEGER NOT NULL DEFAULT 0,
                    enforcement_type TEXT NOT NULL DEFAULT 'none',
                    reason TEXT NOT NULL DEFAULT '',
                    triggering_algorithm TEXT NOT NULL DEFAULT '',
                    triggered_rules_json TEXT NOT NULL DEFAULT '[]',
                    algorithm_version TEXT NOT NULL DEFAULT '1.0.0',
                    policy_version TEXT NOT NULL DEFAULT '1.0.0',
                    risk_breakdown_json TEXT NOT NULL DEFAULT '{}',
                    classification TEXT NOT NULL DEFAULT 'suspicious_behavior',
                    review_status TEXT NOT NULL DEFAULT 'awaiting_review',
                    appeal_status TEXT NOT NULL DEFAULT 'none',
                    enforcement_timestamp_ms INTEGER NOT NULL,
                    restriction_expires_at_ms INTEGER,
                    decision_history_json TEXT NOT NULL DEFAULT '[]',
                    override_active INTEGER NOT NULL DEFAULT 0,
                    origin TEXT NOT NULL DEFAULT 'AUTOMATED',
                    case_version INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )
            c_cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(moderation_cases)").fetchall()}
            if "origin" not in c_cols:
                self._conn.execute("ALTER TABLE moderation_cases ADD COLUMN origin TEXT NOT NULL DEFAULT 'AUTOMATED';")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cases_user ON moderation_cases (username, updated_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_cases_status ON moderation_cases (review_status, updated_at_ms);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS moderation_appeals (
                    appeal_id TEXT PRIMARY KEY NOT NULL,
                    case_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    enforcement_level INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    user_evidence_text TEXT,
                    evidence_consent_confirmed INTEGER NOT NULL DEFAULT 0,
                    additional_info_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'open',
                    decision_note TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mod_appeals_user ON moderation_appeals (username, created_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mod_appeals_case ON moderation_appeals (case_id, created_at_ms);"
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def _next_case_id(self) -> str:
        row = self._conn.execute("SELECT next_num FROM moderation_case_seq WHERE id=1").fetchone()
        num = int(row["next_num"]) if row is not None else 1001
        self._conn.execute("UPDATE moderation_case_seq SET next_num=? WHERE id=1", (num + 1,))
        return f"WAE-{num}"

    def _lookup_identity_and_devices(self, username: str) -> tuple[str, list[str]]:
        fp = ""
        devs: list[str] = []
        try:
            acct = self._conn.execute(
                "SELECT identity_ed25519_pubkey_b64 FROM accounts WHERE username=?",
                (username,),
            ).fetchone()
            if acct is not None and acct["identity_ed25519_pubkey_b64"]:
                raw = base64.b64decode(str(acct["identity_ed25519_pubkey_b64"]).encode("ascii"))
                fp = hashlib.sha256(raw).hexdigest()
            rows = self._conn.execute(
                "SELECT device_id FROM devices WHERE username=? ORDER BY created_at_ms ASC",
                (username,),
            ).fetchall()
            devs = [str(r["device_id"]) for r in rows]
        except Exception:
            pass
        return fp, devs

    def get_open_case_for_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM moderation_cases
                WHERE username=? AND review_status IN ('awaiting_review', 'under_review', 'needs_more_info', 'escalated')
                ORDER BY updated_at_ms DESC LIMIT 1
                """,
                (username.strip().lower(),),
            ).fetchone()
            return self._case_to_dict(dict(row)) if row is not None else None

    def create_or_update_case(
        self,
        *,
        username: str,
        enforcement_level: int,
        reason: str,
        triggering_algorithm: str,
        triggered_rules: list[str] | None = None,
        risk_breakdown: dict[str, Any] | None = None,
        classification: str = "suspicious_behavior",
        restriction_expires_at_ms: int | None = None,
        actor: str = "system",
        origin: str = "AUTOMATED",
        review_status: str = "awaiting_review",
        override_active: bool = False,
        case_id: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        uname = username.strip().lower()
        eff_origin = origin if origin in VALID_CASE_ORIGINS else "AUTOMATED"
        with self._lock:
            target_row = None
            if case_id:
                target_row = self._conn.execute("SELECT * FROM moderation_cases WHERE case_id=?", (case_id,)).fetchone()
            elif review_status in ("awaiting_review", "under_review", "needs_more_info", "escalated"):
                target_row = self._conn.execute(
                    """
                    SELECT * FROM moderation_cases
                    WHERE username=? AND review_status IN ('awaiting_review', 'under_review', 'needs_more_info', 'escalated')
                    ORDER BY updated_at_ms DESC LIMIT 1
                    """,
                    (uname,),
                ).fetchone()

            fp, devs = self._lookup_identity_and_devices(uname)
            enf_type = ENFORCEMENT_TYPE_LABELS.get(enforcement_level, "restriction")
            decision_entry = {
                "timestamp_ms": ts,
                "actor": actor,
                "origin": eff_origin,
                "enforcement_level": enforcement_level,
                "enforcement_type": enf_type,
                "review_status": review_status,
                "reason": reason.strip()[:512],
            }

            if target_row is None:
                cid = case_id or self._next_case_id()
                history = [decision_entry]
                self._conn.execute(
                    """
                    INSERT INTO moderation_cases (
                        case_id, username, identity_fingerprint_sha256, device_ids_json,
                        enforcement_level, enforcement_type, reason, triggering_algorithm,
                        triggered_rules_json, algorithm_version, policy_version,
                        risk_breakdown_json, classification, review_status, appeal_status,
                        enforcement_timestamp_ms, restriction_expires_at_ms, decision_history_json,
                        override_active, origin, case_version, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        cid, uname, fp, json.dumps(devs),
                        enforcement_level, enf_type, reason.strip()[:512], triggering_algorithm,
                        json.dumps(triggered_rules or []), "1.0.0", self._policy.version,
                        json.dumps(risk_breakdown or {}, sort_keys=True), classification,
                        review_status, ts, restriction_expires_at_ms, json.dumps(history),
                        1 if override_active else 0, eff_origin, ts, ts,
                    ),
                )
            else:
                cid = str(target_row["case_id"])
                history = json.loads(target_row["decision_history_json"] or "[]")
                history.append(decision_entry)
                new_ver = int(target_row["case_version"]) + 1
                merged_rules = triggered_rules if triggered_rules is not None else json.loads(target_row["triggered_rules_json"] or "[]")
                merged_risk = risk_breakdown if risk_breakdown is not None else json.loads(target_row["risk_breakdown_json"] or "{}")
                self._conn.execute(
                    """
                    UPDATE moderation_cases SET
                        identity_fingerprint_sha256=?, device_ids_json=?,
                        enforcement_level=?, enforcement_type=?, reason=?,
                        triggering_algorithm=?, triggered_rules_json=?,
                        policy_version=?, risk_breakdown_json=?, classification=?,
                        review_status=?, restriction_expires_at_ms=?,
                        decision_history_json=?, override_active=?, origin=?, case_version=?, updated_at_ms=?
                    WHERE case_id=?
                    """,
                    (
                        fp or target_row["identity_fingerprint_sha256"],
                        json.dumps(devs),
                        enforcement_level,
                        enf_type,
                        reason.strip()[:512],
                        triggering_algorithm or target_row["triggering_algorithm"],
                        json.dumps(merged_rules),
                        self._policy.version,
                        json.dumps(merged_risk, sort_keys=True),
                        classification,
                        review_status,
                        restriction_expires_at_ms,
                        json.dumps(history),
                        1 if override_active else 0,
                        eff_origin,
                        new_ver,
                        ts,
                        cid,
                    ),
                )
            return self.get_case(cid) or {}

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM moderation_cases WHERE case_id=?", (case_id,)).fetchone()
            return self._case_to_dict(dict(row)) if row is not None else None

    def list_cases(self, *, status: str | None = None, origin: str | None = None, username: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        clauses: list[str] = []
        params: list[Any] = []
        if status and status in VALID_REVIEW_STATUSES:
            clauses.append("review_status=?")
            params.append(status)
        if origin and origin in VALID_CASE_ORIGINS:
            clauses.append("origin=?")
            params.append(origin)
        if username:
            clauses.append("username=?")
            params.append(username.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM moderation_cases {where} ORDER BY updated_at_ms DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [self._case_to_dict(dict(r)) for r in rows]

    def update_case_review(
        self,
        case_id: str,
        *,
        review_status: str,
        classification: str | None = None,
        note: str = "",
        actor: str = "moderator",
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        if review_status not in VALID_REVIEW_STATUSES:
            raise ValueError(f"review_status must be one of {sorted(VALID_REVIEW_STATUSES)}")
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute("SELECT * FROM moderation_cases WHERE case_id=?", (case_id,)).fetchone()
            if row is None:
                return None
            history = json.loads(row["decision_history_json"] or "[]")
            history.append({
                "timestamp_ms": ts,
                "actor": actor,
                "review_status": review_status,
                "note": note.strip()[:512],
            })
            self._conn.execute(
                """
                UPDATE moderation_cases SET
                    review_status=?, classification=?, decision_history_json=?,
                    case_version=case_version+1, updated_at_ms=?
                WHERE case_id=?
                """,
                (review_status, classification or row["classification"], json.dumps(history), ts, case_id),
            )
            return self.get_case(case_id)

    def submit_appeal(
        self,
        *,
        username: str,
        enforcement_level: int,
        message: str,
        case_id: str | None = None,
        user_evidence_text: str | None = None,
        evidence_consent_confirmed: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        clean_msg = message.strip()[:1024]
        if not clean_msg:
            raise ValueError("Appeal message is required")
        evidence_text: str | None = None
        if user_evidence_text is not None and user_evidence_text != "":
            if not evidence_consent_confirmed:
                raise ValueError("Explicit evidence_consent_confirmed=true is required to attach appeal evidence")
            if len(user_evidence_text.encode("utf-8")) > self._policy.max_evidence_bytes:
                raise ValueError(f"Appeal evidence exceeds {self._policy.max_evidence_bytes} bytes")
            evidence_text = user_evidence_text

        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        exp = ts + self._policy.evidence_retention_seconds * 1000
        uname = username.strip().lower()
        with self._lock:
            cid = case_id
            if not cid:
                existing_case = self.get_open_case_for_user(uname)
                if existing_case is not None:
                    cid = existing_case["case_id"]
                else:
                    created = self.create_or_update_case(
                        username=uname,
                        enforcement_level=enforcement_level,
                        reason="User appealed active restriction",
                        triggering_algorithm="user_appeal",
                        review_status="awaiting_review",
                        actor=uname,
                        now_ms=ts,
                    )
                    cid = created["case_id"]
            appeal_id = f"app-{secrets.token_hex(10)}"
            self._conn.execute(
                """
                INSERT INTO moderation_appeals (
                    appeal_id, case_id, username, enforcement_level, message,
                    user_evidence_text, evidence_consent_confirmed, additional_info_json,
                    status, decision_note, created_at_ms, updated_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', 'open', '', ?, ?, ?)
                """,
                (
                    appeal_id, cid, uname, enforcement_level, clean_msg,
                    evidence_text, 1 if (evidence_text is not None and evidence_consent_confirmed) else 0,
                    ts, ts, exp,
                ),
            )
            self._conn.execute(
                "UPDATE moderation_cases SET appeal_status='open', case_version=case_version+1, updated_at_ms=? WHERE case_id=?",
                (ts, cid),
            )
            return self._appeal_to_dict(dict(self._conn.execute("SELECT * FROM moderation_appeals WHERE appeal_id=?", (appeal_id,)).fetchone()))

    def add_appeal_info(
        self,
        *,
        appeal_id: str,
        username: str,
        message: str,
        user_evidence_text: str | None = None,
        evidence_consent_confirmed: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        clean_msg = message.strip()[:1024]
        if not clean_msg:
            raise ValueError("Additional information message is required")
        evidence_text: str | None = None
        if user_evidence_text is not None and user_evidence_text != "":
            if not evidence_consent_confirmed:
                raise ValueError("Explicit evidence_consent_confirmed=true is required to attach additional evidence")
            if len(user_evidence_text.encode("utf-8")) > self._policy.max_evidence_bytes:
                raise ValueError(f"Evidence exceeds {self._policy.max_evidence_bytes} bytes")
            evidence_text = user_evidence_text
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM moderation_appeals WHERE appeal_id=? AND username=?",
                (appeal_id, username.strip().lower()),
            ).fetchone()
            if row is None:
                return None
            info_list = json.loads(row["additional_info_json"] or "[]")
            info_list.append({
                "timestamp_ms": ts,
                "message": clean_msg,
                "has_evidence": evidence_text is not None,
                "user_evidence_text": evidence_text,
            })
            self._conn.execute(
                "UPDATE moderation_appeals SET additional_info_json=?, status='open', updated_at_ms=? WHERE appeal_id=?",
                (json.dumps(info_list), ts, appeal_id),
            )
            self._conn.execute(
                "UPDATE moderation_cases SET appeal_status='open', review_status='under_review', case_version=case_version+1, updated_at_ms=? WHERE case_id=?",
                (ts, row["case_id"]),
            )
            updated = self._conn.execute("SELECT * FROM moderation_appeals WHERE appeal_id=?", (appeal_id,)).fetchone()
            return self._appeal_to_dict(dict(updated))

    def get_own_appeal(self, appeal_id: str, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM moderation_appeals WHERE appeal_id=? AND username=?",
                (appeal_id, username.strip().lower()),
            ).fetchone()
            return self._appeal_to_dict(dict(row), include_evidence_text=False) if row is not None else None

    def list_own_appeals(self, username: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM moderation_appeals WHERE username=? ORDER BY created_at_ms DESC LIMIT 50",
                (username.strip().lower(),),
            ).fetchall()
            return [self._appeal_to_dict(dict(r), include_evidence_text=False) for r in rows]

    def list_appeals_for_moderator(self, *, status: str | None = None, case_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            if case_id:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_appeals WHERE case_id=? ORDER BY created_at_ms DESC LIMIT ?",
                    (case_id, lim),
                ).fetchall()
            elif status and status in VALID_APPEAL_STATUSES:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_appeals WHERE status=? ORDER BY created_at_ms DESC LIMIT ?",
                    (status, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM moderation_appeals ORDER BY created_at_ms DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._appeal_to_dict(dict(r), include_evidence_text=True) for r in rows]

    def update_appeal_status(
        self,
        appeal_id: str,
        *,
        status: str,
        decision_note: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        if status not in VALID_APPEAL_STATUSES:
            raise ValueError(f"status must be one of {sorted(VALID_APPEAL_STATUSES)}")
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute("SELECT * FROM moderation_appeals WHERE appeal_id=?", (appeal_id,)).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE moderation_appeals SET status=?, decision_note=?, updated_at_ms=? WHERE appeal_id=?",
                (status, decision_note.strip()[:512], ts, appeal_id),
            )
            self._conn.execute(
                "UPDATE moderation_cases SET appeal_status=?, case_version=case_version+1, updated_at_ms=? WHERE case_id=?",
                (status, ts, row["case_id"]),
            )
            updated = self._conn.execute("SELECT * FROM moderation_appeals WHERE appeal_id=?", (appeal_id,)).fetchone()
            return self._appeal_to_dict(dict(updated))

    def overview_stats(self, now_ms: int | None = None) -> dict[str, int]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        recent_cut = ts - 7 * 24 * 3600 * 1000
        with self._lock:
            active_susp = int(self._conn.execute("SELECT COUNT(*) FROM enforcement_state WHERE level = 6").fetchone()[0])
            temp_restr = int(self._conn.execute("SELECT COUNT(*) FROM enforcement_state WHERE level IN (2, 3, 4)").fetchone()[0])
            pending_appeals = int(self._conn.execute("SELECT COUNT(*) FROM moderation_appeals WHERE status IN ('open', 'needs_more_info')").fetchone()[0])
            awaiting_review = int(self._conn.execute("SELECT COUNT(*) FROM moderation_cases WHERE review_status IN ('awaiting_review', 'under_review', 'escalated')").fetchone()[0])
            recently_reversed = int(self._conn.execute("SELECT COUNT(*) FROM moderation_cases WHERE review_status='resolved_restored' AND updated_at_ms >= ?", (recent_cut,)).fetchone()[0])
            confirmed_violations = int(self._conn.execute("SELECT COUNT(*) FROM moderation_cases WHERE classification IN ('verified_policy_violation', 'confirmed_abuse')").fetchone()[0])
            return {
                "active_suspensions": active_susp,
                "temporary_restrictions": temp_restr,
                "pending_appeals": pending_appeals,
                "cases_requiring_review": awaiting_review,
                "recently_reversed_suspensions": recently_reversed,
                "confirmed_policy_violations": confirmed_violations,
            }

    def _case_to_dict(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "case_id": str(row["case_id"]),
            "username": str(row["username"]),
            "identity_fingerprint_sha256": str(row["identity_fingerprint_sha256"]),
            "device_ids": json.loads(row["device_ids_json"] or "[]"),
            "enforcement_level": int(row["enforcement_level"]),
            "enforcement_type": str(row["enforcement_type"]),
            "reason": str(row["reason"]),
            "triggering_algorithm": str(row["triggering_algorithm"]),
            "triggered_rules": json.loads(row["triggered_rules_json"] or "[]"),
            "algorithm_version": str(row["algorithm_version"]),
            "policy_version": str(row["policy_version"]),
            "risk_breakdown": json.loads(row["risk_breakdown_json"] or "{}"),
            "classification": str(row["classification"]),
            "review_status": str(row["review_status"]),
            "appeal_status": str(row["appeal_status"]),
            "enforcement_timestamp_ms": int(row["enforcement_timestamp_ms"]),
            "restriction_expires_at_ms": int(row["restriction_expires_at_ms"]) if row["restriction_expires_at_ms"] is not None else None,
            "decision_history": json.loads(row["decision_history_json"] or "[]"),
            "override_active": bool(row["override_active"]),
            "origin": str(row.get("origin") or "AUTOMATED"),
            "case_version": int(row["case_version"]),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def _appeal_to_dict(self, row: dict[str, Any], *, include_evidence_text: bool = True) -> dict[str, Any]:
        info = json.loads(row["additional_info_json"] or "[]")
        if not include_evidence_text:
            info = [{k: v for k, v in i.items() if k != "user_evidence_text"} for i in info]
        return {
            "appeal_id": str(row["appeal_id"]),
            "case_id": str(row["case_id"]),
            "username": str(row["username"]),
            "enforcement_level": int(row["enforcement_level"]),
            "message": str(row["message"]),
            "has_user_submitted_evidence": bool(row["user_evidence_text"]),
            "user_evidence_text": row["user_evidence_text"] if include_evidence_text else None,
            "evidence_consent_confirmed": bool(row["evidence_consent_confirmed"]),
            "additional_info": info,
            "status": str(row["status"]),
            "decision_note": str(row["decision_note"]),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
            "expires_at_ms": int(row["expires_at_ms"]),
        }

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            return int(self._conn.execute("DELETE FROM moderation_appeals WHERE expires_at_ms <= ?", (ts,)).rowcount or 0)

    def export_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cases": [dict(r) for r in self._conn.execute("SELECT * FROM moderation_cases").fetchall()],
                "appeals": [dict(r) for r in self._conn.execute("SELECT * FROM moderation_appeals").fetchall()],
            }

    def import_state(self, state: dict[str, Any]) -> int:
        cnt = 0
        with self._lock:
            for c in state.get("cases", []):
                existing = self._conn.execute(
                    "SELECT case_version, updated_at_ms FROM moderation_cases WHERE case_id=?",
                    (str(c["case_id"]),),
                ).fetchone()
                # Monotonic case_version conflict resolution: never let a stale replica overwrite newer review/override.
                if existing is not None:
                    inc_v = int(c.get("case_version", 1))
                    cur_v = int(existing["case_version"])
                    if inc_v < cur_v or (inc_v == cur_v and int(c["updated_at_ms"]) < int(existing["updated_at_ms"])):
                        continue
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO moderation_cases (
                        case_id, username, identity_fingerprint_sha256, device_ids_json,
                        enforcement_level, enforcement_type, reason, triggering_algorithm,
                        triggered_rules_json, algorithm_version, policy_version,
                        risk_breakdown_json, classification, review_status, appeal_status,
                        enforcement_timestamp_ms, restriction_expires_at_ms, decision_history_json,
                        override_active, origin, case_version, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(c["case_id"]), str(c["username"]), str(c.get("identity_fingerprint_sha256", "")),
                        str(c.get("device_ids_json", "[]")), int(c["enforcement_level"]),
                        str(c["enforcement_type"]), str(c["reason"]), str(c.get("triggering_algorithm", "")),
                        str(c.get("triggered_rules_json", "[]")), str(c.get("algorithm_version", "1.0.0")),
                        str(c.get("policy_version", "1.0.0")), str(c.get("risk_breakdown_json", "{}")),
                        str(c.get("classification", "suspicious_behavior")), str(c["review_status"]),
                        str(c.get("appeal_status", "none")), int(c["enforcement_timestamp_ms"]),
                        c.get("restriction_expires_at_ms"), str(c.get("decision_history_json", "[]")),
                        int(c.get("override_active", 0)), str(c.get("origin", "AUTOMATED")),
                        int(c.get("case_version", 1)),
                        int(c["created_at_ms"]), int(c["updated_at_ms"]),
                    ),
                )
                cnt += 1
            for a in state.get("appeals", []):
                existing_a = self._conn.execute(
                    "SELECT updated_at_ms FROM moderation_appeals WHERE appeal_id=?",
                    (str(a["appeal_id"]),),
                ).fetchone()
                if existing_a is not None and int(a["updated_at_ms"]) < int(existing_a["updated_at_ms"]):
                    continue
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO moderation_appeals (
                        appeal_id, case_id, username, enforcement_level, message,
                        user_evidence_text, evidence_consent_confirmed, additional_info_json,
                        status, decision_note, created_at_ms, updated_at_ms, expires_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(a["appeal_id"]), str(a["case_id"]), str(a["username"]),
                        int(a["enforcement_level"]), str(a["message"]), a.get("user_evidence_text"),
                        int(a.get("evidence_consent_confirmed", 0)), str(a.get("additional_info_json", "[]")),
                        str(a["status"]), str(a.get("decision_note", "")),
                        int(a["created_at_ms"]), int(a["updated_at_ms"]), int(a["expires_at_ms"]),
                    ),
                )
                cnt += 1
        return cnt
