# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from typing import Any

from .abuse_policy import AbusePolicy

LEVEL_LABELS = {
    0: "normal",
    1: "warning",
    2: "messaging_cooldown",
    3: "contact_request_restriction",
    4: "temporary_account_restriction",
    5: "human_moderation_review",
    6: "account_suspended",
}

ORIGIN_AUTOMATED = "AUTOMATED"
ORIGIN_HUMAN_MODERATOR = "HUMAN_MODERATOR"
ORIGIN_OWNER_ADMIN = "OWNER_ADMINISTRATOR"

VALID_ORIGINS = frozenset({
    ORIGIN_AUTOMATED,
    ORIGIN_HUMAN_MODERATOR,
    ORIGIN_OWNER_ADMIN,
})

OWNER_ACTOR_TYPES = frozenset({"owner", "enforcement_admin"})
HUMAN_ACTOR_TYPES = frozenset({"moderator", "enforcement_admin", "owner"})


def origin_for_actor(actor_type: str) -> str:
    if actor_type in OWNER_ACTOR_TYPES:
        return ORIGIN_OWNER_ADMIN
    if actor_type == "moderator":
        return ORIGIN_HUMAN_MODERATOR
    return ORIGIN_AUTOMATED


def _origin_rank(origin: str) -> int:
    if origin == ORIGIN_OWNER_ADMIN:
        return 2
    if origin == ORIGIN_HUMAN_MODERATOR:
        return 1
    return 0


class EnforcementEngine:
    """Graduated enforcement (Levels 0..6), monotonic human overrides & conflict-safe replication.

    Key guarantees:
      - `state_version` and `override_epoch` increase monotonically so stale replicas cannot
        overwrite a newer human unlock or decision.
      - `cleared_events_before_ms` prevents stale historical detection events from immediately
        re-suspending an unlocked account, while NEW independent abuse remains detectable.
      - Distinct from device revocation (`devices.revoked_at_ms`) and recipient blocks (`recipient_blocks`).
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
                CREATE TABLE IF NOT EXISTS enforcement_state (
                    username TEXT PRIMARY KEY NOT NULL,
                    level INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '',
                    triggered_by_algorithm TEXT NOT NULL DEFAULT '',
                    signals_json TEXT NOT NULL DEFAULT '{}',
                    actor_type TEXT NOT NULL DEFAULT 'system',
                    set_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER,
                    state_version INTEGER NOT NULL DEFAULT 1,
                    override_epoch INTEGER NOT NULL DEFAULT 0,
                    cleared_events_before_ms INTEGER NOT NULL DEFAULT 0,
                    case_id TEXT NOT NULL DEFAULT '',
                    override_active INTEGER NOT NULL DEFAULT 0,
                    origin TEXT NOT NULL DEFAULT 'AUTOMATED',
                    actor_id TEXT NOT NULL DEFAULT 'system',
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]'
                );
                """
            )
            # Idempotent migration for pre-existing databases.
            cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(enforcement_state)").fetchall()}
            migrations = (
                ("state_version", "INTEGER NOT NULL DEFAULT 1"),
                ("override_epoch", "INTEGER NOT NULL DEFAULT 0"),
                ("cleared_events_before_ms", "INTEGER NOT NULL DEFAULT 0"),
                ("case_id", "TEXT NOT NULL DEFAULT ''"),
                ("override_active", "INTEGER NOT NULL DEFAULT 0"),
                ("origin", "TEXT NOT NULL DEFAULT 'AUTOMATED'"),
                ("actor_id", "TEXT NOT NULL DEFAULT 'system'"),
                ("evidence_refs_json", "TEXT NOT NULL DEFAULT '[]'"),
            )
            for col_name, col_def in migrations:
                if col_name not in cols:
                    self._conn.execute(f"ALTER TABLE enforcement_state ADD COLUMN {col_name} {col_def};")

            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enforcement_audit_log (
                    audit_id TEXT PRIMARY KEY NOT NULL,
                    username TEXT NOT NULL,
                    previous_level INTEGER NOT NULL,
                    new_level INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    triggered_by_algorithm TEXT NOT NULL,
                    signals_json TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    origin TEXT NOT NULL DEFAULT 'AUTOMATED',
                    actor_id TEXT NOT NULL DEFAULT 'system',
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                    expires_at_ms INTEGER,
                    created_at_ms INTEGER NOT NULL
                );
                """
            )
            audit_cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(enforcement_audit_log)").fetchall()}
            for col_name, col_def in (
                ("origin", "TEXT NOT NULL DEFAULT 'AUTOMATED'"),
                ("actor_id", "TEXT NOT NULL DEFAULT 'system'"),
                ("evidence_refs_json", "TEXT NOT NULL DEFAULT '[]'"),
            ):
                if col_name not in audit_cols:
                    self._conn.execute(f"ALTER TABLE enforcement_audit_log ADD COLUMN {col_name} {col_def};")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enforcement_appeals (
                    appeal_id TEXT PRIMARY KEY NOT NULL,
                    username TEXT NOT NULL,
                    enforcement_level INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    moderator_note TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                """
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def _default_state(self, username: str) -> dict[str, Any]:
        return {
            "username": username,
            "level": 0,
            "level_label": LEVEL_LABELS[0],
            "reason": "",
            "triggered_by_algorithm": "",
            "signals": {},
            "actor_type": "system",
            "origin": ORIGIN_AUTOMATED,
            "actor_id": "system",
            "evidence_refs": [],
            "expires_at_ms": None,
            "state_version": 0,
            "override_epoch": 0,
            "cleared_events_before_ms": 0,
            "case_id": "",
            "override_active": False,
            "restored": False,
        }

    def get_effective_state(self, username: str, now_ms: int | None = None) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        uname = username.strip().lower()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM enforcement_state WHERE username=?",
                (uname,),
            ).fetchone()
            if row is None:
                return self._default_state(uname)
            exp = row["expires_at_ms"]
            lvl = int(row["level"])
            if exp is not None and int(exp) <= ts and lvl > 0 and lvl < 6:
                new_ver = int(row["state_version"]) + 1
                cleared_ms = int(row["cleared_events_before_ms"])
                override_ep = int(row["override_epoch"])
                cid = str(row["case_id"] or "")
                self._conn.execute(
                    """
                    UPDATE enforcement_state SET
                        level=0, reason='restriction_expired_auto_restored',
                        triggered_by_algorithm='enforcement_expiry',
                        actor_type='system', origin='AUTOMATED', actor_id='system',
                        expires_at_ms=NULL, set_at_ms=?, state_version=?, override_active=0
                    WHERE username=?
                    """,
                    (ts, new_ver, uname),
                )
                self._append_audit(
                    username=uname,
                    previous_level=lvl,
                    new_level=0,
                    reason="restriction_expired_auto_restored",
                    triggered_by_algorithm="enforcement_expiry",
                    signals={"case_id": cid},
                    actor_type="system",
                    origin=ORIGIN_AUTOMATED,
                    actor_id="system",
                    evidence_refs=[],
                    expires_at_ms=None,
                    now_ms=ts,
                )
                return {
                    "username": uname,
                    "level": 0,
                    "level_label": LEVEL_LABELS[0],
                    "reason": "restriction_expired_auto_restored",
                    "triggered_by_algorithm": "enforcement_expiry",
                    "signals": {},
                    "actor_type": "system",
                    "origin": ORIGIN_AUTOMATED,
                    "actor_id": "system",
                    "evidence_refs": [],
                    "set_at_ms": ts,
                    "expires_at_ms": None,
                    "state_version": new_ver,
                    "override_epoch": override_ep,
                    "cleared_events_before_ms": cleared_ms,
                    "case_id": cid,
                    "override_active": False,
                    "restored": True,
                }
            eff_origin = str(row["origin"] or origin_for_actor(str(row["actor_type"])))
            eff_actor_id = str(row["actor_id"] or str(row["actor_type"]))
            try:
                ev_refs = json.loads(row["evidence_refs_json"] or "[]")
            except ValueError:
                ev_refs = []
            return {
                "username": uname,
                "level": lvl,
                "level_label": LEVEL_LABELS.get(lvl, "unknown"),
                "reason": str(row["reason"]),
                "triggered_by_algorithm": str(row["triggered_by_algorithm"]),
                "signals": json.loads(row["signals_json"] or "{}"),
                "actor_type": str(row["actor_type"]),
                "origin": eff_origin,
                "actor_id": eff_actor_id,
                "evidence_refs": ev_refs if isinstance(ev_refs, list) else [],
                "set_at_ms": int(row["set_at_ms"]),
                "expires_at_ms": int(exp) if exp is not None else None,
                "state_version": int(row["state_version"]),
                "override_epoch": int(row["override_epoch"]),
                "cleared_events_before_ms": int(row["cleared_events_before_ms"]),
                "case_id": str(row["case_id"] or ""),
                "override_active": bool(row["override_active"]),
                "restored": bool(row["override_active"]) and lvl == 0,
            }

    def get_cleared_events_before_ms(self, username: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT cleared_events_before_ms FROM enforcement_state WHERE username=?",
                (username.strip().lower(),),
            ).fetchone()
            return int(row["cleared_events_before_ms"]) if row is not None else 0

    def _recent_auto_restriction_count(self, now_ms: int) -> int:
        cut = now_ms - 3600 * 1000
        return int(
            self._conn.execute(
                "SELECT COUNT(*) FROM enforcement_audit_log WHERE actor_type='system' AND new_level >= 2 AND created_at_ms > ?",
                (cut,),
            ).fetchone()[0]
        )

    def apply_level(
        self,
        *,
        username: str,
        level: int,
        reason: str,
        triggered_by_algorithm: str,
        signals: dict[str, Any] | None = None,
        actor_type: str = "system",
        actor_id: str | None = None,
        origin: str | None = None,
        evidence_refs: list[str] | None = None,
        duration_seconds: int | None = None,
        case_id: str = "",
        confirm_permanent: bool = False,
        clear_prior_events: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        if level not in LEVEL_LABELS:
            raise ValueError("Enforcement level must be 0..6")
        is_human_actor = actor_type in HUMAN_ACTOR_TYPES
        if level == 6 and not is_human_actor and not (actor_type == "system" and self._policy.automated_permanent_ban_enabled):
            raise PermissionError("Automated permanent bans are disabled by policy")
        if level == 6 and is_human_actor and not confirm_permanent:
            raise ValueError("Explicit confirm_permanent=true is required for Level 6 permanent suspension")
        if level == 6 and actor_type == "system" and not confirm_permanent:
            raise ValueError("Explicit policy confirmation is required for automated Level 6 permanent ban")

        eff_origin = origin if origin in VALID_ORIGINS else origin_for_actor(actor_type)
        eff_actor_id = (actor_id or actor_type).strip()[:64]
        eff_refs = [str(x)[:128] for x in (evidence_refs or []) if str(x).strip()][:50]

        uname = username.strip().lower()
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        sig_obj = signals or {}
        with self._lock:
            current = self.get_effective_state(uname, now_ms=ts)
            prev_level = int(current["level"])
            prev_ver = int(current["state_version"])
            prev_epoch = int(current["override_epoch"])
            prev_cleared = int(current["cleared_events_before_ms"])
            prev_case = str(current["case_id"] or "")
            prev_origin = str(current.get("origin") or origin_for_actor(str(current.get("actor_type", "system"))))

            is_human = actor_type in HUMAN_ACTOR_TYPES
            if actor_type == "moderator" and prev_origin == ORIGIN_OWNER_ADMIN and current.get("override_active"):
                raise PermissionError("An OWNER_ADMINISTRATOR decision cannot be overridden by a moderator")
            if not is_human and current.get("actor_type") in HUMAN_ACTOR_TYPES and current.get("override_active") and level <= prev_level:
                return current
            if not is_human and level <= prev_level:
                return current

            # Circuit breaker against accidental mass automated restrictions.
            if not is_human and level >= 2:
                if self._recent_auto_restriction_count(ts) >= self._policy.max_auto_restrictions_per_hour:
                    return current

            exp_ms: int | None = None
            if level > 0 and level < 6:
                if duration_seconds is not None and duration_seconds > 0:
                    exp_ms = ts + duration_seconds * 1000
                elif level == 2:
                    exp_ms = ts + self._policy.level2_duration_seconds * 1000
                elif level == 3:
                    exp_ms = ts + self._policy.level3_duration_seconds * 1000
                elif level == 4:
                    exp_ms = ts + self._policy.level4_duration_seconds * 1000

            new_ver = prev_ver + 1
            new_epoch = prev_epoch + 1 if is_human else prev_epoch
            new_cleared = max(prev_cleared, ts) if (is_human and (level == 0 or clear_prior_events)) else prev_cleared
            override_flag = 1 if is_human else 0
            eff_case = case_id or prev_case

            # Keep row even at level 0 when written by human override or expiry so monotonic
            # state_version + cleared_events_before_ms survive restarts and replicate safely.
            self._conn.execute(
                """
                INSERT OR REPLACE INTO enforcement_state (
                    username, level, reason, triggered_by_algorithm,
                    signals_json, actor_type, set_at_ms, expires_at_ms,
                    state_version, override_epoch, cleared_events_before_ms,
                    case_id, override_active, origin, actor_id, evidence_refs_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uname, level, reason.strip()[:512], triggered_by_algorithm,
                    json.dumps(sig_obj, sort_keys=True), actor_type, ts, exp_ms,
                    new_ver, new_epoch, new_cleared, eff_case, override_flag,
                    eff_origin, eff_actor_id, json.dumps(eff_refs),
                ),
            )
            self._append_audit(
                username=uname,
                previous_level=prev_level,
                new_level=level,
                reason=reason.strip()[:512],
                triggered_by_algorithm=triggered_by_algorithm,
                signals=sig_obj,
                actor_type=actor_type,
                origin=eff_origin,
                actor_id=eff_actor_id,
                evidence_refs=eff_refs,
                expires_at_ms=exp_ms,
                now_ms=ts,
            )
            return self.get_effective_state(uname, now_ms=ts)

    def _append_audit(
        self,
        *,
        username: str,
        previous_level: int,
        new_level: int,
        reason: str,
        triggered_by_algorithm: str,
        signals: dict[str, Any],
        actor_type: str,
        origin: str = ORIGIN_AUTOMATED,
        actor_id: str = "system",
        evidence_refs: list[str] | None = None,
        expires_at_ms: int | None,
        now_ms: int,
    ) -> None:
        audit_id = f"enf-{secrets.token_hex(12)}"
        self._conn.execute(
            """
            INSERT INTO enforcement_audit_log (
                audit_id, username, previous_level, new_level, reason,
                triggered_by_algorithm, signals_json, actor_type, origin, actor_id,
                evidence_refs_json, expires_at_ms, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id, username, previous_level, new_level, reason,
                triggered_by_algorithm, json.dumps(signals, sort_keys=True),
                actor_type, origin, actor_id, json.dumps(evidence_refs or []),
                expires_at_ms, now_ms,
            ),
        )

    def submit_appeal(self, username: str, message: str, now_ms: int | None = None) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        state = self.get_effective_state(username, now_ms=ts)
        if int(state["level"]) == 0:
            raise ValueError("No active restriction to appeal")
        clean_msg = message.strip()[:1024]
        if not clean_msg:
            raise ValueError("Appeal message is required")
        appeal_id = f"app-{secrets.token_hex(10)}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enforcement_appeals (appeal_id, username, enforcement_level, message, status, created_at_ms, updated_at_ms)
                VALUES (?, ?, ?, ?, 'open', ?, ?)
                """,
                (appeal_id, username, int(state["level"]), clean_msg, ts, ts),
            )
        return {"appeal_id": appeal_id, "username": username, "status": "open", "enforcement_level": int(state["level"])}

    def moderator_resolve_appeal(self, appeal_id: str, *, decision: str, note: str = "") -> dict[str, Any] | None:
        if decision not in ("accepted", "rejected"):
            raise ValueError("decision must be 'accepted' or 'rejected'")
        ts = int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute("SELECT * FROM enforcement_appeals WHERE appeal_id=?", (appeal_id,)).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE enforcement_appeals SET status=?, moderator_note=?, updated_at_ms=? WHERE appeal_id=?",
                (decision, note.strip()[:512], ts, appeal_id),
            )
            if decision == "accepted":
                self.apply_level(
                    username=row["username"],
                    level=0,
                    reason=f"appeal_accepted:{appeal_id}",
                    triggered_by_algorithm="human_appeal_review",
                    signals={"appeal_id": appeal_id},
                    actor_type="enforcement_admin",
                    clear_prior_events=True,
                    now_ms=ts,
                )
            return {
                "appeal_id": appeal_id,
                "username": row["username"],
                "status": decision,
                "restored_to_normal": decision == "accepted",
            }

    def list_appeals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            if status in ("open", "accepted", "rejected"):
                rows = self._conn.execute(
                    "SELECT * FROM enforcement_appeals WHERE status=? ORDER BY created_at_ms DESC LIMIT ?",
                    (status, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM enforcement_appeals ORDER BY created_at_ms DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [dict(r) for r in rows]

    def audit_log(self, username: str | None = None, *, origin: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        clauses: list[str] = []
        params: list[Any] = []
        if username:
            clauses.append("username=?")
            params.append(username.strip().lower())
        if origin and origin in VALID_ORIGINS:
            clauses.append("origin=?")
            params.append(origin)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM enforcement_audit_log {where} ORDER BY created_at_ms DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["evidence_refs"] = json.loads(d.get("evidence_refs_json") or "[]")
                except ValueError:
                    d["evidence_refs"] = []
                out.append(d)
            return out

    def export_state(self, *, replace_user: str | None = None) -> dict[str, Any]:
        with self._lock:
            out: dict[str, Any] = {
                "states": [dict(r) for r in self._conn.execute("SELECT * FROM enforcement_state").fetchall()],
                "audit_log": [dict(r) for r in self._conn.execute("SELECT * FROM enforcement_audit_log").fetchall()],
            }
            if replace_user:
                out["replace_user"] = replace_user
            return out

    def import_state(self, state: dict[str, Any]) -> int:
        """Apply replicated enforcement state with monotonic version & human-override conflict resolution.

        A stale replica snapshot (lower state_version or lower override_epoch) can NEVER
        overwrite a newer human unlock or restore decision.
        """
        cnt = 0
        with self._lock:
            for s in state.get("states", []):
                uname = str(s["username"]).strip().lower()
                inc_ver = int(s.get("state_version", 1))
                inc_epoch = int(s.get("override_epoch", 0))
                inc_ts = int(s["set_at_ms"])
                inc_actor = str(s["actor_type"])
                inc_origin = str(s.get("origin") or origin_for_actor(inc_actor))
                inc_actor_id = str(s.get("actor_id") or inc_actor)
                inc_refs_json = str(s.get("evidence_refs_json") or "[]")
                inc_cleared = int(s.get("cleared_events_before_ms", 0))

                cur = self._conn.execute(
                    "SELECT state_version, override_epoch, set_at_ms, actor_type, origin, cleared_events_before_ms FROM enforcement_state WHERE username=?",
                    (uname,),
                ).fetchone()
                if cur is not None:
                    cur_ver = int(cur["state_version"])
                    cur_epoch = int(cur["override_epoch"])
                    cur_ts = int(cur["set_at_ms"])
                    cur_actor = str(cur["actor_type"])
                    cur_origin = str(cur["origin"] or origin_for_actor(cur_actor))
                    cur_cleared = int(cur["cleared_events_before_ms"])
                    if inc_ver < cur_ver:
                        continue
                    if inc_ver == cur_ver:
                        if inc_epoch < cur_epoch:
                            continue
                        if inc_epoch == cur_epoch:
                            if _origin_rank(inc_origin) < _origin_rank(cur_origin):
                                continue
                            if _origin_rank(inc_origin) == _origin_rank(cur_origin) and inc_ts < cur_ts:
                                continue
                    # Never regress cleared_events_before_ms watermark backwards.
                    inc_cleared = max(inc_cleared, cur_cleared)

                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO enforcement_state (
                        username, level, reason, triggered_by_algorithm,
                        signals_json, actor_type, set_at_ms, expires_at_ms,
                        state_version, override_epoch, cleared_events_before_ms,
                        case_id, override_active, origin, actor_id, evidence_refs_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uname, int(s["level"]), str(s["reason"]), str(s["triggered_by_algorithm"]),
                        str(s["signals_json"]), inc_actor, inc_ts, s.get("expires_at_ms"),
                        inc_ver, inc_epoch, inc_cleared, str(s.get("case_id", "")),
                        int(s.get("override_active", 0)), inc_origin, inc_actor_id, inc_refs_json,
                    ),
                )
                cnt += 1
            for a in state.get("audit_log", []):
                a_actor = str(a["actor_type"])
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO enforcement_audit_log (
                        audit_id, username, previous_level, new_level, reason,
                        triggered_by_algorithm, signals_json, actor_type, origin, actor_id,
                        evidence_refs_json, expires_at_ms, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        a["audit_id"], a["username"], int(a["previous_level"]), int(a["new_level"]),
                        a["reason"], a["triggered_by_algorithm"], a["signals_json"],
                        a_actor, str(a.get("origin") or origin_for_actor(a_actor)),
                        str(a.get("actor_id") or a_actor), str(a.get("evidence_refs_json") or "[]"),
                        a.get("expires_at_ms"), int(a["created_at_ms"]),
                    ),
                )
                cnt += 1
        return cnt
