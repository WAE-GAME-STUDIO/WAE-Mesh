# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from typing import Any

from .abuse_policy import AbusePolicy

VALID_REPORT_CATEGORIES = frozenset({
    "spam",
    "harassment",
    "impersonation",
    "scam",
    "threat",
    "malicious_contact_request",
    "suspicious_account",
})
VALID_REPORT_STATUSES = frozenset({
    "open",
    "under_review",
    "resolved_action_taken",
    "resolved_dismissed",
})


class ReportingEngine:
    """Privacy-preserving abuse reporting pipeline with explicit evidence consent.

    Never decrypts messages or silently uploads conversation history. User-selected
    evidence is rejected unless `evidence_consent_confirmed` is explicitly True.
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
                CREATE TABLE IF NOT EXISTS abuse_reports (
                    report_id TEXT PRIMARY KEY NOT NULL,
                    reporter_username TEXT NOT NULL,
                    reported_username TEXT NOT NULL,
                    reported_device_id TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL,
                    summary_note TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    user_evidence_text TEXT,
                    evidence_consent_confirmed INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'open',
                    resolution_note TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_reports_target ON abuse_reports (reported_username, status, created_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_reports_expires ON abuse_reports (expires_at_ms);"
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def submit_report(
        self,
        *,
        reporter_username: str,
        reported_username: str,
        category: str,
        reported_device_id: str = "",
        summary_note: str = "",
        metadata_json: str = "{}",
        user_evidence_text: str | None = None,
        evidence_consent_confirmed: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        cat = category.strip().lower()
        if cat not in VALID_REPORT_CATEGORIES:
            raise ValueError(f"category must be one of {sorted(VALID_REPORT_CATEGORIES)}")
        if reporter_username == reported_username:
            raise ValueError("Cannot report your own account")

        evidence: str | None = None
        if user_evidence_text is not None and user_evidence_text != "":
            if not evidence_consent_confirmed:
                raise ValueError("Explicit evidence_consent_confirmed=true is required to attach selected message evidence")
            encoded = user_evidence_text.encode("utf-8")
            if len(encoded) > self._policy.max_evidence_bytes:
                raise ValueError(f"Submitted evidence exceeds {self._policy.max_evidence_bytes} bytes")
            evidence = user_evidence_text

        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        exp = ts + self._policy.report_retention_seconds * 1000
        report_id = f"rep-{secrets.token_hex(12)}"
        clean_note = summary_note.strip()[:512]
        clean_meta = metadata_json[:2048] if isinstance(metadata_json, str) else "{}"

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO abuse_reports (
                    report_id, reporter_username, reported_username, reported_device_id,
                    category, summary_note, metadata_json, user_evidence_text,
                    evidence_consent_confirmed, status, created_at_ms, updated_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    report_id, reporter_username, reported_username, reported_device_id[:64],
                    cat, clean_note, clean_meta, evidence,
                    1 if (evidence is not None and evidence_consent_confirmed) else 0,
                    ts, ts, exp,
                ),
            )
        return {
            "report_id": report_id,
            "reported_username": reported_username,
            "category": cat,
            "status": "open",
            "has_user_submitted_evidence": evidence is not None,
            "expires_at_ms": exp,
        }

    def get_own_report_status(self, report_id: str, reporter_username: str) -> dict[str, Any] | None:
        status_messages = {
            "open": "Your report has been received and is awaiting moderator review.",
            "under_review": "A moderator is currently reviewing your report.",
            "resolved_action_taken": "Your report was reviewed and appropriate action was taken.",
            "resolved_dismissed": "Your report was reviewed and closed with no further action.",
        }
        with self._lock:
            row = self._conn.execute(
                """
                SELECT report_id, reported_username, category, status, created_at_ms, updated_at_ms, expires_at_ms
                FROM abuse_reports WHERE report_id=? AND reporter_username=?
                """,
                (report_id, reporter_username),
            ).fetchone()
            if row is None:
                return None
            out = dict(row)
            out["status_message"] = status_messages.get(str(out["status"]), "Report status updated.")
            return out

    def list_reports_for_user(self, reported_username: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT report_id, reporter_username, category, status, created_at_ms
                FROM abuse_reports WHERE reported_username=?
                ORDER BY created_at_ms DESC
                """,
                (reported_username,),
            ).fetchall()
            return [dict(r) for r in rows]

    def moderator_list_reports(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            if status and status in VALID_REPORT_STATUSES:
                rows = self._conn.execute(
                    "SELECT * FROM abuse_reports WHERE status=? ORDER BY created_at_ms DESC LIMIT ?",
                    (status, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM abuse_reports ORDER BY created_at_ms DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["evidence_consent_confirmed"] = bool(d["evidence_consent_confirmed"])
                d["evidence_source"] = "user_submitted_evidence" if d["user_evidence_text"] else "metadata_only"
                out.append(d)
            return out

    def moderator_update_report(self, report_id: str, *, status: str, resolution_note: str = "") -> dict[str, Any] | None:
        if status not in VALID_REPORT_STATUSES:
            raise ValueError(f"status must be one of {sorted(VALID_REPORT_STATUSES)}")
        ts = int(time.time() * 1000)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE abuse_reports SET status=?, resolution_note=?, updated_at_ms=? WHERE report_id=?",
                (status, resolution_note.strip()[:512], ts, report_id),
            )
            if (cur.rowcount or 0) == 0:
                return None
            row = self._conn.execute(
                "SELECT report_id, reported_username, category, status, resolution_note, updated_at_ms FROM abuse_reports WHERE report_id=?",
                (report_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            return int(self._conn.execute("DELETE FROM abuse_reports WHERE expires_at_ms <= ?", (ts,)).rowcount or 0)
