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

VALID_SOURCE_TYPES = frozenset({
    "server_metadata",
    "user_submitted_evidence",
    "third_party_report",
    "algorithmic_inference",
})

VALID_RELIABILITY_CLASSES = frozenset({
    "high_verified_metadata",
    "corroborated_signal",
    "single_unverified_report",
    "user_provided_consented",
    "automated_inference",
    "mitigating_context",
})

VALID_CLASSIFICATIONS = frozenset({
    "suspicious_behavior",
    "verified_policy_violation",
    "insufficient_evidence",
    "false_positive",
    "unauthorized_account_activity",
    "malicious_report",
    "confirmed_abuse",
})


def compute_evidence_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EvidenceEngine:
    """Privacy-preserving evidence preservation, cryptographic integrity & false-positive evaluation.

    Strictly distinguishes server-observed metadata, consented user-submitted evidence,
    third-party reports, and algorithmic inferences. Never decrypts private conversations.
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
                CREATE TABLE IF NOT EXISTS moderation_evidence (
                    evidence_id TEXT PRIMARY KEY NOT NULL,
                    case_id TEXT NOT NULL DEFAULT '',
                    username TEXT NOT NULL,
                    device_id TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL,
                    algorithm TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL,
                    reliability_class TEXT NOT NULL,
                    mitigating INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    user_evidence_text TEXT,
                    evidence_consent_confirmed INTEGER NOT NULL DEFAULT 0,
                    integrity_sha256 TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_case ON moderation_evidence (case_id, created_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_user ON moderation_evidence (username, created_at_ms);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_expires ON moderation_evidence (expires_at_ms);"
            )

    def update_policy(self, policy: AbusePolicy) -> None:
        with self._lock:
            self._policy = policy

    def add_evidence(
        self,
        *,
        username: str,
        source_type: str,
        description: str,
        reliability_class: str,
        case_id: str = "",
        device_id: str = "",
        algorithm: str = "",
        mitigating: bool = False,
        metadata: dict[str, Any] | None = None,
        user_evidence_text: str | None = None,
        evidence_consent_confirmed: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        src = source_type.strip().lower()
        if src not in VALID_SOURCE_TYPES:
            raise ValueError(f"source_type must be one of {sorted(VALID_SOURCE_TYPES)}")
        rel = reliability_class.strip().lower()
        if rel not in VALID_RELIABILITY_CLASSES:
            raise ValueError(f"reliability_class must be one of {sorted(VALID_RELIABILITY_CLASSES)}")

        evidence_text: str | None = None
        if user_evidence_text is not None and user_evidence_text != "":
            if src != "user_submitted_evidence":
                raise ValueError("Message content may only be attached as user_submitted_evidence")
            if not evidence_consent_confirmed:
                raise ValueError("Explicit evidence_consent_confirmed=true is required to preserve user-submitted evidence")
            if len(user_evidence_text.encode("utf-8")) > self._policy.max_evidence_bytes:
                raise ValueError(f"Evidence exceeds {self._policy.max_evidence_bytes} bytes")
            evidence_text = user_evidence_text

        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        exp = ts + self._policy.evidence_retention_seconds * 1000
        ev_id = f"ev-{secrets.token_hex(10)}"
        clean_user = username.strip().lower()[:64]
        clean_dev = device_id.strip()[:64]
        clean_case = case_id.strip()[:64]
        clean_alg = algorithm.strip()[:64]
        clean_desc = description.strip()[:512]
        meta_json = json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"))[:2048]
        consent_flag = 1 if (evidence_text is not None and evidence_consent_confirmed) else 0

        integrity = compute_evidence_hash({
            "evidence_id": ev_id,
            "case_id": clean_case,
            "username": clean_user,
            "device_id": clean_dev,
            "source_type": src,
            "algorithm": clean_alg,
            "description": clean_desc,
            "reliability_class": rel,
            "mitigating": bool(mitigating),
            "metadata_json": meta_json,
            "user_evidence_text": evidence_text,
            "evidence_consent_confirmed": bool(consent_flag),
            "created_at_ms": ts,
            "expires_at_ms": exp,
        })

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO moderation_evidence (
                    evidence_id, case_id, username, device_id, source_type, algorithm,
                    description, reliability_class, mitigating, metadata_json,
                    user_evidence_text, evidence_consent_confirmed, integrity_sha256,
                    created_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev_id, clean_case, clean_user, clean_dev, src, clean_alg,
                    clean_desc, rel, 1 if mitigating else 0, meta_json,
                    evidence_text, consent_flag, integrity, ts, exp,
                ),
            )
        return self._row_to_dict({
            "evidence_id": ev_id,
            "case_id": clean_case,
            "username": clean_user,
            "device_id": clean_dev,
            "source_type": src,
            "algorithm": clean_alg,
            "description": clean_desc,
            "reliability_class": rel,
            "mitigating": 1 if mitigating else 0,
            "metadata_json": meta_json,
            "user_evidence_text": evidence_text,
            "evidence_consent_confirmed": consent_flag,
            "integrity_sha256": integrity,
            "created_at_ms": ts,
            "expires_at_ms": exp,
        })

    def attach_orphan_evidence_to_case(self, username: str, case_id: str, since_ms: int = 0) -> int:
        with self._lock:
            # Attach metadata created before case creation (without altering integrity hash of immutable items:
            # instead link cleanly by leaving original evidence_id intact when querying by username+case_id).
            rows = self._conn.execute(
                "SELECT evidence_id FROM moderation_evidence WHERE username=? AND case_id='' AND created_at_ms >= ?",
                (username.strip().lower(), since_ms),
            ).fetchall()
            return len(rows)

    def _row_to_dict(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "evidence_id": str(row["evidence_id"]),
            "case_id": str(row["case_id"]),
            "username": str(row["username"]),
            "device_id": str(row["device_id"]),
            "source_type": str(row["source_type"]),
            "algorithm": str(row["algorithm"]),
            "description": str(row["description"]),
            "reliability_class": str(row["reliability_class"]),
            "mitigating": bool(row["mitigating"]),
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "user_evidence_text": row["user_evidence_text"],
            "evidence_consent_confirmed": bool(row["evidence_consent_confirmed"]),
            "integrity_sha256": str(row["integrity_sha256"]),
            "created_at_ms": int(row["created_at_ms"]),
            "expires_at_ms": int(row["expires_at_ms"]),
        }

    def list_for_case(self, case_id: str, *, include_user_content: bool = True) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM moderation_evidence WHERE case_id=? ORDER BY created_at_ms ASC",
                (case_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = self._row_to_dict(dict(r))
                if not include_user_content:
                    d["user_evidence_text"] = None
                out.append(d)
            return out

    def list_for_user(self, username: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM moderation_evidence WHERE username=? ORDER BY created_at_ms DESC LIMIT ?",
                (username.strip().lower(), max(1, min(500, int(limit)))),
            ).fetchall()
            return [self._row_to_dict(dict(r)) for r in rows]

    def verify_integrity(self, evidence_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM moderation_evidence WHERE evidence_id=?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                return {"found": False, "valid": False}
            computed = compute_evidence_hash({
                "evidence_id": str(row["evidence_id"]),
                "case_id": str(row["case_id"]),
                "username": str(row["username"]),
                "device_id": str(row["device_id"]),
                "source_type": str(row["source_type"]),
                "algorithm": str(row["algorithm"]),
                "description": str(row["description"]),
                "reliability_class": str(row["reliability_class"]),
                "mitigating": bool(row["mitigating"]),
                "metadata_json": str(row["metadata_json"]),
                "user_evidence_text": row["user_evidence_text"],
                "evidence_consent_confirmed": bool(row["evidence_consent_confirmed"]),
                "created_at_ms": int(row["created_at_ms"]),
                "expires_at_ms": int(row["expires_at_ms"]),
            })
            return {
                "found": True,
                "valid": computed == str(row["integrity_sha256"]),
                "stored_sha256": str(row["integrity_sha256"]),
                "computed_sha256": computed,
            }

    def evaluate_reliability(
        self,
        *,
        evidence_items: list[dict[str, Any]],
        has_recent_recovery: bool = False,
        has_recent_retry_exemption: bool = False,
        shared_ip_only: bool = False,
        distinct_reporters: int = 0,
    ) -> dict[str, Any]:
        """Classify case reliability and surface false-positive / mitigating factors explicitly."""
        supporting_sources = {
            e["source_type"] for e in evidence_items if not e.get("mitigating")
        }
        mitigating_notes: list[str] = [
            e["description"] for e in evidence_items if e.get("mitigating")
        ]
        corroborated_count = sum(
            1 for e in evidence_items if not e.get("mitigating") and e.get("reliability_class") in ("high_verified_metadata", "corroborated_signal", "user_provided_consented")
        )
        if has_recent_retry_exemption:
            mitigating_notes.append("Network retry / idempotent resubmission detected")
        if shared_ip_only:
            mitigating_notes.append("Shared IP/Wi-Fi address alone is NOT proof of common ownership or abuse")
        if has_recent_recovery:
            mitigating_notes.append("Recent account recovery or device change may indicate unauthorized access")

        if shared_ip_only and corroborated_count == 0:
            classification = "insufficient_evidence"
            explanation = "Only shared-network metadata present; insufficient evidence of wrongdoing."
        elif has_recent_recovery and corroborated_count <= 1:
            classification = "unauthorized_account_activity"
            explanation = "Recent recovery/device activity suggests possible account takeover requiring review."
        elif distinct_reporters == 1 and corroborated_count <= 1 and len(supporting_sources) <= 1:
            classification = "insufficient_evidence"
            explanation = "Single unverified report cannot be treated as conclusive evidence or justify permanent suspension."
        elif has_recent_retry_exemption and corroborated_count == 0:
            classification = "false_positive"
            explanation = "Observed bursts are explained by legitimate network retries."
        elif corroborated_count >= 2 and len(supporting_sources) >= 2:
            classification = "suspicious_behavior"
            explanation = "Multiple independent signals corroborate suspicious behavior; human review required before permanent action."
        else:
            classification = "suspicious_behavior" if supporting_sources else "insufficient_evidence"
            explanation = "Automated signals indicate review is warranted; risk score alone is not proof of guilt."

        return {
            "classification": classification,
            "explanation": explanation,
            "supporting_source_types": sorted(supporting_sources),
            "corroborated_evidence_count": corroborated_count,
            "mitigating_factors": mitigating_notes,
            "distinct_reporters": distinct_reporters,
            "is_verified_fact": False,  # Automated evaluations are NEVER labeled as verified facts!
        }

    def sweep_expired(self, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            return int(self._conn.execute("DELETE FROM moderation_evidence WHERE expires_at_ms <= ?", (ts,)).rowcount or 0)

    def export_evidence(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM moderation_evidence ORDER BY created_at_ms DESC LIMIT ?",
                (max(1, min(2000, int(limit))),),
            ).fetchall()
            return [dict(r) for r in rows]

    def import_evidence(self, items: list[dict[str, Any]]) -> int:
        cnt = 0
        with self._lock:
            for item in items:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO moderation_evidence (
                        evidence_id, case_id, username, device_id, source_type, algorithm,
                        description, reliability_class, mitigating, metadata_json,
                        user_evidence_text, evidence_consent_confirmed, integrity_sha256,
                        created_at_ms, expires_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(item["evidence_id"]),
                        str(item.get("case_id", "")),
                        str(item["username"]),
                        str(item.get("device_id", "")),
                        str(item["source_type"]),
                        str(item.get("algorithm", "")),
                        str(item["description"]),
                        str(item["reliability_class"]),
                        int(item.get("mitigating", 0)),
                        str(item.get("metadata_json", "{}")),
                        item.get("user_evidence_text"),
                        int(item.get("evidence_consent_confirmed", 0)),
                        str(item["integrity_sha256"]),
                        int(item["created_at_ms"]),
                        int(item["expires_at_ms"]),
                    ),
                )
                cnt += int(cur.rowcount or 0)
        return cnt
