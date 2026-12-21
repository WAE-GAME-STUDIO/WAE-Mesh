# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

from dataclasses import replace

from .abuse_policy import AbusePolicy
from .behavioral_detection import BehavioralDetector
from .enforcement_engine import (
    ORIGIN_AUTOMATED,
    EnforcementEngine,
    OWNER_ACTOR_TYPES,
    origin_for_actor,
)
from .evidence_engine import EvidenceEngine
from .moderation_audit import TamperEvidentAuditLog
from .moderation_cases import ModerationCaseEngine
from .operator_rbac import OperatorRbacStore
from .rate_limiter import PersistentAdaptiveRateLimiter, RateLimitDecision
from .recipient_protection import RecipientProtectionEngine
from .reporting_engine import ReportingEngine
from .reputation_engine import ReputationEngine, RiskAssessment

MUTABLE_POLICY_FIELDS: dict[str, type] = {
    "automated_moderation_enabled": bool,
    "automated_permanent_ban_enabled": bool,
    "threshold_warning": float,
    "threshold_cooldown": float,
    "threshold_contact_restrict": float,
    "threshold_temp_restrict": float,
    "threshold_human_review": float,
    "threshold_permanent_ban": float,
    "level2_duration_seconds": int,
    "level3_duration_seconds": int,
    "level4_duration_seconds": int,
    "max_auto_restrictions_per_hour": int,
    "msg_limit_new_account_per_min": int,
    "msg_limit_established_account_per_min": int,
    "contact_req_limit_new_per_hour": int,
    "contact_req_limit_established_per_hour": int,
    "base_pow_difficulty_bits": int,
    "appeal_limit_per_account_per_day": int,
    "min_distinct_reporters_for_corroboration": int,
    "min_independent_signals_for_auto_restrict": int,
    "version": str,
}


class TrustAndAbuseEngine:
    """Facade integrating all 7 Trust & Abuse algorithms + Evidence, Cases, Appeals, Audit Chain & Human Override."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock, policy: AbusePolicy) -> None:
        self._conn = conn
        self._lock = lock
        self.policy = policy
        self._default_policy = policy
        self.rate_limiter = PersistentAdaptiveRateLimiter(conn, lock, policy)
        self.behavior = BehavioralDetector(conn, lock, policy)
        self.recipient_protection = RecipientProtectionEngine(conn, lock)
        self.reputation = ReputationEngine(policy)
        self.reporting = ReportingEngine(conn, lock, policy)
        self.enforcement = EnforcementEngine(conn, lock, policy)
        self.evidence = EvidenceEngine(conn, lock, policy)
        self.audit = TamperEvidentAuditLog(conn, lock, policy)
        self.cases = ModerationCaseEngine(conn, lock, policy)
        self.operators = OperatorRbacStore(conn, lock)
        # Re-apply any persisted owner policy overrides across restarts
        overrides, pol_ver = self.operators.load_policy_overrides()
        self.policy_revision = pol_ver
        if overrides:
            self._apply_policy_dict(overrides)

    def _apply_policy_dict(self, overrides: dict[str, Any]) -> None:
        safe: dict[str, Any] = {}
        for k, v in overrides.items():
            expected = MUTABLE_POLICY_FIELDS.get(k)
            if expected is None:
                continue
            if expected is bool:
                safe[k] = bool(v)
            elif expected is int:
                iv = int(v)
                if iv < 0 or iv > 365 * 24 * 3600:
                    raise ValueError(f"Policy field {k} out of range")
                safe[k] = iv
            elif expected is float:
                fv = float(v)
                if fv < 0.0 or fv > 1000.0:
                    raise ValueError(f"Policy field {k} out of range")
                safe[k] = fv
            elif expected is str:
                safe[k] = str(v).strip()[:32]
        if safe:
            self.policy = replace(self.policy, **safe)
            self._propagate_policy()

    def _propagate_policy(self) -> None:
        self.rate_limiter.update_policy(self.policy)
        self.behavior.update_policy(self.policy)
        self.reputation.update_policy(self.policy)
        self.reporting.update_policy(self.policy)
        self.enforcement.update_policy(self.policy)
        self.evidence.update_policy(self.policy)
        self.audit.update_policy(self.policy)
        self.cases.update_policy(self.policy)

    def update_policy_overrides(self, updates: dict[str, Any], *, actor_role: str, actor_id: str) -> dict[str, Any]:
        if actor_role not in OWNER_ACTOR_TYPES:
            raise PermissionError("Only the owner/administrator can update moderation policies")
        clean_updates: dict[str, Any] = {}
        for k, v in updates.items():
            if k not in MUTABLE_POLICY_FIELDS:
                raise ValueError(f"Policy field '{k}' is not configurable")
            expected = MUTABLE_POLICY_FIELDS[k]
            if expected is bool:
                clean_updates[k] = bool(v)
            elif expected is int:
                iv = int(v)
                if iv < 0 or iv > 365 * 24 * 3600:
                    raise ValueError(f"Policy field {k} out of range")
                clean_updates[k] = iv
            elif expected is float:
                fv = float(v)
                if fv < 0.0 or fv > 1000.0:
                    raise ValueError(f"Policy field {k} out of range")
                clean_updates[k] = fv
            elif expected is str:
                clean_updates[k] = str(v).strip()[:32]
        if not clean_updates:
            raise ValueError("No valid policy fields provided")
        existing, _ = self.operators.load_policy_overrides()
        merged = dict(existing)
        merged.update(clean_updates)
        self._apply_policy_dict(clean_updates)
        self.policy_revision = self.operators.save_policy_overrides(merged, updated_by=actor_id)
        self.audit.record(
            action_type="owner_policy_updated",
            actor_role=actor_role,
            actor_id=actor_id,
            summary=f"Updated policy keys: {', '.join(sorted(clean_updates.keys()))}",
            details={"updates": clean_updates, "policy_revision": self.policy_revision},
        )
        return {"policy": self.policy.to_public_dict(), "policy_revision": self.policy_revision}

    def rollback_policy_to_default(self, *, actor_role: str = "enforcement_admin", actor_id: str = "admin") -> dict[str, Any]:
        self.policy = self._default_policy
        self._propagate_policy()
        self.policy_revision = self.operators.clear_policy_overrides(updated_by=actor_id)
        self.audit.record(
            action_type="policy_rollback",
            actor_role=actor_role,
            actor_id=actor_id,
            summary=f"Rolled policy back to default version {self.policy.version}",
            details={"policy_version": self.policy.version, "policy_revision": self.policy_revision},
        )
        return {"rolled_back": True, "policy_version": self.policy.version, "policy_revision": self.policy_revision}

    def is_new_account(self, account_created_at_ms: int, now_ms: int | None = None) -> bool:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        return (ts - account_created_at_ms) < self.policy.new_account_age_seconds * 1000

    def evaluate_and_update_risk(self, username: str, *, auto_enforce: bool = True, now_ms: int | None = None) -> RiskAssessment:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        uname = username.strip().lower()
        cleared_before = self.enforcement.get_cleared_events_before_ms(uname)

        # Exclude stale historical events cleared by an authoritative human unlock/override!
        raw_signals = self.behavior.fetch_user_signals(uname, now_ms=ts)
        signals = [s for s in raw_signals if int(s.get("created_at_ms", 0)) > cleared_before]
        raw_reports = self.reporting.list_reports_for_user(uname)
        reports = [r for r in raw_reports if int(r.get("created_at_ms", 0)) > cleared_before]

        assessment = self.reputation.assess(username=uname, behavior_signals=signals, reports=reports, now_ms=ts)
        if auto_enforce and self.policy.automated_moderation_enabled and assessment.recommended_level >= 1:
            target_level = assessment.recommended_level if self.policy.automated_permanent_ban_enabled else min(5, assessment.recommended_level)
            cur = self.enforcement.get_effective_state(uname, now_ms=ts)
            # Only escalate above current automated state (or new abuse after an unlock watermark).
            if target_level > int(cur["level"]):
                case_id = str(cur.get("case_id") or "")
                ev_refs: list[str] = []
                if target_level >= 2:
                    rules = [k for k, v in assessment.contributions.items() if v >= 5.0]
                    ev_list = self.evidence.list_for_user(uname, limit=25)
                    reliability = self.evidence.evaluate_reliability(
                        evidence_items=ev_list,
                        has_recent_recovery=self.behavior.count_recent_events(event_type="account_recovered", username=uname, window_seconds=24 * 3600, now_ms=ts) > 0,
                        distinct_reporters=len({str(r["reporter_username"]) for r in reports if r.get("status") != "resolved_dismissed"}),
                    )
                    case = self.cases.create_or_update_case(
                        username=uname,
                        enforcement_level=target_level,
                        reason=assessment.explanation,
                        triggering_algorithm="reputation_engine",
                        triggered_rules=rules,
                        risk_breakdown={"total_score": assessment.total_score, "contributions": assessment.contributions},
                        classification=reliability["classification"],
                        review_status="resolved_permanent" if target_level == 6 else "awaiting_review",
                        actor="system",
                        origin=ORIGIN_AUTOMATED,
                        now_ms=ts,
                    )
                    case_id = case["case_id"]
                    ev_created = self.evidence.add_evidence(
                        username=uname,
                        case_id=case_id,
                        source_type="algorithmic_inference",
                        algorithm="reputation_engine",
                        description=assessment.explanation,
                        reliability_class="automated_inference",
                        metadata={"total_score": assessment.total_score, "independent_signals": assessment.independent_signal_count, "is_verified_fact": False},
                        now_ms=ts,
                    )
                    if ev_created.get("evidence_id"):
                        ev_refs.append(str(ev_created["evidence_id"]))
                    self.audit.record(
                        action_type="automated_permanent_ban" if target_level == 6 else "automated_enforcement_case_created",
                        actor_role="system",
                        actor_id="reputation_engine",
                        case_id=case_id,
                        username=uname,
                        summary=f"Automated Level {target_level} applied: {assessment.explanation}",
                        details={"origin": ORIGIN_AUTOMATED, "level": target_level, "risk_score": assessment.total_score, "rules": rules, "cleared_before_ms": cleared_before, "evidence_refs": ev_refs},
                        now_ms=ts,
                    )

                self.enforcement.apply_level(
                    username=uname,
                    level=target_level,
                    reason=assessment.explanation,
                    triggered_by_algorithm="reputation_engine",
                    signals=assessment.contributions,
                    actor_type="system",
                    actor_id="reputation_engine",
                    origin=ORIGIN_AUTOMATED,
                    evidence_refs=ev_refs,
                    case_id=case_id,
                    confirm_permanent=(target_level == 6),
                    now_ms=ts,
                )
        return assessment

    def apply_human_override(
        self,
        *,
        username: str,
        new_level: int,
        reason: str,
        actor_role: str,
        actor_id: str,
        case_id: str | None = None,
        evidence_refs: list[str] | None = None,
        duration_seconds: int | None = None,
        classification: str | None = None,
        confirm_permanent: bool = False,
        clear_prior_events: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Authoritative human/owner decision (manual enforce, restore, reduce, extend, uphold, permanent suspend)."""
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        uname = username.strip().lower()
        prev = self.enforcement.get_effective_state(uname, now_ms=ts)
        origin = origin_for_actor(actor_role)

        if actor_role == "moderator" and prev.get("origin") == "OWNER_ADMINISTRATOR" and prev.get("override_active"):
            raise PermissionError("An OWNER_ADMINISTRATOR decision cannot be overridden by a moderator")
        if new_level == 6 and actor_role not in ("moderator", "enforcement_admin", "owner"):
            raise PermissionError("Level 6 permanent suspension requires an authorized moderator or owner")

        eff_refs = [str(x)[:128] for x in (evidence_refs or []) if str(x).strip()][:50]
        review_status = "resolved_restored" if new_level == 0 else ("resolved_permanent" if new_level == 6 else "resolved_upheld")
        case = self.cases.create_or_update_case(
            username=uname,
            enforcement_level=new_level,
            reason=reason,
            triggering_algorithm=f"manual_enforcement:{actor_role}",
            classification=classification or ("false_positive" if new_level == 0 else ("confirmed_abuse" if new_level == 6 else "suspicious_behavior")),
            review_status=review_status,
            actor=f"{actor_role}:{actor_id}",
            origin=origin,
            override_active=True,
            case_id=case_id,
            now_ms=ts,
        )
        updated = self.enforcement.apply_level(
            username=uname,
            level=new_level,
            reason=reason,
            triggered_by_algorithm=f"manual_enforcement:{actor_role}",
            signals={"case_id": case["case_id"], "actor_id": actor_id},
            actor_type=actor_role,
            actor_id=actor_id,
            origin=origin,
            evidence_refs=eff_refs,
            duration_seconds=duration_seconds,
            case_id=case["case_id"],
            confirm_permanent=confirm_permanent,
            clear_prior_events=clear_prior_events or (new_level == 0),
            now_ms=ts,
        )
        self.audit.record(
            action_type="human_override_restore" if new_level == 0 else ("permanent_suspension" if new_level == 6 else "restriction_updated"),
            actor_role=actor_role,
            actor_id=actor_id,
            case_id=case["case_id"],
            username=uname,
            summary=f"{origin} ({actor_id}) changed level {prev['level']} -> {new_level}: {reason}",
            details={
                "origin": origin,
                "previous_origin": prev.get("origin"),
                "previous_level": prev["level"],
                "new_level": new_level,
                "previous_state_version": prev["state_version"],
                "new_state_version": updated["state_version"],
                "cleared_events_before_ms": updated["cleared_events_before_ms"],
                "evidence_refs": eff_refs,
                "reason": reason,
            },
            now_ms=ts,
        )
        return {"enforcement": updated, "case": case}

    def check_account_can_send(self, username: str, now_ms: int | None = None) -> dict[str, Any]:
        state = self.enforcement.get_effective_state(username, now_ms=now_ms)
        lvl = int(state["level"])
        if lvl in (2, 4, 6):
            return {"allowed": False, "state": state}
        return {"allowed": True, "state": state}

    def check_account_can_request_contact(self, username: str, now_ms: int | None = None) -> dict[str, Any]:
        state = self.enforcement.get_effective_state(username, now_ms=now_ms)
        lvl = int(state["level"])
        if lvl in (3, 4, 6):
            return {"allowed": False, "state": state}
        return {"allowed": True, "state": state}

    def check_registration_limits(self, raw_ip: str, now_ms: int | None = None) -> RateLimitDecision:
        ip_hash = self.rate_limiter.hash_ip(raw_ip)
        return self.rate_limiter.check_bucket(
            "register_ip", ip_hash, self.policy.register_limit_per_ip_per_hour, 3600,
            apply_progressive_cooldown=False, now_ms=now_ms,
        )

    def check_recovery_limits(self, username: str, now_ms: int | None = None) -> RateLimitDecision:
        dec = self.rate_limiter.check_bucket(
            "recovery_account", username, self.policy.recovery_limit_per_account_per_hour, 3600,
            apply_progressive_cooldown=True, now_ms=now_ms,
        )
        if not dec.allowed:
            self.behavior.record_event(event_type="signal_sybil_reg", username=username, severity=0.8, created_at_ms=now_ms)
            self.evaluate_and_update_risk(username, now_ms=now_ms)
        return dec

    def check_report_limits(self, reporter_username: str, now_ms: int | None = None) -> RateLimitDecision:
        return self.rate_limiter.check_bucket(
            "report_account", reporter_username, self.policy.report_limit_per_account_per_hour, 3600,
            apply_progressive_cooldown=True, now_ms=now_ms,
        )

    def check_appeal_limits(self, username: str, now_ms: int | None = None) -> RateLimitDecision:
        return self.rate_limiter.check_bucket(
            "appeal_account", username, self.policy.appeal_limit_per_account_per_day, 24 * 3600,
            apply_progressive_cooldown=False, now_ms=now_ms,
        )

    def sweep_expired(self, now_ms: int | None = None) -> dict[str, int]:
        return {
            "rate_records_purged": self.rate_limiter.sweep_expired(now_ms=now_ms),
            "behavior_events_purged": self.behavior.sweep_expired(now_ms=now_ms),
            "reports_purged": self.reporting.sweep_expired(now_ms=now_ms),
            "evidence_purged": self.evidence.sweep_expired(now_ms=now_ms),
            "appeals_purged": self.cases.sweep_expired(now_ms=now_ms),
            "audit_purged": self.audit.sweep_expired(now_ms=now_ms),
        }

    def export_state(
        self,
        now_ms: int | None = None,
        *,
        replace_blocks_for_owner: str | None = None,
        replace_enforcement_for_user: str | None = None,
    ) -> dict[str, Any]:
        return {
            "cooldowns": self.rate_limiter.export_cooldowns(now_ms=now_ms),
            "recipient_protection": self.recipient_protection.export_state(replace_blocks_for_owner=replace_blocks_for_owner),
            "enforcement": self.enforcement.export_state(replace_user=replace_enforcement_for_user),
            "cases_and_appeals": self.cases.export_state(),
            "evidence": self.evidence.export_evidence(),
            "audit_chain": self.audit.export_entries(),
            "operator_rbac": self.operators.export_state(),
        }

    def import_state(self, state: dict[str, Any], now_ms: int | None = None) -> dict[str, int]:
        res = {
            "cooldowns_imported": self.rate_limiter.import_cooldowns(state.get("cooldowns", []), now_ms=now_ms),
            "recipient_records_imported": self.recipient_protection.import_state(state.get("recipient_protection", {})),
            "enforcement_records_imported": self.enforcement.import_state(state.get("enforcement", {})),
            "cases_records_imported": self.cases.import_state(state.get("cases_and_appeals", {})),
            "evidence_imported": self.evidence.import_evidence(state.get("evidence", [])),
            "audit_chain_imported": self.audit.import_entries(state.get("audit_chain", [])),
            "operator_rbac_imported": self.operators.import_state(state.get("operator_rbac", {})),
        }
        overrides, pol_ver = self.operators.load_policy_overrides()
        if pol_ver != self.policy_revision:
            self.policy = self._default_policy
            self._propagate_policy()
            if overrides:
                self._apply_policy_dict(overrides)
            self.policy_revision = pol_ver
        return res
