# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class AbusePolicy:
    """Centralized, configurable policy for the WAE Mesh Trust & Abuse Prevention Engine."""

    version: str = "1.0.0"

    # Algorithm 1 — Adaptive Rate Limiting (per 60s window unless noted)
    new_account_age_seconds: int = 24 * 3600
    msg_limit_new_account_per_min: int = 12
    msg_limit_established_account_per_min: int = 60
    msg_burst_limit_10s_new: int = 5
    msg_burst_limit_10s_established: int = 20
    msg_limit_per_device_per_min: int = 40
    msg_limit_per_recipient_per_min: int = 15
    msg_limit_per_ip_per_min: int = 120
    contact_req_limit_new_per_hour: int = 5
    contact_req_limit_established_per_hour: int = 30
    register_limit_per_ip_per_hour: int = 10
    recovery_limit_per_account_per_hour: int = 3
    report_limit_per_account_per_hour: int = 5
    base_cooldown_seconds: int = 30
    max_cooldown_seconds: int = 3600
    cooldown_backoff_multiplier: float = 2.0

    # Algorithm 2 — Spam & Flood Detection (metadata/behavior only — zero decryption)
    repeat_ciphertext_window_seconds: int = 300
    repeat_ciphertext_threshold: int = 4
    fanout_window_seconds: int = 300
    fanout_unique_recipients_new: int = 8
    fanout_unique_recipients_established: int = 30
    contact_flood_window_seconds: int = 600
    contact_flood_threshold: int = 5

    # Algorithm 4 — Sybil & Account-Farming Detection (no PII / no auto-ban on shared Wi-Fi)
    base_pow_difficulty_bits: int = 12
    elevated_pow_difficulty_bits: int = 16
    max_pow_difficulty_bits: int = 20
    ip_reg_soft_threshold_per_hour: int = 3
    ip_reg_hard_threshold_per_hour: int = 12
    max_active_devices_per_account: int = 5
    rapid_device_reg_window_seconds: int = 3600
    rapid_device_reg_threshold: int = 4
    rapid_recovery_threshold_24h: int = 3
    rapid_revocation_threshold_24h: int = 5
    coordinated_target_window_seconds: int = 600
    coordinated_target_unique_new_senders: int = 5

    # Algorithm 5 — Explainable Trust & Reputation Engine
    score_half_life_seconds: int = 6 * 3600
    weight_burst: float = 12.0
    weight_fanout: float = 18.0
    weight_repeated_contact: float = 16.0
    weight_suspicious_registration: float = 15.0
    weight_corroborated_report: float = 22.0
    weight_device_abuse: float = 14.0
    single_report_max_score: float = 20.0  # Strictly below temporary restriction threshold!
    min_distinct_reporters_for_corroboration: int = 2
    min_independent_signals_for_auto_restrict: int = 2

    # Algorithm 6 — Reporting & Evidence Engine
    report_retention_seconds: int = 30 * 24 * 3600
    evidence_retention_seconds: int = 30 * 24 * 3600
    audit_retention_seconds: int = 90 * 24 * 3600
    max_evidence_bytes: int = 32 * 1024
    behavior_event_retention_seconds: int = 24 * 3600
    appeal_limit_per_account_per_day: int = 3
    mod_rate_limit_per_min: int = 120

    # Algorithm 7 — Graduated Enforcement Thresholds (Level 0..6)
    threshold_warning: float = 15.0          # Level 1
    threshold_cooldown: float = 35.0         # Level 2
    threshold_contact_restrict: float = 55.0 # Level 3
    threshold_temp_restrict: float = 75.0    # Level 4
    threshold_human_review: float = 95.0     # Level 5
    threshold_permanent_ban: float = 120.0   # Level 6 (indefinite ban until reversed by human/owner)
    level2_duration_seconds: int = 300
    level3_duration_seconds: int = 3600
    level4_duration_seconds: int = 6 * 3600
    max_auto_restrictions_per_hour: int = 250  # Circuit breaker against accidental mass bans

    # Dual moderation toggles (automated moderation runs independently when True)
    automated_moderation_enabled: bool = True
    automated_permanent_ban_enabled: bool = True

    # Role-based tokens (strictly separate from WAE_RELAY_ADMIN_TOKEN; never hardcoded)
    reviewer_token: str = ""
    moderator_token: str = ""
    enforcement_admin_token: str = ""
    owner_token: str = ""
    # Allowed enforcement fields for policy rollback safety
    rollback_history: tuple[str, ...] = field(default_factory=tuple)

    def to_public_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("reviewer_token", None)
        data.pop("moderator_token", None)
        data.pop("enforcement_admin_token", None)
        data.pop("owner_token", None)
        data.pop("rollback_history", None)
        return data

    @classmethod
    def from_env(cls) -> "AbusePolicy":
        return cls(
            version=os.getenv("WAE_ABUSE_POLICY_VERSION", cls.version),
            new_account_age_seconds=int(os.getenv("WAE_ABUSE_NEW_ACCOUNT_AGE_S", str(cls.new_account_age_seconds))),
            msg_limit_new_account_per_min=int(os.getenv("WAE_ABUSE_MSG_RPM_NEW", str(cls.msg_limit_new_account_per_min))),
            msg_limit_established_account_per_min=int(os.getenv("WAE_ABUSE_MSG_RPM_EST", str(cls.msg_limit_established_account_per_min))),
            msg_burst_limit_10s_new=int(os.getenv("WAE_ABUSE_BURST_10S_NEW", str(cls.msg_burst_limit_10s_new))),
            msg_burst_limit_10s_established=int(os.getenv("WAE_ABUSE_BURST_10S_EST", str(cls.msg_burst_limit_10s_established))),
            max_active_devices_per_account=int(os.getenv("WAE_ABUSE_MAX_ACTIVE_DEVICES", str(cls.max_active_devices_per_account))),
            base_pow_difficulty_bits=int(os.getenv("WAE_RELAY_POW_BITS", str(cls.base_pow_difficulty_bits))),
            report_retention_seconds=int(os.getenv("WAE_ABUSE_REPORT_RETENTION_S", str(cls.report_retention_seconds))),
            evidence_retention_seconds=int(os.getenv("WAE_MOD_EVIDENCE_RETENTION_S", str(cls.evidence_retention_seconds))),
            audit_retention_seconds=int(os.getenv("WAE_MOD_AUDIT_RETENTION_S", str(cls.audit_retention_seconds))),
            appeal_limit_per_account_per_day=int(os.getenv("WAE_MOD_APPEAL_LIMIT_PER_DAY", str(cls.appeal_limit_per_account_per_day))),
            mod_rate_limit_per_min=int(os.getenv("WAE_RELAY_MOD_RPM", str(cls.mod_rate_limit_per_min))),
            max_auto_restrictions_per_hour=int(os.getenv("WAE_ABUSE_MAX_AUTO_RESTRICT_PER_H", str(cls.max_auto_restrictions_per_hour))),
            automated_moderation_enabled=os.getenv("WAE_ABUSE_AUTOMATED_ENABLED", "true").lower() != "false",
            automated_permanent_ban_enabled=os.getenv("WAE_ABUSE_AUTO_PERMANENT_BAN", "true").lower() != "false",
            threshold_permanent_ban=float(os.getenv("WAE_ABUSE_THRESHOLD_PERMANENT_BAN", str(cls.threshold_permanent_ban))),
            reviewer_token=os.getenv("WAE_RELAY_REVIEWER_TOKEN", ""),
            moderator_token=os.getenv("WAE_RELAY_MODERATOR_TOKEN", ""),
            enforcement_admin_token=os.getenv("WAE_RELAY_ENFORCEMENT_ADMIN_TOKEN", ""),
            owner_token=os.getenv("WAE_RELAY_OWNER_TOKEN", ""),
        )
