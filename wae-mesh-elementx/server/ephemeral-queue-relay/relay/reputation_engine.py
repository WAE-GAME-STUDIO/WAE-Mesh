# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

from .abuse_policy import AbusePolicy


@dataclass(frozen=True)
class RiskAssessment:
    username: str
    total_score: float
    contributions: dict[str, float]
    independent_signal_count: int
    recommended_level: int
    explanation: str
    computed_at_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "total_score": round(self.total_score, 3),
            "contributions": {k: round(v, 3) for k, v in self.contributions.items()},
            "independent_signal_count": self.independent_signal_count,
            "recommended_level": self.recommended_level,
            "explanation": self.explanation,
            "computed_at_ms": self.computed_at_ms,
        }


class ReputationEngine:
    """Deterministic, explainable, time-decayed behavioral risk scoring.

    - Never rewards account age, popularity, or contact count as proof of trust.
    - A single report can never trigger a restriction or permanent ban.
    - Serious automated recommendations require multiple independent signals.
    """

    def __init__(self, policy: AbusePolicy) -> None:
        self._policy = policy

    def update_policy(self, policy: AbusePolicy) -> None:
        self._policy = policy

    def _decay(self, created_at_ms: int, now_ms: int) -> float:
        age_s = max(0.0, (now_ms - created_at_ms) / 1000.0)
        half_life = max(60.0, float(self._policy.score_half_life_seconds))
        return math.pow(0.5, age_s / half_life)

    def assess(
        self,
        *,
        username: str,
        behavior_signals: list[dict[str, Any]],
        reports: list[dict[str, Any]],
        now_ms: int | None = None,
    ) -> RiskAssessment:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        p = self._policy
        weights = {
            "signal_burst": ("burst_score", p.weight_burst),
            "signal_fanout": ("fanout_score", p.weight_fanout),
            "signal_contact_flood": ("repeated_contact_score", p.weight_repeated_contact),
            "signal_sybil_reg": ("suspicious_registration_score", p.weight_suspicious_registration),
            "signal_device_abuse": ("device_abuse_score", p.weight_device_abuse),
        }
        contributions: dict[str, float] = {
            "burst_score": 0.0,
            "fanout_score": 0.0,
            "repeated_contact_score": 0.0,
            "suspicious_registration_score": 0.0,
            "corroborated_report_score": 0.0,
            "device_abuse_score": 0.0,
        }
        for sig in behavior_signals:
            mapped = weights.get(str(sig.get("event_type", "")))
            if mapped is None:
                continue
            bucket, w = mapped
            sev = max(0.1, float(sig.get("severity", 1.0)))
            contributions[bucket] += w * sev * self._decay(int(sig.get("created_at_ms", ts)), ts)

        # Distinct non-dismissed reporters (one user spamming reports counts as ONE reporter!)
        distinct_reporters: dict[str, int] = {}
        for rep in reports:
            if str(rep.get("status", "")) == "resolved_dismissed":
                continue
            reporter = str(rep.get("reporter_username", "")).strip()
            rts = int(rep.get("created_at_ms", ts))
            if reporter and (reporter not in distinct_reporters or rts > distinct_reporters[reporter]):
                distinct_reporters[reporter] = rts

        if len(distinct_reporters) == 1:
            only_ts = next(iter(distinct_reporters.values()))
            # Hard safeguard: a single report never triggers restriction or permanent ban.
            contributions["corroborated_report_score"] = min(
                p.single_report_max_score,
                p.weight_corroborated_report * 0.6 * self._decay(only_ts, ts),
            )
        elif len(distinct_reporters) >= p.min_distinct_reporters_for_corroboration:
            score = 0.0
            for rts in distinct_reporters.values():
                score += p.weight_corroborated_report * self._decay(rts, ts)
            contributions["corroborated_report_score"] = min(score, p.weight_corroborated_report * 3.0)

        # Cap individual behavior buckets so one noisy metric alone cannot spiral infinitely.
        for k in ("burst_score", "fanout_score", "repeated_contact_score", "suspicious_registration_score", "device_abuse_score"):
            contributions[k] = min(contributions[k], 45.0)

        independent = sum(1 for v in contributions.values() if v >= 5.0)
        total = sum(contributions.values())

        # Determine recommended graduated level (Level 6 allowed when policy enables automated permanent bans)
        if (
            p.automated_permanent_ban_enabled
            and total >= p.threshold_permanent_ban
            and independent >= p.min_independent_signals_for_auto_restrict
        ):
            level = 6
            expl = f"Severe risk ({total:.1f}) across {independent} independent signals; automated permanent ban applied"
        elif total >= p.threshold_human_review and independent >= p.min_independent_signals_for_auto_restrict:
            level = 5
            expl = f"High risk ({total:.1f}) across {independent} independent signals; queued for human review"
        elif total >= p.threshold_temp_restrict and independent >= p.min_independent_signals_for_auto_restrict:
            level = 4
            expl = f"Multiple independent abuse signals ({total:.1f}); temporary account restriction recommended"
        elif total >= p.threshold_contact_restrict and independent >= p.min_independent_signals_for_auto_restrict:
            level = 3
            expl = f"Corroborated unwanted-contact pattern ({total:.1f}); contact-request restriction recommended"
        elif total >= p.threshold_cooldown:
            level = 2
            expl = f"Elevated burst/abuse risk ({total:.1f}); temporary messaging cooldown recommended"
        elif total >= p.threshold_warning:
            level = 1
            expl = f"Mild risk signal ({total:.1f}); warning only"
        else:
            level = 0
            expl = "Normal behavioral profile"

        return RiskAssessment(
            username=username,
            total_score=round(total, 3),
            contributions={k: round(v, 3) for k, v in contributions.items()},
            independent_signal_count=independent,
            recommended_level=level,
            explanation=expl,
            computed_at_ms=ts,
        )
