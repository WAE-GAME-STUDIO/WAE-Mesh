# WAE Mesh — Evidence-Based Moderation, Appeals & Human Override System

Automation detects abuse and applies initial graduated safeguards; **human administrators retain final authority** to inspect evidence, reverse mistakes, and unlock accounts. All moderation state lives inside the relay's primary SQLite WAL database (`relay/store.py`)—no second identity database exists.

## 1. Automated Enforcement & Case Creation (`moderation_cases.py`)

Whenever an account receives a significant automated restriction (Level `>= 2`), the relay creates or updates a persistent case (`WAE-1001`, `WAE-1002`, ...) storing:
- `case_id`, `username`, `identity_fingerprint_sha256`, and registered `device_ids`
- `enforcement_level`, `enforcement_type`, `reason`, `triggering_algorithm`, `triggered_rules`
- `algorithm_version`, `policy_version`, and `risk_breakdown` (never exposed to accused users)
- `classification` (`suspicious_behavior`, `verified_policy_violation`, `insufficient_evidence`, `false_positive`, `unauthorized_account_activity`, `malicious_report`, `confirmed_abuse`)
- `review_status`, `appeal_status`, timestamps, expiration, and append-only `decision_history`

## 2. Evidence Collection & What the Relay Cannot See (`evidence_engine.py`)

Permitted metadata includes rate-limit events, burst/fan-out patterns, contact-request behavior, device registration/revocation events, recovery events, PoW outcomes, reports, enforcement history, and replication records.

- **Never decrypted:** The relay never decrypts or scans private E2EE conversations.
- **Explicit consent required:** Message content can only be preserved as `user_submitted_evidence` when `evidence_consent_confirmed=true` (enforced on both Android and relay).
- **Source separation:** Every item records `source_type` (`server_metadata`, `user_submitted_evidence`, `third_party_report`, `algorithmic_inference`), `reliability_class`, `mitigating` flag, SHA-256 `integrity_sha256`, and `expires_at_ms`.
- **No false certainty:** Automated evaluations always set `is_verified_fact=false`. Shared IP/Wi-Fi, network retries, device recovery, and single unverified reports are explicitly flagged as mitigating or insufficient evidence.

## 3. User Appeals (`/v1/safety/appeals*`)

Without requiring phone numbers or email addresses, a restricted user can:
1. Check `GET /v1/safety/restrictions` (returns neutral explanation, `case_id`, `appeal_status`, `expires_at_ms`, and `restored`—never internal risk scores or third-party reports).
2. Submit an appeal via `POST /v1/safety/appeals` (rate-limited by `WAE_MOD_APPEAL_LIMIT_PER_DAY`, default `3`; optional evidence strictly gated on `evidence_consent_confirmed=true`).
3. List/read only their own appeals (`GET /v1/safety/appeals`, `GET /v1/safety/appeals/{appeal_id}`).
4. Submit requested follow-up info (`POST /v1/safety/appeals/{appeal_id}/info`).

Appeals never auto-restore an account; they link to the reviewable case.

## 4. Human Investigation Console (`/mod/dashboard`)

Served with strict `Content-Security-Policy` headers, zero external assets/trackers, zero embedded credentials, and DOM `textContent`-only rendering (no `innerHTML`). Operators supply their role Bearer token in memory only and can:
- Search **any username** (`GET /v1/mod/users/search?q=...`) and inspect accounts directly (`GET /v1/mod/users/{username}`) even when the automated risk score is `0`.
- Filter cases/complaints and enforcement audit logs by origin (`AUTOMATED`, `USER_COMPLAINT`, `HUMAN_MODERATOR`, `OWNER_ADMINISTRATOR`).
- Review evidence/appeals, verify evidence SHA-256 hashes, attach investigative/mitigating evidence, request more evidence, dismiss complaints, and verify the audit hash chain.
- Independently issue warnings (L1), messaging restrictions (L2), contact restrictions (L3), temporary suspensions (L4), restore/unlock overrides (owner/admin), or permanent suspensions (L6, owner/admin + confirmation).
- Manage automated moderation toggles, policy overrides, and dynamic operator permissions (owner/admin panel).

## 5. Dual Independent Enforcement Origins (`enforcement_engine.py`, `operator_rbac.py`)

Both automated and human moderation operate independently while sharing **one persistent enforcement table and tamper-evident audit chain**. Every state row and audit entry records:
- `origin`: `AUTOMATED`, `HUMAN_MODERATOR`, or `OWNER_ADMINISTRATOR`
- `actor_id`, `reason`, `evidence_refs`, `set_at_ms`, and `expires_at_ms`

Priority guarantees:
- **Automated moderation** independently issues warnings, messaging/contact restrictions, temporary suspensions, **and indefinite permanent bans (Level `6`)** when `automated_moderation_enabled = true`, `automated_permanent_ban_enabled = true`, and severity reaches `threshold_permanent_ban` (`120.0` default) across multiple independent signals — without waiting for human approval.
- **Human moderators** independently investigate complaints, search any username, issue all the same enforcement actions including Level `6` permanent bans (with `confirm_permanent=true`) even when automated risk is `0`, and **reverse automated false positives** including clearing automated permanent bans.
- **Every user complaint** (`POST /v1/safety/reports`) immediately enters the moderation queue as a `USER_COMPLAINT` case without requiring an algorithmic score; reporters get non-disclosing `status_message` updates via `GET /v1/safety/reports/{report_id}`.
- **Owner authority** (`WAE_RELAY_OWNER_TOKEN` or owner-granted dynamic operators): reverses any automated or moderator decision (`OWNER_ADMINISTRATOR` cannot be overwritten by a moderator), updates policies / automated detection & permanent-ban toggles (`POST /v1/mod/owner/policy`), rolls back policy (`POST /v1/mod/policy/rollback`), and manages operator grants stored strictly as salted SHA-256 token hashes (`POST /v1/mod/owner/operators`). **Only an `owner` can grant or revoke `owner` privileges.**

## 6. Human Unlock & Override Watermark (`enforcement_engine.py`)

When an authorized `moderator`, `enforcement_admin`, or `owner` restores an account (including reversing an automated permanent ban):
- Increments monotonic `state_version` and `override_epoch`.
- Advances `cleared_events_before_ms = now_ms` so **stale historical detection events cannot immediately re-suspend or re-ban the account**.
- **New independent abuse** occurring strictly after `cleared_events_before_ms` remains detectable and can trigger fresh automated enforcement.
- Replicates cleanly to peer relays and records the full transition in the tamper-evident audit chain.

## 7. Strict Separation of Restrictions & Username Retention

- **Permanent ban (Level `6`):** Indefinite account-level enforcement blocking all devices under the username until reversed by an authorized moderator or owner. **Never deletes** the account row, username, evidence, or audit history, so username reuse is blocked while banned.
- **Device revocation:** Disables only one compromised device; account unlock never re-registers a revoked device.
- **Recipient block:** Owned by another user; account unlock never removes another user's block.

## 8. Tamper-Evident Audit Chain (`moderation_audit.py`)

`moderation_audit_chain` is an append-only SHA-256 hash chain (`entry_hash = sha256(prev_hash | canonical_json)`).
- Secrets/tokens/keys/recovery codes/plaintext are automatically replaced with `[REDACTED]`.
- `GET /v1/mod/audit/verify` detects any silent edit, deletion, or reordering.
- Retention pruning (`WAE_MOD_AUDIT_RETENTION_S`, default `90` days) advances the stored `anchor_hash` over contiguous expired prefix entries so the remaining chain stays verifiable.

## 9. Administrator Authorization (4-Tier RBAC)

Strictly separate from `WAE_RELAY_ADMIN_TOKEN` (ops/sweep/migration only):

| Env Var | Role | Capabilities |
| --- | --- | --- |
| `WAE_RELAY_REVIEWER_TOKEN` | `reviewer` | Read-only search, investigation, cases, evidence verify, reports, appeals, policy view, audit verify |
| `WAE_RELAY_MODERATOR_TOKEN` | `moderator` | Reviewer + independent manual L1–L6 enforcement (including permanent bans with `confirm_permanent=true`), reverse automated/moderator bans, attach/request evidence, dismiss, escalate, resolve appeals/reports (cannot override `OWNER_ADMINISTRATOR`) |
| `WAE_RELAY_ENFORCEMENT_ADMIN_TOKEN` | `enforcement_admin` | Moderator + override decisions, bulk actions (`confirm_bulk=true`), policy updates/rollback, non-owner operator grants |
| `WAE_RELAY_OWNER_TOKEN` | `owner` | Final authority over all automated/human decisions + granting and revoking `owner` privileges |

All `/v1/mod/*` routes are rate-limited by `WAE_RELAY_MOD_RPM` (default `120`). Empty tokens disable that role cleanly.

## 10. Multi-Relay Consistency & Conflict Resolution

Every enforcement record carries `state_version`, `override_epoch`, `origin`, and `cleared_events_before_ms`; every case carries `case_version` and `origin`. During authenticated `/v1/internal/abuse/sync` replication:
- Incoming rows with lower `state_version` (or lower `override_epoch`) are **ignored**.
- Equal-version ties rank `OWNER_ADMINISTRATOR > HUMAN_MODERATOR > AUTOMATED`.
- `cleared_events_before_ms` never regresses backwards (`max()`).

A stale replica or automated event can therefore **never** reapply a reversed ban over a newer moderator/owner reversal.

## 11. Configuration & Testing

Additional env vars: `WAE_ABUSE_AUTOMATED_ENABLED` (default `true`), `WAE_ABUSE_AUTO_PERMANENT_BAN` (default `true`), `WAE_ABUSE_THRESHOLD_PERMANENT_BAN` (default `120.0`), `WAE_RELAY_OWNER_TOKEN`, `WAE_MOD_EVIDENCE_RETENTION_S` (default `2592000`), `WAE_MOD_AUDIT_RETENTION_S` (default `7776000`), `WAE_MOD_APPEAL_LIMIT_PER_DAY` (default `3`), `WAE_RELAY_MOD_RPM` (default `120`).

```bash
python3 -m unittest discover -s wae-mesh-elementx/server/ephemeral-queue-relay/tests -v
```

