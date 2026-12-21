# WAE Mesh — Trust & Abuse Prevention Engine

The Trust & Abuse Prevention Engine protects the WAE Mesh ephemeral encrypted relay and its users **without decrypting messages, without requiring phone numbers or email addresses, and without adding a second identity database**. All state shares the relay's primary SQLite WAL database (`relay/store.py`).

## 1. Architecture (7 Integrated Algorithms)

All modules live under `server/ephemeral-queue-relay/relay/` and are coordinated by `TrustAndAbuseEngine` (`abuse_engine.py`):

1. **Adaptive Rate Limiting (`rate_limiter.py`)**
   - Persistent SQLite-backed sliding-window limits (`rate_hits` & `cooldown_state`) surviving restarts and syncing across authenticated replicas.
   - Multi-scope enforcement: 10s burst window, per-account (stricter for accounts `< 24h`), per-device, per-recipient, per daily-salted IP hash (raw IPs are never stored on disk), registration, recovery, contact requests, and abuse reports.
   - Progressive cooldown backoff (`base_cooldown_seconds * multiplier^(violation-1)`, capped at `max_cooldown_seconds`) with HTTP `429` + `Retry-After`.
2. **Metadata-Only Spam & Flood Detection (`behavioral_detection.py`)**
   - Never decrypts or inspects plaintext content; analyzes only opaque ciphertext hash prefixes (`16` hex chars), recipient counts, and timing.
   - Detects repeated identical ciphertext floods, excessive unique recipient fan-out, and coordinated targeting by new accounts.
   - **Idempotent retries** (`same message_id`) are exempt from rate limits and spam flags.
3. **Recipient Protection Engine (`recipient_protection.py`)**
   - Server-enforced account-level blocks (`recipient_blocks`) applied across **all** devices under the blocked account, including newly registered devices.
   - Per-user contact policies (`everyone`, `contacts_only`, `nobody`) and per-peer permissions (`allow`, `block`, `contact_only`).
   - **Non-disclosing rejections:** blocked messages return HTTP `403 {"error":"Message cannot be delivered"}` without revealing block status or policy.
   - Block/unblock mutations replicate to peers via authenticated `/v1/internal/abuse/sync` using per-owner replacement (`replace_blocks_for_owner`).
4. **Sybil & Account-Farming Detection (`behavioral_detection.py` + `store.py`)**
   - Adaptive Proof-of-Work (`adaptive_pow_difficulty_for_ip`): escalates PoW bits on bursty daily-salted IP hashes instead of banning shared Wi-Fi households or offices.
   - Enforces `max_active_devices_per_account` (default `5`, HTTP `429`).
   - Flags rapid device registrations, rapid revocations, and rapid account recovery attempts.
5. **Explainable Trust & Reputation Engine (`reputation_engine.py`)**
   - Deterministic, weighted risk score with exponential time decay (`0.5 ^ (age / half_life)` where default `half_life = 6h`).
   - Contributions: `burst_score`, `fanout_score`, `repeated_contact_score`, `suspicious_registration_score`, `corroborated_report_score`, `device_abuse_score`.
   - **False-positive safeguards:**
     - Does **not** reward account age, popularity, or contact count as proof of trust.
     - A **single report** is capped at `single_report_max_score = 20.0` (cannot restrict or ban), and multiple reports from the same reporter count as one reporter.
     - Automated restrictions at Levels `3–5` require at least `2` independent signal buckets.
     - Dismissing a report (`resolved_dismissed`) immediately removes it from risk scoring.
     - Never automatically assigns Level `6` (permanent suspension).
6. **Reporting & Evidence Engine (`reporting_engine.py`)**
   - Supported categories: `spam`, `harassment`, `impersonation`, `scam`, `threat`, `malicious_contact_request`, `suspicious_account`.
   - **Strict explicit consent gate:** user-selected message evidence (`user_evidence_text`) is rejected with HTTP `400` unless `evidence_consent_confirmed=true`. Enforced on **both** the Android client and the Python relay.
   - Reports never silently upload conversation history. Reporters can only read their own receipt (`GET /v1/safety/reports/{id}`).
   - Evidence and report records automatically expire via `report_retention_seconds` (default `30` days) and are purged by `sweep_expired()`.
   - Report flood protection runs per reporter account (`report_limit_per_account_per_hour`), validated after payload consent checks so honest mistakes do not consume quota.
7. **Graduated Enforcement Engine (`enforcement_engine.py`)**
   - Levels `0–6`:
     - `0`: `normal`
     - `1`: `warning`
     - `2`: `messaging_cooldown` (temporary outbound block, HTTP `429` + `Retry-After`)
     - `3`: `contact_request_restriction` (outbound contact requests blocked)
     - `4`: `temporary_account_restriction` (outbound messages & contact requests blocked)
     - `5`: `human_moderation_review`
     - `6`: `account_suspended` (**human moderator only**, blocks all devices under the username)
   - **Distinct from device revocation:** revoking one compromised device stops only that device; other devices continue working normally.
   - Temporary restrictions auto-expire back to Level `0` and append an entry to the immutable `enforcement_audit_log`.
   - Mass-ban circuit breaker caps automated restrictions per hour (`max_auto_restrictions_per_hour`, default `250`).
   - Users may submit appeals (`POST /v1/safety/appeals`); moderators list/resolve them and propagate Level `0` restorations to replicas (`replace_enforcement_for_user`).
   - Policy rollback resets active runtime policy to defaults (`POST /v1/mod/policy/rollback`).

## 2. Privacy Boundaries & Honest Limitations

- **Zero relay decryption:** the relay never holds client X25519 private keys and rejects plaintext JSON fields (`body`, `text`, `message`, `plaintext`, `content`, `subject`, `html`, `formatted_body`).
- **IP handling:** client IPs are hashed using a daily-rotating random salt (`hash_ip()`) and truncated to 24 hex characters; raw IPs are not stored in SQLite.
- **Anonymous-account trade-off:** because WAE Mesh does not require phone numbers, email addresses, or government IDs, a determined attacker with many IP addresses and compute for Proof-of-Work can still register new accounts after a block or suspension. The engine raises attack cost and protects recipients, rather than promising unbreakable real-world identity linkage.
- **Metadata visibility:** the relay still observes usernames, device IDs, message timestamps, ciphertext sizes/hash prefixes, and IP hashes in memory/short-lived tables to enforce limits and delivery.

## 3. Authentication & Role Separation

- **User endpoints (`/v1/safety/*`):** require valid device bearer token + `X-WAE-Username` + `X-WAE-Device-Id`.
- **Moderator endpoints (`/v1/mod/*`):** require `WAE_RELAY_MODERATOR_TOKEN` (strictly separate from `WAE_RELAY_ADMIN_TOKEN`; admin tokens return `403`).
- **Admin endpoints (`/v1/admin/*`):** require `WAE_RELAY_ADMIN_TOKEN`.
- **Internal replica sync (`/v1/internal/abuse/sync`):** requires valid HMAC-SHA256 signature using `WAE_RELAY_REPLICA_SECRET`, fresh timestamp, and unseen nonce. Spoofed `X-WAE-Replica: 1` headers always return `403`.

## 4. Environment Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `WAE_RELAY_MODERATOR_TOKEN` | `""` (disabled) | Bearer token required for `/v1/mod/*` |
| `WAE_ABUSE_POLICY_VERSION` | `1.0.0` | Policy identifier exposed on `/v1/health` |
| `WAE_ABUSE_NEW_ACCOUNT_AGE_S` | `86400` | Threshold separating new vs. established limits |
| `WAE_ABUSE_MSG_RPM_NEW` | `12` | Per-minute message limit for new accounts |
| `WAE_ABUSE_MSG_RPM_EST` | `60` | Per-minute message limit for established accounts |
| `WAE_ABUSE_BURST_10S_NEW` | `5` | 10-second burst cap for new accounts |
| `WAE_ABUSE_BURST_10S_EST` | `20` | 10-second burst cap for established accounts |
| `WAE_ABUSE_MAX_ACTIVE_DEVICES` | `5` | Max concurrent active devices per account |
| `WAE_ABUSE_REPORT_RETENTION_S` | `2592000` | Report & evidence retention TTL (`30` days) |
| `WAE_ABUSE_MAX_AUTO_RESTRICT_PER_H` | `250` | Circuit breaker cap on automated restrictions/hr |

## 5. Android Library Integration (`libraries/ephemeral-queue/`)

- `TrustAndAbuseModels.kt` — `@Serializable` request/response models matching the relay `/v1/safety/*` APIs 1-to-1.
- `EphemeralQueueClient.kt` — authenticated methods (`blockUser`, `unblockUser`, `listBlocks`, `getSafetyPolicy`, `updateSafetyPolicy`, `setPeerPermission`, `sendContactRequest`, `submitReport`, `getOwnReportStatus`, `getRestrictionStatus`, `submitAppeal`), local explicit-consent validation, and `Retry-After` parsing on `RelayHttpException`.
- `TrustAndAbuseEngineTest.kt` — JUnit 4 + Truth + MockWebServer tests for consent gating, serialization parity, and HTTP `429` `Retry-After` parsing.
- **Note:** Dedicated Element X Jetpack Compose UI screens for blocking, reporting, and appeals are **not** yet added; the library API is ready for UI wiring.

## 6. Running Automated Tests

```bash
# Python relay + full Trust & Abuse Prevention Engine suite (Groups A-H)
python3 -m unittest discover -s wae-mesh-elementx/server/ephemeral-queue-relay/tests -v

# Kotlin unit tests (executed via GitHub Actions workflow inside Element X tree)
./gradlew :libraries:ephemeral-queue:testDebugUnitTest
```
