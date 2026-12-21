# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import hashlib
import hmac
import json
import ssl
import threading
import time
import urllib.parse
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .abuse_engine import TrustAndAbuseEngine
from .abuse_policy import AbusePolicy
from .config import RelayConfig
from .dashboard_html import MODERATION_DASHBOARD_HTML
from .replication import RelayReplicator
from .security import (
    EphemeralChallengeStore,
    EphemeralNonceCache,
    SlidingWindowRateLimiter,
    verify_replica_request,
)
from .store import AuthError, QueueError, SqliteWalQueueStore

FORBIDDEN_PLAINTEXT_KEYS = frozenset({"body", "text", "message", "plaintext", "content", "subject", "html", "formatted_body"})


class RelayApp:
    def __init__(self, config: RelayConfig) -> None:
        self.config = config
        self.store = SqliteWalQueueStore(
            config.db_path,
            max_pending_messages=config.max_pending_messages,
            max_pending_bytes=config.max_pending_bytes,
            max_payload_bytes=config.max_payload_bytes,
            tombstone_ttl_seconds=config.tombstone_ttl_seconds,
        )
        base_policy = config.abuse_policy if config.abuse_policy is not None else AbusePolicy.from_env()
        effective_policy = replace(
            base_policy,
            base_pow_difficulty_bits=config.pow_difficulty_bits,
            reviewer_token=config.reviewer_token or base_policy.reviewer_token,
            moderator_token=config.moderator_token or base_policy.moderator_token,
            enforcement_admin_token=config.enforcement_admin_token or base_policy.enforcement_admin_token,
            owner_token=config.owner_token or base_policy.owner_token,
            mod_rate_limit_per_min=config.mod_rate_limit_per_min,
        )
        self.abuse = TrustAndAbuseEngine(self.store._conn, self.store._lock, effective_policy)
        self.replicator = RelayReplicator(
            config.replica_urls,
            replica_secret=config.replica_secret,
            timeout_seconds=config.replica_timeout_seconds,
            allow_insecure_http=config.allow_insecure_replica_http,
        )
        self.challenges = EphemeralChallengeStore(config.pow_challenge_ttl_seconds)
        self.replica_nonces = EphemeralNonceCache(config.replica_max_skew_seconds * 2)
        self.global_limiter = SlidingWindowRateLimiter(config.rate_limit_requests_per_min)
        self.register_limiter = SlidingWindowRateLimiter(config.register_rate_limit_per_min)
        self.id_check_limiter = SlidingWindowRateLimiter(config.identity_check_rate_limit_per_min)
        self.recovery_limiter = SlidingWindowRateLimiter(config.recovery_rate_limit_per_min)
        self.mod_limiter = SlidingWindowRateLimiter(config.mod_rate_limit_per_min)
        self._stop_event = threading.Event()
        self._sweeper_thread: threading.Thread | None = None

    def start_sweeper(self) -> None:
        if self.config.sweep_interval_seconds <= 0 or self._sweeper_thread is not None:
            return

        def _loop() -> None:
            while not self._stop_event.wait(self.config.sweep_interval_seconds):
                self.store.sweep_expired()
                self.abuse.sweep_expired()

        self._sweeper_thread = threading.Thread(target=_loop, daemon=True)
        self._sweeper_thread.start()

    def close(self) -> None:
        self._stop_event.set()
        if self._sweeper_thread is not None:
            self._sweeper_thread.join(timeout=2.0)
        self.store.close()


def make_handler(app: RelayApp) -> type[BaseHTTPRequestHandler]:
    class RelayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            if not app.config.suppress_request_logs:
                super().log_message(format, *args)

        def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _read_body_and_json(self) -> tuple[bytes, dict[str, Any]]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise QueueError("Invalid Content-Length") from exc
            if length < 0 or length > app.config.max_payload_bytes * 2 + 65536:
                raise QueueError("Request body too large", status_code=413)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise QueueError("Invalid JSON body") from exc
            if not isinstance(parsed, dict):
                raise QueueError("JSON body must be an object")
            return raw, parsed

        def _drain_optional_body(self) -> None:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                return
            if 0 < length <= 65536:
                self.rfile.read(length)

        def _client_ip(self) -> str:
            return self.client_address[0] if self.client_address else "unknown"

        def _check_rate_limit(self, limiter: SlidingWindowRateLimiter, *, drain_body: bool = True) -> bool:
            ok, retry_after = limiter.allow(self._client_ip())
            if not ok:
                if drain_body:
                    self._drain_optional_body()
                self.close_connection = True
                self._send_json(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers={"Retry-After": str(retry_after), "Connection": "close"},
                )
                return False
            return True

        def _send_429(self, retry_after_s: int, scope: str, cooldown_level: int = 0) -> None:
            self.close_connection = True
            self._send_json(
                429,
                {"error": "Rate limit exceeded", "scope": scope, "retry_after_seconds": retry_after_s, "cooldown_level": cooldown_level},
                extra_headers={"Retry-After": str(max(1, retry_after_s)), "Connection": "close"},
            )

        def _is_authenticated_replica_hop(self, method: str, path: str, raw_body: bytes) -> bool:
            """A replica header NEVER bypasses auth unless cryptographically signed with replica_secret."""
            if self.headers.get("X-WAE-Replica") != "1":
                return False
            if not app.config.replica_secret or len(app.config.replica_secret) < 16:
                return False
            try:
                ts = int(self.headers.get("X-WAE-Replica-Timestamp-Ms", "0") or 0)
            except ValueError:
                return False
            nonce = self.headers.get("X-WAE-Replica-Nonce", "").strip()
            sig = self.headers.get("X-WAE-Replica-Signature", "").strip()
            if ts <= 0 or abs(int(time.time() * 1000) - ts) > app.config.replica_max_skew_seconds * 1000:
                return False
            if not verify_replica_request(
                app.config.replica_secret, sig, method=method, path=path, timestamp_ms=ts, nonce=nonce, body_bytes=raw_body
            ):
                return False
            return app.replica_nonces.check_and_record(nonce)

        def _bearer(self) -> str:
            auth = self.headers.get("Authorization", "")
            return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        def _require_admin(self) -> None:
            if not app.config.admin_token:
                raise AuthError("Admin endpoint disabled (WAE_RELAY_ADMIN_TOKEN not configured)", status_code=403)
            token = self._bearer()
            if not token or not hmac.compare_digest(token, app.config.admin_token):
                raise AuthError("Forbidden", status_code=403)

        def _require_role(self, allowed_roles: tuple[str, ...]) -> tuple[str, str]:
            """Authenticate owner/enforcement_admin/moderator/reviewer strictly separate from WAE_RELAY_ADMIN_TOKEN."""
            token = self._bearer()
            if not token:
                raise AuthError("Moderator/admin authorization required", status_code=403)
            p = app.abuse.policy
            role_tokens = (
                ("owner", p.owner_token),
                ("enforcement_admin", p.enforcement_admin_token),
                ("moderator", p.moderator_token),
                ("reviewer", p.reviewer_token),
            )
            matched_role = ""
            matched_actor_default = ""
            for role_name, expected in role_tokens:
                if expected and hmac.compare_digest(token, expected):
                    matched_role = role_name
                    matched_actor_default = role_name
                    break
            if not matched_role:
                dyn = app.abuse.operators.authenticate_dynamic(token)
                if dyn is not None:
                    matched_role, matched_actor_default = dyn
            if not matched_role or matched_role not in allowed_roles:
                raise AuthError("Forbidden", status_code=403)
            raw_actor = self.headers.get("X-WAE-Actor-Id", "").strip()
            actor_id = "".join(ch for ch in raw_actor if ch.isalnum() or ch in "-_.")[:48] or matched_actor_default
            return matched_role, actor_id

        def _require_moderator(self) -> tuple[str, str]:
            return self._require_role(("moderator", "enforcement_admin", "owner"))

        def _require_reviewer(self) -> tuple[str, str]:
            return self._require_role(("reviewer", "moderator", "enforcement_admin", "owner"))

        def _require_enforcement_admin(self) -> tuple[str, str]:
            return self._require_role(("enforcement_admin", "owner"))

        def _require_owner(self) -> tuple[str, str]:
            return self._require_role(("owner",))

        def _send_html(self, status: int, html: str) -> None:
            data = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _require_device(self, username: str, device_id: str) -> str:
            token = self._bearer()
            if not app.store.verify_device_token(username, device_id, token):
                raise AuthError("Invalid device credentials")
            return token

        def _require_device_from_headers_or_body(self, body: dict[str, Any] | None = None) -> tuple[str, str]:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            username = (self.headers.get("X-WAE-Username") or (body or {}).get("username") or (qs.get("username") or [""])[0]).strip().lower()
            device_id = (self.headers.get("X-WAE-Device-Id") or (body or {}).get("device_id") or (qs.get("device_id") or [""])[0]).strip()
            if not username or not device_id:
                raise AuthError("username and device_id required")
            self._require_device(username, device_id)
            return username, device_id

        def _require_pow(self, body: dict[str, Any], is_replica_hop: bool, difficulty_bits: int) -> None:
            if is_replica_hop or difficulty_bits <= 0:
                return
            chal = str(body.get("pow_challenge", "")).strip()
            pnonce = str(body.get("pow_nonce", "")).strip()
            if not app.challenges.consume_and_verify(chal, pnonce, difficulty_bits):
                raise AuthError("Valid proof-of-work challenge solution required", status_code=403)

        def _sync_abuse_state(
            self,
            *,
            replace_blocks_for_owner: str | None = None,
            replace_enforcement_for_user: str | None = None,
        ) -> int:
            if not app.replicator.enabled:
                return 0
            return app.replicator.replicate_post(
                "/v1/internal/abuse/sync",
                app.abuse.export_state(
                    replace_blocks_for_owner=replace_blocks_for_owner,
                    replace_enforcement_for_user=replace_enforcement_for_user,
                ),
            )

        def do_GET(self) -> None:
            try:
                if not self._check_rate_limit(app.global_limiter):
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/mod/dashboard":
                    self._send_html(200, MODERATION_DASHBOARD_HTML)
                    return

                if parsed.path == "/v1/health":
                    health = app.store.health_stats()
                    health["status"] = "ok"
                    health["tls_enabled"] = bool(app.config.tls_cert_path and app.config.tls_key_path)
                    health["signed_ack_required"] = True
                    health["pow_difficulty_bits"] = app.config.pow_difficulty_bits
                    health["abuse_engine_enabled"] = True
                    health["abuse_policy_version"] = app.abuse.policy.version
                    health["replication_enabled"] = app.replicator.enabled
                    health["replica_auth_enabled"] = len(app.config.replica_secret) >= 16
                    health["replicas"] = app.replicator.health()
                    self._send_json(200, health)
                    return

                if parsed.path == "/v1/auth/challenge":
                    ip_hash = app.abuse.rate_limiter.hash_ip(self._client_ip())
                    bits = app.abuse.behavior.adaptive_pow_difficulty_for_ip(ip_hash)
                    chal, exp = app.challenges.issue()
                    self._send_json(200, {"challenge": chal, "expires_at_ms": exp, "difficulty_bits": bits})
                    return

                if parsed.path == "/v1/identities/check":
                    if not self._check_rate_limit(app.id_check_limiter):
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    raw_user = (qs.get("username") or [""])[0]
                    self._send_json(200, app.store.check_username_availability(raw_user))
                    return

                if parsed.path.startswith("/v1/keys/"):
                    raw_user = urllib.parse.unquote(parsed.path[len("/v1/keys/"):]).strip("/")
                    self._send_json(200, app.store.get_public_key_bundle(raw_user))
                    return

                if parsed.path == "/v1/messages":
                    qs = urllib.parse.parse_qs(parsed.query)
                    recipient = (qs.get("recipient") or [""])[0].strip()
                    device_id = (qs.get("device_id") or [""])[0].strip()
                    if not recipient or not device_id:
                        raise QueueError("recipient and device_id query params are required")
                    self._require_device(recipient, device_id)
                    limit = max(1, min(200, int((qs.get("limit") or ["50"])[0])))
                    lease = max(0, min(600, int((qs.get("lease_seconds") or [str(app.config.default_lease_seconds)])[0])))
                    msgs = app.store.fetch_pending(
                        recipient_username=recipient,
                        recipient_device_id=device_id,
                        limit=limit,
                        lease_seconds=lease,
                    )
                    self._send_json(200, {"messages": msgs, "count": len(msgs)})
                    return

                # --- User-authenticated Trust & Safety GET endpoints ---
                if parsed.path == "/v1/safety/blocks":
                    user, _ = self._require_device_from_headers_or_body()
                    self._send_json(200, {"blocks": app.abuse.recipient_protection.list_blocks(user)})
                    return

                if parsed.path == "/v1/safety/policy":
                    user, _ = self._require_device_from_headers_or_body()
                    self._send_json(200, app.abuse.recipient_protection.get_policy(user))
                    return

                if parsed.path == "/v1/safety/restrictions":
                    user, _ = self._require_device_from_headers_or_body()
                    st = app.abuse.enforcement.get_effective_state(user)
                    open_case = app.abuse.cases.get_open_case_for_user(user)
                    cid = str(st.get("case_id") or (open_case["case_id"] if open_case else ""))
                    case_obj = app.abuse.cases.get_case(cid) if cid else None
                    # Never expose internal risk scores, signals, or third-party reports to accused users.
                    self._send_json(200, {
                        "username": st["username"],
                        "level": st["level"],
                        "level_label": st["level_label"],
                        "reason": st["reason"],
                        "case_id": cid,
                        "appeal_status": case_obj["appeal_status"] if case_obj else "none",
                        "actor_type": st["actor_type"],
                        "set_at_ms": st.get("set_at_ms"),
                        "expires_at_ms": st.get("expires_at_ms"),
                        "restored": bool(st.get("restored", False)),
                    })
                    return

                if parsed.path == "/v1/safety/appeals":
                    user, _ = self._require_device_from_headers_or_body()
                    self._send_json(200, {"appeals": app.abuse.cases.list_own_appeals(user)})
                    return

                if parsed.path.startswith("/v1/safety/appeals/"):
                    user, _ = self._require_device_from_headers_or_body()
                    appeal_id = urllib.parse.unquote(parsed.path[len("/v1/safety/appeals/"):]).strip("/")
                    ap = app.abuse.cases.get_own_appeal(appeal_id, user)
                    if ap is None:
                        self._send_json(404, {"error": "Appeal not found"})
                        return
                    self._send_json(200, ap)
                    return

                if parsed.path.startswith("/v1/safety/reports/"):
                    user, _ = self._require_device_from_headers_or_body()
                    report_id = parsed.path[len("/v1/safety/reports/"):].strip("/")
                    rep = app.abuse.reporting.get_own_report_status(report_id, user)
                    if rep is None:
                        self._send_json(404, {"error": "Report not found"})
                        return
                    self._send_json(200, rep)
                    return

                # --- RBAC-protected Reviewer/Moderator/Admin GET endpoints ---
                if parsed.path.startswith("/v1/mod/"):
                    if not self._check_rate_limit(app.mod_limiter):
                        return

                if parsed.path == "/v1/mod/overview":
                    role, _ = self._require_reviewer()
                    ov = app.abuse.cases.overview_stats()
                    ov["role"] = role
                    ov["automated_moderation_enabled"] = app.abuse.policy.automated_moderation_enabled
                    ov["audit_chain_valid"] = app.abuse.audit.verify_chain()["valid"]
                    self._send_json(200, ov)
                    return

                if parsed.path == "/v1/mod/users/search":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    q = (qs.get("q") or [""])[0].strip()
                    results = app.store.search_accounts(q, limit=25)
                    for row in results:
                        uname = row["username"]
                        enf = app.abuse.enforcement.get_effective_state(uname)
                        risk = app.abuse.evaluate_and_update_risk(uname, auto_enforce=False)
                        row["enforcement_level"] = enf["level"]
                        row["enforcement_origin"] = enf["origin"]
                        row["risk_score"] = round(risk.total_score, 2)
                        row["open_cases"] = len([c for c in app.abuse.cases.list_cases(username=uname, limit=20) if c["review_status"] in ("awaiting_review", "under_review", "needs_more_info", "escalated")])
                    self._send_json(200, {"users": results})
                    return

                if parsed.path.startswith("/v1/mod/users/"):
                    role, actor_id = self._require_reviewer()
                    target = urllib.parse.unquote(parsed.path[len("/v1/mod/users/"):]).strip("/").lower()
                    if not target:
                        self._send_json(400, {"error": "username required"})
                        return
                    app.abuse.audit.record(
                        action_type="moderator_user_inspected",
                        actor_role=role,
                        actor_id=actor_id,
                        username=target,
                        summary=f"{role} inspected account @{target}",
                    )
                    risk = app.abuse.evaluate_and_update_risk(target, auto_enforce=False)
                    acct_created = app.store.get_account_created_at_ms(target)
                    self._send_json(200, {
                        "username": target,
                        "exists": acct_created is not None,
                        "account_created_at_ms": acct_created,
                        "enforcement": app.abuse.enforcement.get_effective_state(target),
                        "risk": risk.to_dict(),
                        "devices": app.store.list_devices_for_moderation(target),
                        "cases": app.abuse.cases.list_cases(username=target, limit=50),
                        "evidence": app.abuse.evidence.list_for_user(target, limit=50),
                        "reports": [r for r in app.abuse.reporting.moderator_list_reports(limit=200) if r["reported_username"] == target],
                        "enforcement_history": app.abuse.enforcement.audit_log(username=target, limit=50),
                    })
                    return

                if parsed.path == "/v1/mod/cases":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    status_filter = (qs.get("status") or [""])[0].strip() or None
                    origin_filter = (qs.get("origin") or [""])[0].strip().upper() or None
                    user_filter = (qs.get("username") or [""])[0].strip().lower() or None
                    self._send_json(200, {"cases": app.abuse.cases.list_cases(status=status_filter, origin=origin_filter, username=user_filter)})
                    return

                if parsed.path.startswith("/v1/mod/cases/"):
                    role, actor_id = self._require_reviewer()
                    case_id = urllib.parse.unquote(parsed.path[len("/v1/mod/cases/"):]).strip("/")
                    cs = app.abuse.cases.get_case(case_id)
                    if cs is None:
                        self._send_json(404, {"error": "Case not found"})
                        return
                    app.abuse.audit.record(
                        action_type="moderator_case_viewed",
                        actor_role=role,
                        actor_id=actor_id,
                        case_id=case_id,
                        username=cs["username"],
                        summary=f"{role} viewed case {case_id}",
                    )
                    evs = app.abuse.evidence.list_for_case(case_id)
                    aps = app.abuse.cases.list_appeals_for_moderator(case_id=case_id)
                    self._send_json(200, {
                        "case": cs,
                        "evidence": evs,
                        "appeals": aps,
                        "enforcement": app.abuse.enforcement.get_effective_state(cs["username"]),
                        "devices": app.store.list_devices_for_moderation(cs["username"]),
                        "audit_entries": app.abuse.audit.list_entries(case_id=case_id),
                    })
                    return

                if parsed.path.startswith("/v1/mod/evidence/") and parsed.path.endswith("/verify"):
                    self._require_reviewer()
                    ev_id = urllib.parse.unquote(parsed.path[len("/v1/mod/evidence/"):-len("/verify")]).strip("/")
                    res = app.abuse.evidence.verify_integrity(ev_id)
                    if not res.get("found"):
                        self._send_json(404, {"error": "Evidence not found"})
                        return
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/mod/reports":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    status_filter = (qs.get("status") or [""])[0].strip() or None
                    self._send_json(200, {"reports": app.abuse.reporting.moderator_list_reports(status=status_filter)})
                    return

                if parsed.path.startswith("/v1/mod/risk/"):
                    self._require_reviewer()
                    target = urllib.parse.unquote(parsed.path[len("/v1/mod/risk/"):]).strip("/").lower()
                    self._send_json(200, app.abuse.evaluate_and_update_risk(target, auto_enforce=False).to_dict())
                    return

                if parsed.path == "/v1/mod/audit":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    target = (qs.get("username") or [""])[0].strip().lower() or None
                    origin_filter = (qs.get("origin") or [""])[0].strip().upper() or None
                    self._send_json(200, {"audit_log": app.abuse.enforcement.audit_log(username=target, origin=origin_filter)})
                    return

                if parsed.path == "/v1/mod/audit/chain":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    target = (qs.get("username") or [""])[0].strip().lower() or None
                    cid = (qs.get("case_id") or [""])[0].strip() or None
                    self._send_json(200, {"entries": app.abuse.audit.list_entries(case_id=cid, username=target)})
                    return

                if parsed.path == "/v1/mod/audit/verify":
                    self._require_reviewer()
                    self._send_json(200, app.abuse.audit.verify_chain())
                    return

                if parsed.path == "/v1/mod/appeals":
                    self._require_reviewer()
                    qs = urllib.parse.parse_qs(parsed.query)
                    status_filter = (qs.get("status") or [""])[0].strip() or None
                    self._send_json(200, {"appeals": app.abuse.cases.list_appeals_for_moderator(status=status_filter)})
                    return

                if parsed.path == "/v1/mod/policy":
                    self._require_reviewer()
                    self._send_json(200, {
                        "policy": app.abuse.policy.to_public_dict(),
                        "policy_revision": app.abuse.policy_revision,
                    })
                    return

                if parsed.path == "/v1/mod/owner/operators":
                    self._require_enforcement_admin()
                    self._send_json(200, {"operators": app.abuse.operators.list_operators()})
                    return

                self._send_json(404, {"error": "Not found"})
            except QueueError as exc:
                self._send_json(exc.status_code, {"error": exc.message})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

        def do_DELETE(self) -> None:
            try:
                if not self._check_rate_limit(app.global_limiter):
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path.startswith("/v1/safety/blocks/"):
                    user, _ = self._require_device_from_headers_or_body()
                    target = urllib.parse.unquote(parsed.path[len("/v1/safety/blocks/"):]).strip("/").lower()
                    res = app.abuse.recipient_protection.unblock_user(user, target)
                    res["replica_acks"] = self._sync_abuse_state(replace_blocks_for_owner=user)
                    self._send_json(200, res)
                    return
                self._send_json(404, {"error": "Not found"})
            except QueueError as exc:
                self._send_json(exc.status_code, {"error": exc.message})

        def do_PUT(self) -> None:
            try:
                if not self._check_rate_limit(app.global_limiter):
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/safety/policy":
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    res = app.abuse.recipient_protection.set_policy(
                        user,
                        contact_policy=str(body.get("contact_policy", "everyone")).strip().lower(),
                        allow_unknown_senders=bool(body.get("allow_unknown_senders", True)),
                        allow_invitations=bool(body.get("allow_invitations", True)),
                    )
                    res["replica_acks"] = self._sync_abuse_state()
                    self._send_json(200, res)
                    return
                self._send_json(404, {"error": "Not found"})
            except QueueError as exc:
                self._send_json(exc.status_code, {"error": exc.message})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

        def do_POST(self) -> None:
            try:
                if not self._check_rate_limit(app.global_limiter):
                    return
                parsed = urllib.parse.urlsplit(self.path)

                # Authenticated internal replica state sync (never accepts spoofed header)
                if parsed.path == "/v1/internal/abuse/sync":
                    raw_body, body = self._read_body_and_json()
                    if not self._is_authenticated_replica_hop("POST", parsed.path, raw_body):
                        raise AuthError("Authenticated replica signature required", status_code=403)
                    self._send_json(200, app.abuse.import_state(body))
                    return

                if parsed.path == "/v1/identities/register":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    ip_hash = app.abuse.rate_limiter.hash_ip(self._client_ip())
                    if not is_replica_hop:
                        if not self._check_rate_limit(app.register_limiter, drain_body=False):
                            return
                        reg_dec = app.abuse.check_registration_limits(self._client_ip())
                        if not reg_dec.allowed:
                            self._send_429(reg_dec.retry_after_seconds, reg_dec.scope, reg_dec.cooldown_level)
                            return
                    adaptive_bits = app.abuse.behavior.adaptive_pow_difficulty_for_ip(ip_hash)
                    self._require_pow(body, is_replica_hop, adaptive_bits)
                    res = app.store.register_identity(
                        raw_username=str(body.get("username", "")),
                        identity_ed25519_pubkey_b64=str(body.get("identity_ed25519_pubkey_b64", "")).strip(),
                        recovery_commitment_sha256=str(body.get("recovery_commitment_sha256", "")).strip(),
                        device_id=str(body.get("device_id", "")).strip(),
                        auth_token=str(body.get("auth_token", "")).strip(),
                        x25519_pubkey_b64=str(body.get("x25519_pubkey_b64", "")).strip(),
                        ed25519_ack_pubkey_b64=str(body.get("ed25519_ack_pubkey_b64", "")).strip(),
                        device_key_signature_b64=str(body.get("device_key_signature_b64", "")).strip(),
                    )
                    app.abuse.behavior.record_event(event_type="identity_registered", username=res["username"], device_id=res["device_id"], ip_hash=ip_hash)
                    res["replica_acks"] = app.replicator.replicate_post(parsed.path, body) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(201, res)
                    return

                if parsed.path == "/v1/devices/register":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    if not is_replica_hop and not self._check_rate_limit(app.register_limiter, drain_body=False):
                        return
                    self._require_pow(body, is_replica_hop, app.config.pow_difficulty_bits)
                    uname = str(body.get("username", "")).strip().lower()
                    enf = app.abuse.enforcement.get_effective_state(uname)
                    if int(enf["level"]) == 6:
                        raise AuthError("Account suspended", status_code=403)
                    res = app.store.register_device(
                        raw_username=str(body.get("username", "")),
                        device_id=str(body.get("device_id", "")).strip(),
                        auth_token=str(body.get("auth_token", "")).strip(),
                        x25519_pubkey_b64=str(body.get("x25519_pubkey_b64", "")).strip(),
                        ed25519_ack_pubkey_b64=str(body.get("ed25519_ack_pubkey_b64", "")).strip(),
                        device_key_signature_b64=str(body.get("device_key_signature_b64", "")).strip(),
                        max_active_devices=app.abuse.policy.max_active_devices_per_account,
                    )
                    if res["created"]:
                        app.abuse.behavior.record_event(event_type="device_registered", username=res["username"], device_id=res["device_id"])
                        if app.abuse.behavior.count_recent_events(event_type="device_registered", username=res["username"], window_seconds=app.abuse.policy.rapid_device_reg_window_seconds) >= app.abuse.policy.rapid_device_reg_threshold:
                            app.abuse.behavior.record_event(event_type="signal_device_abuse", username=res["username"], device_id=res["device_id"])
                            app.abuse.evaluate_and_update_risk(res["username"])
                    res["replica_acks"] = app.replicator.replicate_post(parsed.path, body) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(201 if res["created"] else 200, res)
                    return

                if parsed.path == "/v1/devices/revoke":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    res = app.store.revoke_device(
                        raw_username=str(body.get("username", "")),
                        target_device_id=str(body.get("device_id", "")).strip(),
                        reason=str(body.get("reason", "user_revoked")),
                        timestamp_ms=int(body.get("timestamp_ms", 0) or 0),
                        nonce=str(body.get("nonce", "")).strip(),
                        signature_b64=str(body.get("signature_b64", "")).strip(),
                        max_skew_seconds=app.config.ack_max_skew_seconds,
                    )
                    app.abuse.behavior.record_event(event_type="device_revoked", username=res["username"], device_id=res["device_id"])
                    if app.abuse.behavior.count_recent_events(event_type="device_revoked", username=res["username"], window_seconds=24 * 3600) >= app.abuse.policy.rapid_revocation_threshold_24h:
                        app.abuse.behavior.record_event(event_type="signal_device_abuse", username=res["username"], severity=0.8)
                        app.abuse.evaluate_and_update_risk(res["username"])
                    res["replica_acks"] = app.replicator.replicate_post(parsed.path, body) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/identities/recover":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    uname = str(body.get("username", "")).strip().lower()
                    if not is_replica_hop:
                        if not self._check_rate_limit(app.recovery_limiter, drain_body=False):
                            return
                        rec_dec = app.abuse.check_recovery_limits(uname)
                        if not rec_dec.allowed:
                            self._send_429(rec_dec.retry_after_seconds, rec_dec.scope, rec_dec.cooldown_level)
                            return
                    self._require_pow(body, is_replica_hop, app.config.pow_difficulty_bits)
                    enf = app.abuse.enforcement.get_effective_state(uname)
                    if int(enf["level"]) == 6:
                        raise AuthError("Account suspended", status_code=403)
                    res = app.store.recover_account_with_code(
                        raw_username=str(body.get("username", "")),
                        recovery_commitment_sha256=str(body.get("recovery_commitment_sha256", "")).strip(),
                        new_recovery_commitment_sha256=str(body.get("new_recovery_commitment_sha256", "")).strip(),
                        new_device_id=str(body.get("new_device_id", "")).strip(),
                        new_auth_token=str(body.get("new_auth_token", "")).strip(),
                        new_x25519_pubkey_b64=str(body.get("new_x25519_pubkey_b64", "")).strip(),
                        new_ed25519_ack_pubkey_b64=str(body.get("new_ed25519_ack_pubkey_b64", "")).strip(),
                        device_key_signature_b64=str(body.get("device_key_signature_b64", "")).strip(),
                        revoke_device_ids=body.get("revoke_device_ids") if isinstance(body.get("revoke_device_ids"), list) else [],
                    )
                    app.abuse.behavior.record_event(event_type="account_recovered", username=res["username"], device_id=res["new_device_id"])
                    if app.abuse.behavior.count_recent_events(event_type="account_recovered", username=res["username"], window_seconds=24 * 3600) >= app.abuse.policy.rapid_recovery_threshold_24h:
                        app.abuse.behavior.record_event(event_type="signal_sybil_reg", username=res["username"])
                        app.abuse.evaluate_and_update_risk(res["username"])
                    res["replica_acks"] = app.replicator.replicate_post(parsed.path, body) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/messages":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    forbidden = FORBIDDEN_PLAINTEXT_KEYS.intersection(body.keys())
                    if forbidden:
                        raise QueueError(f"Plaintext fields rejected by relay: {sorted(forbidden)}")
                    message_id = str(body.get("message_id", "")).strip()
                    sender_username = str(body.get("sender_username", "")).strip().lower()
                    sender_device_id = str(body.get("sender_device_id", "")).strip()
                    recipient_username = str(body.get("recipient_username", "")).strip().lower()
                    ciphertext_b64 = str(body.get("ciphertext_b64", "")).strip()
                    nonce_b64 = str(body.get("nonce_b64", "")).strip()
                    eph_pubkey_b64 = str(body.get("eph_pubkey_b64", "")).strip()
                    ttl_raw = int(body.get("ttl_seconds", app.config.default_ttl_seconds))
                    ttl_seconds = max(app.config.min_ttl_seconds, min(app.config.max_ttl_seconds, ttl_raw))
                    if not message_id or not sender_username or not sender_device_id or not recipient_username:
                        raise QueueError("message_id, sender_username, sender_device_id, recipient_username are required")
                    sender_token = self._require_device(sender_username, sender_device_id)
                    device_ids = body.get("recipient_device_ids")
                    if isinstance(device_ids, list) and device_ids:
                        targets = [str(d).strip() for d in device_ids if str(d).strip()]
                    else:
                        single = str(body.get("recipient_device_id", "")).strip()
                        targets = [single] if single else []
                    if not targets:
                        raise QueueError("recipient_device_id or recipient_device_ids required")

                    if not is_replica_hop:
                        # Enforcement check (distinct from device revocation!)
                        send_gate = app.abuse.check_account_can_send(sender_username)
                        if not send_gate["allowed"]:
                            lvl = int(send_gate["state"]["level"])
                            code = 429 if lvl == 2 else 403
                            extra = {"Retry-After": str(app.abuse.policy.level2_duration_seconds)} if lvl == 2 else None
                            self._send_json(code, {"error": "Account messaging restricted", "level": lvl, "reason": send_gate["state"]["reason"]}, extra_headers=extra)
                            return
                        # Account-level recipient block & policy check (non-disclosing!)
                        if not app.abuse.recipient_protection.can_deliver_message(sender_username, recipient_username):
                            self._send_json(403, {"error": "Message cannot be delivered"})
                            return
                        is_retry = any(app.store.is_existing_message_id(message_id, t) for t in targets)
                        created_at = app.store.get_account_created_at_ms(sender_username) or int(time.time() * 1000)
                        is_new = app.abuse.is_new_account(created_at)
                        if not is_retry:
                            rl = app.abuse.rate_limiter.check_message_submission(
                                sender_username=sender_username,
                                sender_device_id=sender_device_id,
                                recipient_username=recipient_username,
                                raw_ip=self._client_ip(),
                                is_new_account=is_new,
                            )
                            if not rl.allowed:
                                app.abuse.behavior.record_event(event_type="signal_burst", username=sender_username, device_id=sender_device_id, severity=0.6)
                                app.abuse.evaluate_and_update_risk(sender_username)
                                self._sync_abuse_state()
                                self._send_429(rl.retry_after_seconds, rl.scope, rl.cooldown_level)
                                return

                    results = []
                    first_sha = ""
                    for target_dev in targets:
                        res = app.store.enqueue(
                            message_id=message_id,
                            sender_username=sender_username,
                            sender_device_id=sender_device_id,
                            recipient_username=recipient_username,
                            recipient_device_id=target_dev,
                            ciphertext_b64=ciphertext_b64,
                            nonce_b64=nonce_b64,
                            eph_pubkey_b64=eph_pubkey_b64,
                            ttl_seconds=ttl_seconds,
                        )
                        if not first_sha:
                            first_sha = res.ciphertext_sha256
                        results.append({
                            "message_id": res.message_id,
                            "recipient_device_id": res.recipient_device_id,
                            "ciphertext_sha256": res.ciphertext_sha256,
                            "expires_at_ms": res.expires_at_ms,
                            "status": res.status,
                        })

                    if not is_replica_hop and first_sha:
                        all_dup = all(r["status"] in ("duplicate", "already_delivered") for r in results)
                        created_at = app.store.get_account_created_at_ms(sender_username) or int(time.time() * 1000)
                        beh = app.abuse.behavior.evaluate_message_behavior(
                            sender_username=sender_username,
                            sender_device_id=sender_device_id,
                            recipient_username=recipient_username,
                            message_id=message_id,
                            ciphertext_sha256=first_sha,
                            is_new_account=app.abuse.is_new_account(created_at),
                            is_retry=all_dup,
                        )
                        if beh["flagged"]:
                            app.abuse.evaluate_and_update_risk(sender_username)
                            self._sync_abuse_state()

                    replica_acks = app.replicator.replicate_post(parsed.path, body, bearer=sender_token) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(202, {"results": results, "replica_acks": replica_acks})
                    return

                if parsed.path == "/v1/messages/ack":
                    raw_body, body = self._read_body_and_json()
                    is_replica_hop = self._is_authenticated_replica_hop("POST", parsed.path, raw_body)
                    message_id = str(body.get("message_id", "")).strip()
                    recipient_username = str(body.get("recipient_username", "")).strip().lower()
                    recipient_device_id = str(body.get("recipient_device_id", "")).strip()
                    ciphertext_sha256 = str(body.get("ciphertext_sha256", "")).strip().lower()
                    if not message_id or not recipient_username or not recipient_device_id or not ciphertext_sha256:
                        raise QueueError("message_id, recipient_username, recipient_device_id, ciphertext_sha256 are required")
                    recip_token = self._require_device(recipient_username, recipient_device_id)
                    ack = app.store.acknowledge_and_delete(
                        message_id=message_id,
                        recipient_username=recipient_username,
                        recipient_device_id=recipient_device_id,
                        ciphertext_sha256=ciphertext_sha256,
                        ack_signature_b64=str(body.get("ack_signature_b64", "")).strip(),
                        ack_timestamp_ms=int(body.get("ack_timestamp_ms", 0) or 0),
                        ack_nonce=str(body.get("ack_nonce", "")).strip(),
                        max_skew_seconds=app.config.ack_max_skew_seconds,
                    )
                    replica_acks = app.replicator.replicate_post(parsed.path, body, bearer=recip_token) if (not is_replica_hop and app.replicator.enabled) else 0
                    self._send_json(200, {
                        "message_id": ack.message_id,
                        "recipient_device_id": ack.recipient_device_id,
                        "deleted": ack.deleted,
                        "status": ack.status,
                        "replica_acks": replica_acks,
                    })
                    return

                # --- User-authenticated Trust & Safety POST endpoints ---
                if parsed.path == "/v1/safety/blocks":
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    target = str(body.get("blocked_username", "")).strip().lower()
                    if not target or target == user:
                        raise QueueError("Valid blocked_username required")
                    res = app.abuse.recipient_protection.block_user(user, target)
                    res["replica_acks"] = self._sync_abuse_state()
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/safety/permissions":
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    peer = str(body.get("peer_username", "")).strip().lower()
                    perm = str(body.get("permission", "")).strip().lower()
                    res = app.abuse.recipient_protection.set_peer_permission(user, peer, perm)
                    res["replica_acks"] = self._sync_abuse_state(replace_blocks_for_owner=user)
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/safety/contact-requests":
                    _, body = self._read_body_and_json()
                    user, dev = self._require_device_from_headers_or_body(body)
                    recipient = str(body.get("recipient_username", "")).strip().lower()
                    if not recipient or recipient == user:
                        raise QueueError("Valid recipient_username required")
                    gate = app.abuse.check_account_can_request_contact(user)
                    if not gate["allowed"]:
                        self._send_json(403, {"error": "Contact request restricted", "level": gate["state"]["level"]})
                        return
                    created_at = app.store.get_account_created_at_ms(user) or int(time.time() * 1000)
                    lim = app.abuse.policy.contact_req_limit_new_per_hour if app.abuse.is_new_account(created_at) else app.abuse.policy.contact_req_limit_established_per_hour
                    rl = app.abuse.rate_limiter.check_bucket("contact_req", user, lim, 3600)
                    if not rl.allowed:
                        app.abuse.behavior.record_event(event_type="signal_contact_flood", username=user, device_id=dev, recipient_username=recipient)
                        app.abuse.evaluate_and_update_risk(user)
                        self._send_429(rl.retry_after_seconds, rl.scope, rl.cooldown_level)
                        return
                    res = app.abuse.recipient_protection.submit_contact_request(user, recipient)
                    if res.get("repeated_attempt") and int(res.get("attempts", 0)) >= app.abuse.policy.contact_flood_threshold:
                        app.abuse.behavior.record_event(event_type="signal_contact_flood", username=user, device_id=dev, recipient_username=recipient)
                        app.abuse.evaluate_and_update_risk(user)
                    self._send_json(200 if res["accepted"] else 403, res)
                    return

                if parsed.path == "/v1/safety/reports":
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    reported = str(body.get("reported_username", "")).strip().lower()
                    # Validate consent & category before consuming a legitimate user's hourly report quota
                    raw_ev = str(body.get("user_evidence_text")) if body.get("user_evidence_text") is not None else None
                    consent = bool(body.get("evidence_consent_confirmed", False))
                    if raw_ev is not None and raw_ev != "" and not consent:
                        raise ValueError("Explicit evidence_consent_confirmed=true is required to attach selected message evidence")
                    rl = app.abuse.check_report_limits(user)
                    if not rl.allowed:
                        self._send_429(rl.retry_after_seconds, rl.scope, rl.cooldown_level)
                        return
                    res = app.abuse.reporting.submit_report(
                        reporter_username=user,
                        reported_username=reported,
                        category=str(body.get("category", "")),
                        reported_device_id=str(body.get("reported_device_id", "")),
                        summary_note=str(body.get("summary_note", "")),
                        metadata_json=json.dumps(body.get("metadata", {})) if isinstance(body.get("metadata"), dict) else "{}",
                        user_evidence_text=raw_ev,
                        evidence_consent_confirmed=consent,
                    )
                    # Always queue a human moderation case for every valid complaint — even if automated risk is 0!
                    cur_enf = app.abuse.enforcement.get_effective_state(reported)
                    complaint_case = app.abuse.cases.create_or_update_case(
                        username=reported,
                        enforcement_level=int(cur_enf["level"]),
                        reason=f"User complaint ({body.get('category', '')}): {str(body.get('summary_note', '')).strip()[:200]}",
                        triggering_algorithm="user_complaint",
                        classification="suspicious_behavior",
                        review_status="awaiting_review",
                        actor=f"reporter:{user}",
                        origin="USER_COMPLAINT",
                    )
                    res["case_id"] = complaint_case["case_id"]
                    if raw_ev is not None and raw_ev != "":
                        ev_rec = app.abuse.evidence.add_evidence(
                            username=reported,
                            case_id=complaint_case["case_id"],
                            source_type="user_submitted_evidence",
                            algorithm="user_report",
                            description=f"User-submitted report evidence ({body.get('category', '')})",
                            reliability_class="user_provided_consented",
                            user_evidence_text=raw_ev,
                            evidence_consent_confirmed=True,
                        )
                    else:
                        ev_rec = app.abuse.evidence.add_evidence(
                            username=reported,
                            case_id=complaint_case["case_id"],
                            source_type="third_party_report",
                            algorithm="user_report",
                            description=f"Third-party report ({body.get('category', '')})",
                            reliability_class="single_unverified_report",
                        )
                    app.abuse.audit.record(
                        action_type="user_complaint_queued",
                        actor_role="user",
                        actor_id=user,
                        case_id=complaint_case["case_id"],
                        username=reported,
                        summary=f"Complaint {res['report_id']} queued for human review ({body.get('category', '')})",
                        details={"report_id": res["report_id"], "category": str(body.get("category", "")), "evidence_id": ev_rec["evidence_id"]},
                    )
                    app.abuse.evaluate_and_update_risk(reported)
                    self._sync_abuse_state()
                    self._send_json(201, res)
                    return

                if parsed.path == "/v1/safety/appeals":
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    raw_ev = str(body.get("user_evidence_text")) if body.get("user_evidence_text") is not None else None
                    consent = bool(body.get("evidence_consent_confirmed", False))
                    if raw_ev is not None and raw_ev != "" and not consent:
                        raise ValueError("Explicit evidence_consent_confirmed=true is required to attach appeal evidence")
                    rl = app.abuse.check_appeal_limits(user)
                    if not rl.allowed:
                        self._send_429(rl.retry_after_seconds, rl.scope, rl.cooldown_level)
                        return
                    st = app.abuse.enforcement.get_effective_state(user)
                    if int(st["level"]) == 0:
                        raise ValueError("No active restriction to appeal")
                    ap = app.abuse.cases.submit_appeal(
                        username=user,
                        enforcement_level=int(st["level"]),
                        message=str(body.get("message", "")),
                        case_id=str(st.get("case_id") or "") or None,
                        user_evidence_text=raw_ev,
                        evidence_consent_confirmed=consent,
                    )
                    if raw_ev is not None and raw_ev != "":
                        app.abuse.evidence.add_evidence(
                            username=user,
                            case_id=ap["case_id"],
                            source_type="user_submitted_evidence",
                            algorithm="user_appeal",
                            description="Appellant submitted supporting evidence",
                            reliability_class="user_provided_consented",
                            mitigating=True,
                            user_evidence_text=raw_ev,
                            evidence_consent_confirmed=True,
                        )
                    app.abuse.audit.record(
                        action_type="appeal_submitted",
                        actor_role="user",
                        actor_id=user,
                        case_id=ap["case_id"],
                        username=user,
                        summary=f"Appeal {ap['appeal_id']} submitted for Level {st['level']} restriction",
                        details={"appeal_id": ap["appeal_id"], "has_evidence": ap["has_user_submitted_evidence"]},
                    )
                    self._sync_abuse_state()
                    self._send_json(201, ap)
                    return

                if parsed.path.startswith("/v1/safety/appeals/") and parsed.path.endswith("/info"):
                    _, body = self._read_body_and_json()
                    user, _ = self._require_device_from_headers_or_body(body)
                    appeal_id = urllib.parse.unquote(parsed.path[len("/v1/safety/appeals/"):-len("/info")]).strip("/")
                    raw_ev = str(body.get("user_evidence_text")) if body.get("user_evidence_text") is not None else None
                    consent = bool(body.get("evidence_consent_confirmed", False))
                    if raw_ev is not None and raw_ev != "" and not consent:
                        raise ValueError("Explicit evidence_consent_confirmed=true is required to attach additional evidence")
                    res = app.abuse.cases.add_appeal_info(
                        appeal_id=appeal_id,
                        username=user,
                        message=str(body.get("message", "")),
                        user_evidence_text=raw_ev,
                        evidence_consent_confirmed=consent,
                    )
                    if res is None:
                        self._send_json(404, {"error": "Appeal not found"})
                        return
                    app.abuse.audit.record(
                        action_type="appeal_info_added",
                        actor_role="user",
                        actor_id=user,
                        case_id=res["case_id"],
                        username=user,
                        summary=f"Additional information added to appeal {appeal_id}",
                    )
                    self._sync_abuse_state()
                    self._send_json(200, res)
                    return

                # --- RBAC-protected Moderator/Enforcement-Admin POST endpoints ---
                if parsed.path.startswith("/v1/mod/"):
                    if not self._check_rate_limit(app.mod_limiter, drain_body=False):
                        return

                if parsed.path.startswith("/v1/mod/reports/") and parsed.path.endswith("/resolve"):
                    role, actor_id = self._require_moderator()
                    _, body = self._read_body_and_json()
                    report_id = parsed.path[len("/v1/mod/reports/"):-len("/resolve")].strip("/")
                    res = app.abuse.reporting.moderator_update_report(
                        report_id, status=str(body.get("status", "")), resolution_note=str(body.get("resolution_note", ""))
                    )
                    if res is None:
                        self._send_json(404, {"error": "Report not found"})
                        return
                    app.abuse.audit.record(
                        action_type="report_resolved",
                        actor_role=role,
                        actor_id=actor_id,
                        username=res["reported_username"],
                        summary=f"Report {report_id} marked {res['status']}",
                        details={"report_id": report_id, "status": res["status"]},
                    )
                    app.abuse.evaluate_and_update_risk(res["reported_username"])
                    self._sync_abuse_state()
                    self._send_json(200, res)
                    return

                if parsed.path.startswith("/v1/mod/cases/") and parsed.path.endswith("/evidence"):
                    role, actor_id = self._require_moderator()
                    _, body = self._read_body_and_json()
                    case_id = urllib.parse.unquote(parsed.path[len("/v1/mod/cases/"):-len("/evidence")]).strip("/")
                    cs = app.abuse.cases.get_case(case_id)
                    if cs is None:
                        self._send_json(404, {"error": "Case not found"})
                        return
                    ev_text = str(body.get("user_evidence_text")) if body.get("user_evidence_text") is not None else None
                    ev = app.abuse.evidence.add_evidence(
                        username=cs["username"],
                        case_id=case_id,
                        source_type=str(body.get("source_type", "server_metadata")),
                        algorithm=f"moderator:{actor_id}",
                        description=str(body.get("description", "Moderator investigative note")),
                        reliability_class=str(body.get("reliability_class", "corroborated_signal")),
                        mitigating=bool(body.get("mitigating", False)),
                        user_evidence_text=ev_text,
                        evidence_consent_confirmed=bool(body.get("evidence_consent_confirmed", False)),
                    )
                    app.abuse.audit.record(
                        action_type="moderator_evidence_added",
                        actor_role=role,
                        actor_id=actor_id,
                        case_id=case_id,
                        username=cs["username"],
                        summary=f"{role} attached evidence {ev['evidence_id']} (mitigating={ev['mitigating']})",
                        details={"evidence_id": ev["evidence_id"], "source_type": ev["source_type"]},
                    )
                    self._sync_abuse_state()
                    self._send_json(201, ev)
                    return

                if parsed.path.startswith("/v1/mod/cases/") and parsed.path.endswith("/action"):
                    role, actor_id = self._require_moderator()
                    _, body = self._read_body_and_json()
                    case_id = urllib.parse.unquote(parsed.path[len("/v1/mod/cases/"):-len("/action")]).strip("/")
                    cs = app.abuse.cases.get_case(case_id)
                    if cs is None:
                        self._send_json(404, {"error": "Case not found"})
                        return
                    action = str(body.get("action", "")).strip().lower()
                    reason = str(body.get("reason", "")).strip() or f"Moderator action: {action}"
                    uname = cs["username"]
                    ev_refs = body.get("evidence_refs") if isinstance(body.get("evidence_refs"), list) else None

                    if action == "restore":
                        out = app.abuse.apply_human_override(
                            username=uname,
                            new_level=0,
                            reason=reason,
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=case_id,
                            evidence_refs=ev_refs,
                            classification="false_positive",
                            clear_prior_events=bool(body.get("clear_prior_events", True)),
                        )
                        for ap in app.abuse.cases.list_appeals_for_moderator(case_id=case_id):
                            if ap["status"] in ("open", "needs_more_info"):
                                app.abuse.cases.update_appeal_status(ap["appeal_id"], status="accepted", decision_note=reason)
                        out["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=uname)
                        self._send_json(200, out)
                        return

                    if action == "permanent_suspend":
                        out = app.abuse.apply_human_override(
                            username=uname,
                            new_level=6,
                            reason=reason,
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=case_id,
                            evidence_refs=ev_refs,
                            classification="confirmed_abuse",
                            confirm_permanent=bool(body.get("confirm_permanent", False)),
                        )
                        out["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=uname)
                        self._send_json(200, out)
                        return

                    if action in ("warn", "restrict_messaging", "restrict_contacts", "temp_suspend"):
                        lvl_map = {"warn": 1, "restrict_messaging": 2, "restrict_contacts": 3, "temp_suspend": 4}
                        out = app.abuse.apply_human_override(
                            username=uname,
                            new_level=lvl_map[action],
                            reason=reason,
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=case_id,
                            evidence_refs=ev_refs,
                            duration_seconds=int(body["duration_seconds"]) if body.get("duration_seconds") is not None else None,
                            classification=str(body["classification"]) if body.get("classification") else "verified_policy_violation",
                        )
                        out["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=uname)
                        self._send_json(200, out)
                        return

                    if action in ("reduce", "extend", "uphold"):
                        default_lvl = int(cs["enforcement_level"])
                        new_lvl = int(body.get("new_level", default_lvl))
                        out = app.abuse.apply_human_override(
                            username=uname,
                            new_level=new_lvl,
                            reason=reason,
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=case_id,
                            evidence_refs=ev_refs,
                            duration_seconds=int(body["duration_seconds"]) if body.get("duration_seconds") is not None else None,
                            confirm_permanent=bool(body.get("confirm_permanent", new_lvl != 6)),
                            classification=str(body["classification"]) if body.get("classification") else None,
                        )
                        out["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=uname)
                        self._send_json(200, out)
                        return

                    if action in ("request_info", "request_evidence"):
                        updated_case = app.abuse.cases.update_case_review(case_id, review_status="needs_more_info", note=reason, actor=f"{role}:{actor_id}")
                        for ap in app.abuse.cases.list_appeals_for_moderator(case_id=case_id):
                            if ap["status"] == "open":
                                app.abuse.cases.update_appeal_status(ap["appeal_id"], status="needs_more_info", decision_note=reason)
                        app.abuse.audit.record(action_type="case_request_info", actor_role=role, actor_id=actor_id, case_id=case_id, username=uname, summary=reason)
                        self._sync_abuse_state()
                        self._send_json(200, {"case": updated_case})
                        return

                    if action == "dismiss":
                        updated_case = app.abuse.cases.update_case_review(case_id, review_status="dismissed", classification="insufficient_evidence", note=reason, actor=f"{role}:{actor_id}")
                        app.abuse.audit.record(action_type="case_dismissed", actor_role=role, actor_id=actor_id, case_id=case_id, username=uname, summary=reason)
                        self._sync_abuse_state()
                        self._send_json(200, {"case": updated_case})
                        return

                    if action == "escalate":
                        updated_case = app.abuse.cases.update_case_review(case_id, review_status="escalated", note=reason, actor=f"{role}:{actor_id}")
                        app.abuse.audit.record(action_type="case_escalated", actor_role=role, actor_id=actor_id, case_id=case_id, username=uname, summary=reason)
                        self._sync_abuse_state()
                        self._send_json(200, {"case": updated_case})
                        return

                    if action == "reject_appeal":
                        updated_case = app.abuse.cases.update_case_review(case_id, review_status="resolved_upheld", note=reason, actor=f"{role}:{actor_id}")
                        for ap in app.abuse.cases.list_appeals_for_moderator(case_id=case_id):
                            if ap["status"] in ("open", "needs_more_info"):
                                app.abuse.cases.update_appeal_status(ap["appeal_id"], status="rejected", decision_note=reason)
                        app.abuse.audit.record(action_type="appeal_rejected", actor_role=role, actor_id=actor_id, case_id=case_id, username=uname, summary=reason)
                        self._sync_abuse_state()
                        self._send_json(200, {"case": updated_case})
                        return

                    raise QueueError(f"Unsupported case action: {action}")

                if parsed.path == "/v1/mod/enforcement":
                    role, actor_id = self._require_moderator()
                    _, body = self._read_body_and_json()
                    target_lvl = int(body.get("level", 0))
                    confirm_perm = bool(body.get("confirm_permanent", target_lvl != 6))
                    # Enforce explicit confirmation when issuing Level 6
                    if target_lvl == 6 and not bool(body.get("confirm_permanent", False)):
                        raise ValueError("Explicit confirm_permanent=true is required for Level 6 permanent suspension")
                    ev_refs = body.get("evidence_refs") if isinstance(body.get("evidence_refs"), list) else None
                    res = app.abuse.apply_human_override(
                        username=str(body.get("username", "")).strip().lower(),
                        new_level=target_lvl,
                        reason=str(body.get("reason", "")),
                        actor_role=role,
                        actor_id=actor_id,
                        evidence_refs=ev_refs,
                        duration_seconds=int(body["duration_seconds"]) if body.get("duration_seconds") is not None else None,
                        confirm_permanent=confirm_perm,
                        clear_prior_events=(target_lvl == 0),
                    )
                    enf = res["enforcement"]
                    enf["case_id"] = res["case"]["case_id"]
                    enf["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=enf["username"])
                    self._send_json(200, enf)
                    return

                if parsed.path == "/v1/mod/enforcement/bulk":
                    role, actor_id = self._require_enforcement_admin()
                    _, body = self._read_body_and_json()
                    if not bool(body.get("confirm_bulk", False)):
                        raise ValueError("Explicit confirm_bulk=true is required for bulk enforcement actions")
                    usernames = body.get("usernames")
                    if not isinstance(usernames, list) or not usernames:
                        raise QueueError("usernames list required")
                    lvl = int(body.get("level", 0))
                    reason = str(body.get("reason", "bulk_admin_action"))
                    results = []
                    for u in usernames[:50]:
                        out = app.abuse.apply_human_override(
                            username=str(u).strip().lower(),
                            new_level=lvl,
                            reason=reason,
                            actor_role=role,
                            actor_id=actor_id,
                            confirm_permanent=bool(body.get("confirm_permanent", False)),
                            clear_prior_events=(lvl == 0),
                        )
                        results.append({"username": out["enforcement"]["username"], "level": out["enforcement"]["level"], "origin": out["enforcement"]["origin"], "case_id": out["case"]["case_id"]})
                    acks = self._sync_abuse_state()
                    self._send_json(200, {"updated": results, "replica_acks": acks})
                    return

                if parsed.path.startswith("/v1/mod/appeals/") and parsed.path.endswith("/resolve"):
                    role, actor_id = self._require_moderator()
                    _, body = self._read_body_and_json()
                    appeal_id = parsed.path[len("/v1/mod/appeals/"):-len("/resolve")].strip("/")
                    decision = str(body.get("decision", "")).strip().lower()
                    note = str(body.get("note", "")).strip()
                    if decision == "accepted":
                        # Pre-check owner override protection before mutating appeal row
                        ap_cur = app.abuse.cases.list_appeals_for_moderator(limit=500)
                        target_ap = next((a for a in ap_cur if a["appeal_id"] == appeal_id), None)
                        if target_ap is not None:
                            cur_enf = app.abuse.enforcement.get_effective_state(target_ap["username"])
                            if role == "moderator" and cur_enf.get("origin") == "OWNER_ADMINISTRATOR" and cur_enf.get("override_active"):
                                raise AuthError("An OWNER_ADMINISTRATOR decision cannot be overridden by a moderator", status_code=403)
                    ap = app.abuse.cases.update_appeal_status(appeal_id, status=decision, decision_note=note)
                    if ap is None:
                        self._send_json(404, {"error": "Appeal not found"})
                        return
                    if decision == "accepted":
                        app.abuse.apply_human_override(
                            username=ap["username"],
                            new_level=0,
                            reason=note or f"appeal_accepted:{appeal_id}",
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=ap["case_id"],
                            classification="false_positive",
                            clear_prior_events=True,
                        )
                    else:
                        app.abuse.cases.update_case_review(ap["case_id"], review_status="resolved_upheld" if decision == "rejected" else "needs_more_info", note=note, actor=f"{role}:{actor_id}")
                        app.abuse.audit.record(
                            action_type=f"appeal_{decision}",
                            actor_role=role,
                            actor_id=actor_id,
                            case_id=ap["case_id"],
                            username=ap["username"],
                            summary=note or f"Appeal {appeal_id} marked {decision}",
                        )
                    ap["restored_to_normal"] = (decision == "accepted")
                    ap["replica_acks"] = self._sync_abuse_state(replace_enforcement_for_user=ap["username"])
                    self._send_json(200, ap)
                    return

                if parsed.path == "/v1/mod/owner/operators":
                    role, actor_id = self._require_enforcement_admin()
                    _, body = self._read_body_and_json()
                    res = app.abuse.operators.grant_operator(
                        operator_id=str(body.get("operator_id", "")),
                        role=str(body.get("role", "")),
                        bearer_token=str(body.get("token", "")),
                        granted_by=actor_id,
                        actor_is_owner=(role == "owner"),
                    )
                    app.abuse.audit.record(
                        action_type="operator_granted",
                        actor_role=role,
                        actor_id=actor_id,
                        summary=f"Granted {res['role']} to {res['operator_id']}",
                        details={"operator_id": res["operator_id"], "role": res["role"]},
                    )
                    res["replica_acks"] = self._sync_abuse_state()
                    self._send_json(201, res)
                    return

                if parsed.path.startswith("/v1/mod/owner/operators/") and parsed.path.endswith("/revoke"):
                    role, actor_id = self._require_enforcement_admin()
                    self._drain_optional_body()
                    op_id = urllib.parse.unquote(parsed.path[len("/v1/mod/owner/operators/"):-len("/revoke")]).strip("/")
                    res = app.abuse.operators.revoke_operator(
                        operator_id=op_id,
                        revoked_by=actor_id,
                        actor_is_owner=(role == "owner"),
                    )
                    if res is None:
                        self._send_json(404, {"error": "Operator not found"})
                        return
                    app.abuse.audit.record(
                        action_type="operator_revoked",
                        actor_role=role,
                        actor_id=actor_id,
                        summary=f"Revoked {res['role']} operator {op_id}",
                        details={"operator_id": op_id, "role": res["role"]},
                    )
                    res["replica_acks"] = self._sync_abuse_state()
                    self._send_json(200, res)
                    return

                if parsed.path == "/v1/mod/owner/policy":
                    role, actor_id = self._require_enforcement_admin()
                    _, body = self._read_body_and_json()
                    updates = body.get("updates") if isinstance(body.get("updates"), dict) else body
                    out = app.abuse.update_policy_overrides(updates, actor_role=role, actor_id=actor_id)
                    out["replica_acks"] = self._sync_abuse_state()
                    self._send_json(200, out)
                    return

                if parsed.path == "/v1/mod/policy/rollback":
                    role, actor_id = self._require_enforcement_admin()
                    self._drain_optional_body()
                    out = app.abuse.rollback_policy_to_default(actor_role=role, actor_id=actor_id)
                    out["replica_acks"] = self._sync_abuse_state()
                    self._send_json(200, out)
                    return

                # --- Admin-only endpoints ---
                if parsed.path == "/v1/admin/sweep":
                    self._require_admin()
                    self._drain_optional_body()
                    out = app.store.sweep_expired()
                    out.update(app.abuse.sweep_expired())
                    self._send_json(200, out)
                    return

                if parsed.path == "/v1/admin/migrate/export":
                    self._require_admin()
                    self._drain_optional_body()
                    snap = app.store.export_snapshot()
                    snap["abuse_state"] = app.abuse.export_state()
                    self._send_json(200, snap)
                    return

                if parsed.path == "/v1/admin/migrate/import":
                    self._require_admin()
                    _, snapshot = self._read_body_and_json()
                    out = app.store.import_snapshot(snapshot)
                    if isinstance(snapshot.get("abuse_state"), dict):
                        out.update(app.abuse.import_state(snapshot["abuse_state"]))
                    self._send_json(200, out)
                    return

                self._send_json(404, {"error": "Not found"})
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
            except QueueError as exc:
                self._send_json(exc.status_code, {"error": exc.message})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

    return RelayHandler


def create_server(config: RelayConfig) -> tuple[ThreadingHTTPServer, RelayApp]:
    app = RelayApp(config)
    app.start_sweeper()
    server = ThreadingHTTPServer((config.host, config.port), make_handler(app))
    server.daemon_threads = True
    if config.tls_cert_path and config.tls_key_path:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=config.tls_cert_path, keyfile=config.tls_key_path)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server, app


def main() -> None:
    cfg = RelayConfig.from_env()
    server, app = create_server(cfg)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        app.close()


if __name__ == "__main__":
    main()
