# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import hmac
import json
import ssl
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .config import RelayConfig
from .replication import RelayReplicator
from .security import EphemeralChallengeStore, SlidingWindowRateLimiter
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
        self.replicator = RelayReplicator(config.replica_urls, timeout_seconds=config.replica_timeout_seconds)
        self.challenges = EphemeralChallengeStore(config.pow_challenge_ttl_seconds)
        self.global_limiter = SlidingWindowRateLimiter(config.rate_limit_requests_per_min)
        self.register_limiter = SlidingWindowRateLimiter(config.register_rate_limit_per_min)
        self._stop_event = threading.Event()
        self._sweeper_thread: threading.Thread | None = None

    def start_sweeper(self) -> None:
        if self.config.sweep_interval_seconds <= 0 or self._sweeper_thread is not None:
            return

        def _loop() -> None:
            while not self._stop_event.wait(self.config.sweep_interval_seconds):
                self.store.sweep_expired()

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

        def _read_json(self) -> dict[str, Any]:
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
            return parsed

        def _drain_optional_body(self) -> None:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                return
            if 0 < length <= 65536:
                self.rfile.read(length)

        def _check_rate_limit(self, limiter: SlidingWindowRateLimiter) -> bool:
            client_key = self.client_address[0] if self.client_address else "unknown"
            ok, retry_after = limiter.allow(client_key)
            if not ok:
                self._drain_optional_body()
                self.close_connection = True
                self._send_json(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers={"Retry-After": str(retry_after), "Connection": "close"},
                )
                return False
            return True

        def _bearer(self) -> str:
            auth = self.headers.get("Authorization", "")
            return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        def _require_admin(self) -> None:
            if not app.config.admin_token:
                raise AuthError("Admin endpoint disabled (WAE_RELAY_ADMIN_TOKEN not configured)", status_code=403)
            token = self._bearer()
            if not token or not hmac.compare_digest(token, app.config.admin_token):
                raise AuthError("Forbidden", status_code=403)

        def _require_device(self, username: str, device_id: str) -> str:
            token = self._bearer()
            if not app.store.verify_device_token(username, device_id, token):
                raise AuthError("Invalid device credentials")
            return token

        def do_GET(self) -> None:
            try:
                if not self._check_rate_limit(app.global_limiter):
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/health":
                    health = app.store.health_stats()
                    health["status"] = "ok"
                    health["tls_enabled"] = bool(app.config.tls_cert_path and app.config.tls_key_path)
                    health["signed_ack_required"] = app.config.require_signed_ack
                    health["pow_difficulty_bits"] = app.config.pow_difficulty_bits
                    health["replication_enabled"] = app.replicator.enabled
                    health["replicas"] = app.replicator.health()
                    self._send_json(200, health)
                    return

                if parsed.path == "/v1/auth/challenge":
                    chal, exp = app.challenges.issue()
                    self._send_json(200, {"challenge": chal, "expires_at_ms": exp, "difficulty_bits": app.config.pow_difficulty_bits})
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
                is_replica_hop = self.headers.get("X-WAE-Replica") == "1"

                if parsed.path == "/v1/devices/register":
                    if not is_replica_hop and not self._check_rate_limit(app.register_limiter):
                        return
                    body = self._read_json()
                    if not is_replica_hop and app.config.pow_difficulty_bits > 0:
                        chal = str(body.get("pow_challenge", "")).strip()
                        pnonce = str(body.get("pow_nonce", "")).strip()
                        if not app.challenges.consume_and_verify(chal, pnonce, app.config.pow_difficulty_bits):
                            raise AuthError("Valid proof-of-work challenge solution required", status_code=403)
                    username = str(body.get("username", "")).strip()
                    device_id = str(body.get("device_id", "")).strip()
                    auth_token = str(body.get("auth_token", "")).strip()
                    ack_key = str(body.get("ack_key", "")).strip()
                    created = app.store.register_device(username, device_id, auth_token, ack_key=ack_key)
                    replica_acks = 0
                    if not is_replica_hop and app.replicator.enabled:
                        replica_acks = app.replicator.replicate_post("/v1/devices/register", body)
                    self._send_json(201 if created else 200, {"username": username, "device_id": device_id, "created": created, "replica_acks": replica_acks})
                    return

                if parsed.path == "/v1/messages":
                    body = self._read_json()
                    forbidden = FORBIDDEN_PLAINTEXT_KEYS.intersection(body.keys())
                    if forbidden:
                        raise QueueError(f"Plaintext fields rejected by relay: {sorted(forbidden)}")
                    message_id = str(body.get("message_id", "")).strip()
                    sender_username = str(body.get("sender_username", "")).strip()
                    sender_device_id = str(body.get("sender_device_id", "")).strip()
                    recipient_username = str(body.get("recipient_username", "")).strip()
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
                    results = []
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
                        results.append({
                            "message_id": res.message_id,
                            "recipient_device_id": res.recipient_device_id,
                            "ciphertext_sha256": res.ciphertext_sha256,
                            "expires_at_ms": res.expires_at_ms,
                            "status": res.status,
                        })
                    replica_acks = 0
                    if not is_replica_hop and app.replicator.enabled:
                        replica_acks = app.replicator.replicate_post("/v1/messages", body, bearer=sender_token)
                    self._send_json(202, {"results": results, "replica_acks": replica_acks})
                    return

                if parsed.path == "/v1/messages/ack":
                    body = self._read_json()
                    message_id = str(body.get("message_id", "")).strip()
                    recipient_username = str(body.get("recipient_username", "")).strip()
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
                        require_signed_ack=app.config.require_signed_ack,
                        ack_signature_b64=str(body.get("ack_signature_b64", "")).strip(),
                        ack_timestamp_ms=int(body.get("ack_timestamp_ms", 0) or 0),
                        ack_nonce=str(body.get("ack_nonce", "")).strip(),
                        max_skew_seconds=app.config.ack_max_skew_seconds,
                    )
                    replica_acks = 0
                    if not is_replica_hop and app.replicator.enabled:
                        replica_acks = app.replicator.replicate_post("/v1/messages/ack", body, bearer=recip_token)
                    self._send_json(200, {
                        "message_id": ack.message_id,
                        "recipient_device_id": ack.recipient_device_id,
                        "deleted": ack.deleted,
                        "status": ack.status,
                        "replica_acks": replica_acks,
                    })
                    return

                if parsed.path == "/v1/admin/sweep":
                    self._require_admin()
                    self._drain_optional_body()
                    self._send_json(200, app.store.sweep_expired())
                    return

                if parsed.path == "/v1/admin/migrate/export":
                    self._require_admin()
                    self._drain_optional_body()
                    self._send_json(200, app.store.export_snapshot())
                    return

                if parsed.path == "/v1/admin/migrate/import":
                    self._require_admin()
                    snapshot = self._read_json()
                    self._send_json(200, app.store.import_snapshot(snapshot))
                    return

                self._send_json(404, {"error": "Not found"})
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
