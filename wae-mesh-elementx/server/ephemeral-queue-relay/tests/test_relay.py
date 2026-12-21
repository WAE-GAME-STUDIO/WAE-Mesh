# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from relay.config import RelayConfig
from relay.security import sign_ack_hmac, solve_pow
from relay.server import create_server


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RunningRelay:
    def __init__(self, config: RelayConfig, ssl_context: ssl.SSLContext | None = None) -> None:
        self.config = config
        self.server, self.app = create_server(config)
        host, port = self.server.server_address
        scheme = "https" if (config.tls_cert_path and config.tls_key_path) else "http"
        self.base_url = f"{scheme}://{host}:{port}"
        self.ssl_context = ssl_context
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self.thread.join(timeout=3.0)

    def request_with_headers(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5.0, context=self.ssl_context) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8")), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8")), {k.lower(): v for k, v in exc.headers.items()}

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        code, payload, _ = self.request_with_headers(method, path, body=body, token=token)
        return code, payload


class EphemeralRelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "primary.sqlite3")
        self.admin_token = "admin-secret-token-for-tests-123456"
        self.alice_token = "alice-device-token-secret-12345678"
        self.alice_ack_key = "alice-ack-signing-key-secret-123456"
        self.bob_phone_token = "bob-phone-token-secret-1234567890"
        self.bob_phone_ack_key = "bob-phone-ack-signing-key-12345678"
        self.bob_laptop_token = "bob-laptop-token-secret-123456789"
        self.bob_laptop_ack_key = "bob-laptop-ack-signing-key-1234567"
        self.relay = self._start_relay(self.db_path)

    def tearDown(self) -> None:
        self.relay.stop()
        self.tmpdir.cleanup()

    def _start_relay(self, db_path: str, ssl_context: ssl.SSLContext | None = None, **overrides) -> RunningRelay:
        cfg = RelayConfig(host="127.0.0.1", port=0, db_path=db_path, admin_token=self.admin_token, sweep_interval_seconds=0, **overrides)
        return RunningRelay(cfg, ssl_context=ssl_context)

    def _register_default_devices(self, relay: RunningRelay | None = None) -> None:
        r = relay or self.relay
        for u, d, t, ak in [
            ("alice", "alice-phone", self.alice_token, self.alice_ack_key),
            ("bob", "bob-phone", self.bob_phone_token, self.bob_phone_ack_key),
            ("bob", "bob-laptop", self.bob_laptop_token, self.bob_laptop_ack_key),
        ]:
            code, body = r.request("POST", "/v1/devices/register", {"username": u, "device_id": d, "auth_token": t, "ack_key": ak})
            self.assertIn(code, (200, 201), body)

    def _signed_ack(self, mid: str, user: str, dev: str, sha: str, key: str, ts: int | None = None, nonce: str | None = None) -> dict:
        t = ts if ts is not None else int(time.time() * 1000)
        n = nonce if nonce is not None else secrets.token_hex(16)
        sig = sign_ack_hmac(key, message_id=mid, recipient_username=user, recipient_device_id=dev, ciphertext_sha256=sha, timestamp_ms=t, nonce=n)
        return {"message_id": mid, "recipient_username": user, "recipient_device_id": dev, "ciphertext_sha256": sha, "ack_signature_b64": sig, "ack_timestamp_ms": t, "ack_nonce": n}

    def test_01_full_lifecycle_and_zero_history(self) -> None:
        self._register_default_devices()
        ct = b"opaque-e2ee-ciphertext"
        code, enq = self.relay.request("POST", "/v1/messages", {"message_id": "m1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"12byte_nonce")}, token=self.alice_token)
        self.assertEqual(code, 202, enq)
        code, f1 = self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone&lease_seconds=0", token=self.bob_phone_token)
        self.assertEqual((code, f1["count"]), (200, 1))
        code, f2 = self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone&lease_seconds=0", token=self.bob_phone_token)
        self.assertEqual((code, f2["messages"][0]["delivery_attempts"]), (200, 2))
        code, ack = self.relay.request("POST", "/v1/messages/ack", self._signed_ack("m1", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack_key), token=self.bob_phone_token)
        self.assertEqual((code, ack["deleted"]), (200, True))
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM queued_messages").fetchone()[0], 0)
        conn.close()

    def test_02_idempotent_enqueue_and_anti_resurrection(self) -> None:
        self._register_default_devices()
        ct = b"retry-ct"
        body = {"message_id": "idem", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"n1")}
        self.assertEqual(self.relay.request("POST", "/v1/messages", body, token=self.alice_token)[1]["results"][0]["status"], "queued")
        self.assertEqual(self.relay.request("POST", "/v1/messages", body, token=self.alice_token)[1]["results"][0]["status"], "duplicate")
        self.assertEqual(self.relay.request("POST", "/v1/messages", dict(body, ciphertext_b64=b64(b"other")), token=self.alice_token)[0], 409)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("idem", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack_key), token=self.bob_phone_token)[0], 200)
        self.assertEqual(self.relay.request("POST", "/v1/messages", body, token=self.alice_token)[1]["results"][0]["status"], "already_delivered")

    def test_03_plaintext_fields_rejected(self) -> None:
        self._register_default_devices()
        for f in ("body", "text", "message", "plaintext", "content"):
            c, _ = self.relay.request("POST", "/v1/messages", {"message_id": f"pt-{f}", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(b"ct"), "nonce_b64": b64(b"nn"), f: "nope"}, token=self.alice_token)
            self.assertEqual(c, 400)

    def test_04_signed_ack_missing_invalid_stale_and_replay(self) -> None:
        self._register_default_devices()
        ct = b"protect"
        sha = sha256_hex(ct)
        self.relay.request("POST", "/v1/messages", {"message_id": "sig", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"nn")}, token=self.alice_token)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", {"message_id": "sig", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_sha256": sha}, token=self.bob_phone_token)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("sig", "bob", "bob-phone", sha, "wrong-key-1234567890"), token=self.bob_phone_token)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("sig", "bob", "bob-phone", sha, self.bob_phone_ack_key, ts=int(time.time()*1000)-600_000), token=self.bob_phone_token)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("sig", "bob", "bob-phone", "0"*64, self.bob_phone_ack_key), token=self.bob_phone_token)[0], 409)
        self.assertEqual(self.relay.request("GET", "/v1/health")[1]["pending_messages"], 1)
        valid = self._signed_ack("sig", "bob", "bob-phone", sha, self.bob_phone_ack_key)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", valid, token=self.bob_phone_token)[0], 200)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", valid, token=self.bob_phone_token)[0], 409)

    def test_05_multi_device_and_ttl_and_restart(self) -> None:
        self._register_default_devices()
        ct = b"md-ct"
        self.relay.request("POST", "/v1/messages", {"message_id": "md1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_ids": ["bob-phone", "bob-laptop"], "ciphertext_b64": b64(ct), "nonce_b64": b64(b"nn")}, token=self.alice_token)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("md1", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack_key), token=self.bob_phone_token)[0], 200)
        # Restart durability: laptop copy survives restart
        self.relay.stop()
        self.relay = self._start_relay(self.db_path)
        self.assertEqual(self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-laptop&lease_seconds=0", token=self.bob_laptop_token)[1]["count"], 1)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("md1", "bob", "bob-laptop", sha256_hex(ct), self.bob_laptop_ack_key), token=self.bob_laptop_token)[0], 200)
        # TTL sweep
        self.relay.request("POST", "/v1/messages", {"message_id": "exp", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(b"x"), "nonce_b64": b64(b"n"), "ttl_seconds": 1}, token=self.alice_token)
        time.sleep(1.15)
        self.assertEqual(self.relay.request("POST", "/v1/admin/sweep", {}, token=self.admin_token)[1]["messages_purged"], 1)

    def test_06_migration_and_replica_failover(self) -> None:
        db_rep = os.path.join(self.tmpdir.name, "rep.sqlite3")
        db_pri = os.path.join(self.tmpdir.name, "pri.sqlite3")
        replica = self._start_relay(db_rep)
        primary = self._start_relay(db_pri, replica_urls=(replica.base_url,))
        try:
            self._register_default_devices(primary)
            ct = b"failover"
            enq = primary.request("POST", "/v1/messages", {"message_id": "r1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"n")}, token=self.alice_token)[1]
            self.assertEqual(enq["replica_acks"], 1)
            snap = primary.request("POST", "/v1/admin/migrate/export", {}, token=self.admin_token)[1]
            self.assertEqual(snap["payload"]["version"], 2)
            primary.stop()
            f = replica.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone", token=self.bob_phone_token)[1]
            self.assertEqual(f["count"], 1)
            self.assertEqual(replica.request("POST", "/v1/messages/ack", self._signed_ack("r1", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack_key), token=self.bob_phone_token)[0], 200)
        finally:
            try: primary.stop()
            except Exception: pass
            replica.stop()

    def test_07_tls_pow_ratelimit_and_permissions(self) -> None:
        self._register_default_devices()
        self.assertEqual(stat.S_IMODE(os.stat(self.db_path).st_mode), 0o600)
        cert = os.path.join(self.tmpdir.name, "c.pem")
        key = os.path.join(self.tmpdir.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        r = self._start_relay(os.path.join(self.tmpdir.name, "tls.sqlite3"), ssl_context=ssl.create_default_context(cafile=cert), tls_cert_path=cert, tls_key_path=key, pow_difficulty_bits=8, register_rate_limit_per_min=2)
        try:
            code, h, hdrs = r.request_with_headers("GET", "/v1/health")
            self.assertEqual((code, h["tls_enabled"], hdrs.get("x-content-type-options")), (200, True, "nosniff"))
            ch = r.request("GET", "/v1/auth/challenge")[1]
            nonce = solve_pow(ch["challenge"], 8)
            self.assertEqual(r.request("POST", "/v1/devices/register", {"username": "c", "device_id": "c1", "auth_token": "tok-secret-12345678", "ack_key": "ack-secret-12345678", "pow_challenge": ch["challenge"], "pow_nonce": nonce})[0], 201)
            self.assertEqual(r.request("POST", "/v1/devices/register", {"username": "d", "device_id": "d1", "auth_token": "tok-secret-12345679", "ack_key": "ack-secret-12345679", "pow_challenge": ch["challenge"], "pow_nonce": nonce})[0], 403)
            c429, _, h429 = r.request_with_headers("POST", "/v1/devices/register", {"username": "e", "device_id": "e1", "auth_token": "tok-secret-12345670", "ack_key": "ack-secret-12345670"})
            self.assertEqual(c429, 429)
            self.assertTrue(int(h429.get("retry-after", "0")) >= 1)
        finally:
            r.stop()


if __name__ == "__main__":
    unittest.main()
