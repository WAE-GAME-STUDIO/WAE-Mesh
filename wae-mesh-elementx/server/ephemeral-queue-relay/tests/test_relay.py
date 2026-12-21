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
from relay.security import (
    ED25519_SPKI_PREFIX,
    canonical_ack_string_v2,
    canonical_device_binding_v2,
    canonical_revocation_v2,
    solve_pow,
)
from relay.server import create_server


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Ed25519KeyPair:
    """Real OpenSSL 3.x Ed25519 keypair helper for end-to-end tests."""

    def __init__(self, tmpdir: str, name: str) -> None:
        self.priv_path = os.path.join(tmpdir, f"{name}.pem")
        pub_der = os.path.join(tmpdir, f"{name}.pub.der")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.priv_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "pkey", "-in", self.priv_path, "-pubout", "-outform", "DER", "-out", pub_der], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        der = Path(pub_der).read_bytes()
        assert der.startswith(ED25519_SPKI_PREFIX) and len(der) == 44
        self.raw_pub = der[len(ED25519_SPKI_PREFIX):]
        self.pub_b64 = b64(self.raw_pub)

    def sign(self, msg: bytes) -> str:
        with tempfile.TemporaryDirectory() as td:
            mp = os.path.join(td, "m.bin")
            sp = os.path.join(td, "s.bin")
            Path(mp).write_bytes(msg)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.priv_path, "-rawin", "-in", mp, "-out", sp], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return b64(Path(sp).read_bytes())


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

    def request_with_headers(self, method: str, path: str, body: dict | None = None, token: str | None = None, extra_headers: dict | None = None):
        headers = dict(extra_headers or {})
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

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = None, extra_headers: dict | None = None):
        code, payload, _ = self.request_with_headers(method, path, body=body, token=token, extra_headers=extra_headers)
        return code, payload


class EphemeralRelaySecurityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "primary.sqlite3")
        self.admin_token = "admin-secret-token-for-tests-123456"
        self.replica_secret = "replica-hmac-secret-for-tests-12345"
        self.alice_root = Ed25519KeyPair(self.tmpdir.name, "alice_root")
        self.alice_ack = Ed25519KeyPair(self.tmpdir.name, "alice_ack")
        self.alice_x = b64(secrets.token_bytes(32))
        self.alice_tok = "alice-device-token-secret-12345678"
        self.alice_rec = "alice-recovery-code-secret-1234567"

        self.bob_root = Ed25519KeyPair(self.tmpdir.name, "bob_root")
        self.bob_phone_ack = Ed25519KeyPair(self.tmpdir.name, "bob_phone_ack")
        self.bob_phone_x = b64(secrets.token_bytes(32))
        self.bob_phone_tok = "bob-phone-token-secret-1234567890"
        self.bob_laptop_ack = Ed25519KeyPair(self.tmpdir.name, "bob_laptop_ack")
        self.bob_laptop_x = b64(secrets.token_bytes(32))
        self.bob_laptop_tok = "bob-laptop-token-secret-123456789"
        self.bob_rec = "bob-recovery-code-secret-123456789"

        self.eve_root = Ed25519KeyPair(self.tmpdir.name, "eve_root")
        self.relay = self._start_relay(self.db_path, pow_difficulty_bits=0)

    def tearDown(self) -> None:
        self.relay.stop()
        self.tmpdir.cleanup()

    def _start_relay(self, db_path: str, ssl_context: ssl.SSLContext | None = None, **overrides) -> RunningRelay:
        cfg = RelayConfig(host="127.0.0.1", port=0, db_path=db_path, admin_token=self.admin_token, sweep_interval_seconds=0, **overrides)
        return RunningRelay(cfg, ssl_context=ssl_context)

    def _rec_commit(self, user: str, code: str) -> str:
        return sha256_hex(f"WAE_RECOVERY_V1|{user}|{code}".encode("utf-8"))

    def _register_users(self, relay: RunningRelay | None = None) -> None:
        r = relay or self.relay
        # Register alice
        a_sig = self.alice_root.sign(canonical_device_binding_v2(username="alice", device_id="alice-phone", x25519_pubkey_b64=self.alice_x, ed25519_ack_pubkey_b64=self.alice_ack.pub_b64))
        c, b = r.request("POST", "/v1/identities/register", {
            "username": "alice", "identity_ed25519_pubkey_b64": self.alice_root.pub_b64,
            "recovery_commitment_sha256": self._rec_commit("alice", self.alice_rec),
            "device_id": "alice-phone", "auth_token": self.alice_tok,
            "x25519_pubkey_b64": self.alice_x, "ed25519_ack_pubkey_b64": self.alice_ack.pub_b64,
            "device_key_signature_b64": a_sig,
        })
        self.assertEqual(c, 201, b)
        # Register bob + bob-laptop
        bp_sig = self.bob_root.sign(canonical_device_binding_v2(username="bob", device_id="bob-phone", x25519_pubkey_b64=self.bob_phone_x, ed25519_ack_pubkey_b64=self.bob_phone_ack.pub_b64))
        c, b = r.request("POST", "/v1/identities/register", {
            "username": "bob", "identity_ed25519_pubkey_b64": self.bob_root.pub_b64,
            "recovery_commitment_sha256": self._rec_commit("bob", self.bob_rec),
            "device_id": "bob-phone", "auth_token": self.bob_phone_tok,
            "x25519_pubkey_b64": self.bob_phone_x, "ed25519_ack_pubkey_b64": self.bob_phone_ack.pub_b64,
            "device_key_signature_b64": bp_sig,
        })
        self.assertEqual(c, 201, b)
        bl_sig = self.bob_root.sign(canonical_device_binding_v2(username="bob", device_id="bob-laptop", x25519_pubkey_b64=self.bob_laptop_x, ed25519_ack_pubkey_b64=self.bob_laptop_ack.pub_b64))
        c, b = r.request("POST", "/v1/devices/register", {
            "username": "bob", "device_id": "bob-laptop", "auth_token": self.bob_laptop_tok,
            "x25519_pubkey_b64": self.bob_laptop_x, "ed25519_ack_pubkey_b64": self.bob_laptop_ack.pub_b64,
            "device_key_signature_b64": bl_sig,
        })
        self.assertEqual(c, 201, b)

    def _signed_ack(self, mid: str, user: str, dev: str, sha: str, kp: Ed25519KeyPair, ts: int | None = None, nonce: str | None = None) -> dict:
        t = ts if ts is not None else int(time.time() * 1000)
        n = nonce if nonce is not None else secrets.token_hex(16)
        sig = kp.sign(canonical_ack_string_v2(message_id=mid, recipient_username=user, recipient_device_id=dev, ciphertext_sha256=sha, timestamp_ms=t, nonce=n))
        return {"message_id": mid, "recipient_username": user, "recipient_device_id": dev, "ciphertext_sha256": sha, "ack_signature_b64": sig, "ack_timestamp_ms": t, "ack_nonce": n}

    def test_01_permanent_username_and_rogue_device_rejection(self) -> None:
        self.assertEqual(self.relay.request("GET", "/v1/identities/check?username=alice")[1]["available"], True)
        self.assertEqual(self.relay.request("GET", "/v1/identities/check?username=Alice")[1]["valid"], False)
        self.assertEqual(self.relay.request("GET", "/v1/identities/check?username=admin")[1]["valid"], False)
        self.assertEqual(self.relay.request("GET", "/v1/identities/check?username=a..b")[1]["valid"], False)
        self._register_users()
        self.assertEqual(self.relay.request("GET", "/v1/identities/check?username=alice")[1]["available"], False)
        # Re-claiming alice with Eve's key fails with 409
        eve_x = b64(secrets.token_bytes(32))
        eve_sig = self.eve_root.sign(canonical_device_binding_v2(username="alice", device_id="eve-1", x25519_pubkey_b64=eve_x, ed25519_ack_pubkey_b64=self.eve_root.pub_b64))
        c, _ = self.relay.request("POST", "/v1/identities/register", {
            "username": "alice", "identity_ed25519_pubkey_b64": self.eve_root.pub_b64,
            "recovery_commitment_sha256": self._rec_commit("alice", "other-recovery-12345"),
            "device_id": "eve-1", "auth_token": "eve-token-secret-12345678",
            "x25519_pubkey_b64": eve_x, "ed25519_ack_pubkey_b64": self.eve_root.pub_b64,
            "device_key_signature_b64": eve_sig,
        })
        self.assertEqual(c, 409)
        # Registering a rogue device under bob signed by Eve's key fails with 401
        bad_sig = self.eve_root.sign(canonical_device_binding_v2(username="bob", device_id="rogue", x25519_pubkey_b64=eve_x, ed25519_ack_pubkey_b64=self.eve_root.pub_b64))
        c2, _ = self.relay.request("POST", "/v1/devices/register", {
            "username": "bob", "device_id": "rogue", "auth_token": "rogue-token-secret-123456",
            "x25519_pubkey_b64": eve_x, "ed25519_ack_pubkey_b64": self.eve_root.pub_b64,
            "device_key_signature_b64": bad_sig,
        })
        self.assertEqual(c2, 401)
        # Public key bundle returns root key & active devices (zero secrets!)
        c3, bundle = self.relay.request("GET", "/v1/keys/bob")
        self.assertEqual(c3, 200)
        self.assertEqual(len(bundle["devices"]), 2)
        self.assertNotIn("token_hash", json.dumps(bundle))
        self.assertNotIn("ack_key", json.dumps(bundle))

    def test_02_ed25519_ack_lifecycle_replay_and_plaintext_rejection(self) -> None:
        self._register_users()
        ct = b"opaque-e2ee-ciphertext"
        eph = b64(secrets.token_bytes(32))
        sha = sha256_hex(ct)
        # Plaintext rejected
        self.assertEqual(self.relay.request("POST", "/v1/messages", {"message_id": "pt", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"n"), "eph_pubkey_b64": eph, "text": "leak"}, token=self.alice_tok)[0], 400)
        # Missing eph_pubkey rejected
        self.assertEqual(self.relay.request("POST", "/v1/messages", {"message_id": "noeph", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"n")}, token=self.alice_tok)[0], 400)
        # Valid enqueue + idempotent duplicate
        msg = {"message_id": "m1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"12byte_nonce"), "eph_pubkey_b64": eph}
        self.assertEqual(self.relay.request("POST", "/v1/messages", msg, token=self.alice_tok)[1]["results"][0]["status"], "queued")
        self.assertEqual(self.relay.request("POST", "/v1/messages", msg, token=self.alice_tok)[1]["results"][0]["status"], "duplicate")
        # Fetch without ACK increments attempts & retains
        self.assertEqual(self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone&lease_seconds=0", token=self.bob_phone_tok)[1]["count"], 1)
        self.assertEqual(self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone&lease_seconds=0", token=self.bob_phone_tok)[1]["messages"][0]["delivery_attempts"], 2)
        # Forged/wrong-key/stale/hash-mismatch ACKs rejected -> message retained!
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", {"message_id": "m1", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_sha256": sha}, token=self.bob_phone_tok)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("m1", "bob", "bob-phone", sha, self.eve_root), token=self.bob_phone_tok)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("m1", "bob", "bob-phone", sha, self.bob_phone_ack, ts=int(time.time()*1000)-600_000), token=self.bob_phone_tok)[0], 401)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("m1", "bob", "bob-phone", "0"*64, self.bob_phone_ack), token=self.bob_phone_tok)[0], 409)
        self.assertEqual(self.relay.request("GET", "/v1/health")[1]["pending_messages"], 1)
        # Valid Ed25519 ACK deletes & replay rejected & tombstone blocks resurrection
        valid_ack = self._signed_ack("m1", "bob", "bob-phone", sha, self.bob_phone_ack)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", valid_ack, token=self.bob_phone_tok)[0], 200)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", valid_ack, token=self.bob_phone_tok)[0], 409)
        self.assertEqual(self.relay.request("POST", "/v1/messages", msg, token=self.alice_tok)[1]["results"][0]["status"], "already_delivered")
        # DB has zero rows & zero ack_key column
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM queued_messages").fetchone()[0], 0)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
        self.assertNotIn("ack_key", cols)
        conn.close()

    def test_03_multi_device_ttl_and_restart(self) -> None:
        self._register_users()
        ct = b"multi-dev"
        eph = b64(secrets.token_bytes(32))
        self.relay.request("POST", "/v1/messages", {"message_id": "md1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_ids": ["bob-phone", "bob-laptop"], "ciphertext_b64": b64(ct), "nonce_b64": b64(b"nn"), "eph_pubkey_b64": eph}, token=self.alice_tok)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("md1", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack), token=self.bob_phone_tok)[0], 200)
        self.relay.stop()
        self.relay = self._start_relay(self.db_path, pow_difficulty_bits=0)
        self.assertEqual(self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-laptop&lease_seconds=0", token=self.bob_laptop_tok)[1]["count"], 1)
        self.assertEqual(self.relay.request("POST", "/v1/messages/ack", self._signed_ack("md1", "bob", "bob-laptop", sha256_hex(ct), self.bob_laptop_ack), token=self.bob_laptop_tok)[0], 200)
        self.relay.request("POST", "/v1/messages", {"message_id": "exp", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(b"x"), "nonce_b64": b64(b"n"), "eph_pubkey_b64": eph, "ttl_seconds": 1}, token=self.alice_tok)
        time.sleep(1.15)
        self.assertEqual(self.relay.request("POST", "/v1/admin/sweep", {}, token=self.admin_token)[1]["messages_purged"], 1)

    def test_04_device_revocation_purges_queue_and_blocks_access(self) -> None:
        self._register_users()
        ct = b"secret-for-stolen-phone"
        eph = b64(secrets.token_bytes(32))
        self.relay.request("POST", "/v1/messages", {"message_id": "rev1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"nn"), "eph_pubkey_b64": eph}, token=self.alice_tok)
        # Forged revocation by Eve fails
        ts = int(time.time() * 1000)
        nc = secrets.token_hex(16)
        bad_rev = self.eve_root.sign(canonical_revocation_v2(username="bob", device_id="bob-phone", reason="stolen", timestamp_ms=ts, nonce=nc))
        self.assertEqual(self.relay.request("POST", "/v1/devices/revoke", {"username": "bob", "device_id": "bob-phone", "reason": "stolen", "timestamp_ms": ts, "nonce": nc, "signature_b64": bad_rev})[0], 401)
        # Valid root-signed revocation succeeds and purges queued messages
        ok_rev = self.bob_root.sign(canonical_revocation_v2(username="bob", device_id="bob-phone", reason="stolen", timestamp_ms=ts, nonce=nc))
        c, res = self.relay.request("POST", "/v1/devices/revoke", {"username": "bob", "device_id": "bob-phone", "reason": "stolen", "timestamp_ms": ts, "nonce": nc, "signature_b64": ok_rev})
        self.assertEqual((c, res["revoked"], res["queued_messages_purged"]), (200, True, 1))
        # Replay fails
        self.assertEqual(self.relay.request("POST", "/v1/devices/revoke", {"username": "bob", "device_id": "bob-phone", "reason": "stolen", "timestamp_ms": ts, "nonce": nc, "signature_b64": ok_rev})[0], 409)
        # Revoked device cannot fetch, cannot be enqueued to, and disappears from key bundle
        self.assertEqual(self.relay.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone", token=self.bob_phone_tok)[0], 403)
        self.assertEqual(self.relay.request("POST", "/v1/messages", {"message_id": "rev2", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"nn"), "eph_pubkey_b64": eph}, token=self.alice_tok)[0], 403)
        bundle = self.relay.request("GET", "/v1/keys/bob")[1]
        self.assertEqual([d["device_id"] for d in bundle["devices"]], ["bob-laptop"])
        # Cannot re-register revoked device_id
        re_sig = self.bob_root.sign(canonical_device_binding_v2(username="bob", device_id="bob-phone", x25519_pubkey_b64=self.bob_phone_x, ed25519_ack_pubkey_b64=self.bob_phone_ack.pub_b64))
        self.assertEqual(self.relay.request("POST", "/v1/devices/register", {"username": "bob", "device_id": "bob-phone", "auth_token": self.bob_phone_tok, "x25519_pubkey_b64": self.bob_phone_x, "ed25519_ack_pubkey_b64": self.bob_phone_ack.pub_b64, "device_key_signature_b64": re_sig})[0], 403)

    def test_05_single_use_recovery_code_rotation(self) -> None:
        self._register_users()
        new_ack = Ed25519KeyPair(self.tmpdir.name, "bob_rec_ack")
        new_x = b64(secrets.token_bytes(32))
        new_rec = "bob-recovery-code-rotated-98765432"
        # Wrong recovery code fails
        self.assertEqual(self.relay.request("POST", "/v1/identities/recover", {
            "username": "bob", "recovery_commitment_sha256": self._rec_commit("bob", "wrong-code"),
            "new_recovery_commitment_sha256": self._rec_commit("bob", new_rec),
            "new_device_id": "bob-rescued", "new_auth_token": "bob-rescued-token-123456",
            "new_x25519_pubkey_b64": new_x, "new_ed25519_ack_pubkey_b64": new_ack.pub_b64,
        })[0], 401)
        # Valid recovery revokes old laptop, rotates code, marks peer_reverification_required=True
        c, res = self.relay.request("POST", "/v1/identities/recover", {
            "username": "bob", "recovery_commitment_sha256": self._rec_commit("bob", self.bob_rec),
            "new_recovery_commitment_sha256": self._rec_commit("bob", new_rec),
            "new_device_id": "bob-rescued", "new_auth_token": "bob-rescued-token-123456",
            "new_x25519_pubkey_b64": new_x, "new_ed25519_ack_pubkey_b64": new_ack.pub_b64,
            "revoke_device_ids": ["bob-laptop"],
        })
        self.assertEqual((c, res["recovery_code_rotated"], res["peer_reverification_required"], res["revoked_devices"]), (200, True, True, 1))
        # Reusing old recovery code immediately fails
        self.assertEqual(self.relay.request("POST", "/v1/identities/recover", {
            "username": "bob", "recovery_commitment_sha256": self._rec_commit("bob", self.bob_rec),
            "new_recovery_commitment_sha256": self._rec_commit("bob", "third-code-1234567890"),
            "new_device_id": "bob-rescued-2", "new_auth_token": "bob-rescued-token-234567",
            "new_x25519_pubkey_b64": new_x, "new_ed25519_ack_pubkey_b64": new_ack.pub_b64,
        })[0], 401)

    def test_06_authenticated_replication_blocks_spoofed_header_and_fails_over(self) -> None:
        # Reject insecure http replica URLs by default
        with self.assertRaises(ValueError):
            self._start_relay(os.path.join(self.tmpdir.name, "bad.sqlite3"), replica_urls=("http://127.0.0.1:9999",), replica_secret=self.replica_secret)
        db_rep = os.path.join(self.tmpdir.name, "rep.sqlite3")
        db_pri = os.path.join(self.tmpdir.name, "pri.sqlite3")
        replica = self._start_relay(db_rep, replica_secret=self.replica_secret, pow_difficulty_bits=8)
        primary = self._start_relay(db_pri, replica_urls=(replica.base_url,), replica_secret=self.replica_secret, allow_insecure_replica_http=True, pow_difficulty_bits=0)
        try:
            # Spoofed X-WAE-Replica header WITHOUT valid HMAC signature MUST NOT bypass PoW!
            sp_sig = self.eve_root.sign(canonical_device_binding_v2(username="spoof", device_id="s1", x25519_pubkey_b64=b64(secrets.token_bytes(32)), ed25519_ack_pubkey_b64=self.eve_root.pub_b64))
            c_spoof, _ = replica.request("POST", "/v1/identities/register", {
                "username": "spoof", "identity_ed25519_pubkey_b64": self.eve_root.pub_b64,
                "recovery_commitment_sha256": self._rec_commit("spoof", "spoof-rec-12345678"),
                "device_id": "s1", "auth_token": "spoof-token-secret-123456",
                "x25519_pubkey_b64": b64(secrets.token_bytes(32)), "ed25519_ack_pubkey_b64": self.eve_root.pub_b64,
                "device_key_signature_b64": sp_sig,
            }, extra_headers={"X-WAE-Replica": "1"})
            self.assertEqual(c_spoof, 403)
            # Legitimate registration & message replicate with authenticated HMAC signatures
            self._register_users(primary)
            ct = b"failover-e2ee"
            eph = b64(secrets.token_bytes(32))
            enq = primary.request("POST", "/v1/messages", {"message_id": "r1", "sender_username": "alice", "sender_device_id": "alice-phone", "recipient_username": "bob", "recipient_device_id": "bob-phone", "ciphertext_b64": b64(ct), "nonce_b64": b64(b"n"), "eph_pubkey_b64": eph}, token=self.alice_tok)[1]
            self.assertEqual(enq["replica_acks"], 1)
            snap = primary.request("POST", "/v1/admin/migrate/export", {}, token=self.admin_token)[1]
            self.assertEqual(snap["payload"]["version"], 3)
            primary.stop()
            self.assertEqual(replica.request("GET", "/v1/messages?recipient=bob&device_id=bob-phone", token=self.bob_phone_tok)[1]["count"], 1)
            self.assertEqual(replica.request("POST", "/v1/messages/ack", self._signed_ack("r1", "bob", "bob-phone", sha256_hex(ct), self.bob_phone_ack), token=self.bob_phone_tok)[0], 200)
        finally:
            try: primary.stop()
            except Exception: pass
            replica.stop()

    def test_07_tls_pow_ratelimit_and_permissions(self) -> None:
        self._register_users()
        self.assertEqual(stat.S_IMODE(os.stat(self.db_path).st_mode), 0o600)
        cert = os.path.join(self.tmpdir.name, "c.pem")
        key = os.path.join(self.tmpdir.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        r = self._start_relay(os.path.join(self.tmpdir.name, "tls.sqlite3"), ssl_context=ssl.create_default_context(cafile=cert), tls_cert_path=cert, tls_key_path=key, pow_difficulty_bits=8, register_rate_limit_per_min=2)
        try:
            code, h, hdrs = r.request_with_headers("GET", "/v1/health")
            self.assertEqual((code, h["tls_enabled"], h["ack_signature_scheme"], hdrs.get("x-content-type-options")), (200, True, "ed25519", "nosniff"))
            ch = r.request("GET", "/v1/auth/challenge")[1]
            nonce = solve_pow(ch["challenge"], 8)
            carol_root = Ed25519KeyPair(self.tmpdir.name, "carol_root")
            carol_x = b64(secrets.token_bytes(32))
            carol_sig = carol_root.sign(canonical_device_binding_v2(username="carol", device_id="c1", x25519_pubkey_b64=carol_x, ed25519_ack_pubkey_b64=carol_root.pub_b64))
            self.assertEqual(r.request("POST", "/v1/identities/register", {
                "username": "carol", "identity_ed25519_pubkey_b64": carol_root.pub_b64,
                "recovery_commitment_sha256": self._rec_commit("carol", "carol-rec-12345678"),
                "device_id": "c1", "auth_token": "tok-secret-12345678",
                "x25519_pubkey_b64": carol_x, "ed25519_ack_pubkey_b64": carol_root.pub_b64,
                "device_key_signature_b64": carol_sig,
                "pow_challenge": ch["challenge"], "pow_nonce": nonce,
            })[0], 201)
            # Replayed PoW rejected
            self.assertEqual(r.request("POST", "/v1/identities/register", {
                "username": "dave", "identity_ed25519_pubkey_b64": carol_root.pub_b64,
                "recovery_commitment_sha256": self._rec_commit("dave", "dave-rec-12345678"),
                "device_id": "d1", "auth_token": "tok-secret-12345679",
                "x25519_pubkey_b64": carol_x, "ed25519_ack_pubkey_b64": carol_root.pub_b64,
                "device_key_signature_b64": carol_sig,
                "pow_challenge": ch["challenge"], "pow_nonce": nonce,
            })[0], 403)
            # Rate limit returns 429 + Retry-After
            c429, _, h429 = r.request_with_headers("POST", "/v1/identities/register", {"username": "ellen"})
            self.assertEqual(c429, 429)
            self.assertTrue(int(h429.get("retry-after", "0")) >= 1)
        finally:
            r.stop()


if __name__ == "__main__":
    unittest.main()
