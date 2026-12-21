# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import os
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from relay.abuse_policy import AbusePolicy
from relay.config import RelayConfig
from relay.security import canonical_device_binding_v2, canonical_revocation_v2
from tests.test_relay import Ed25519KeyPair, RunningRelay, b64, sha256_hex


class TrustAndAbuseEngineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.admin_token = "admin-token-for-abuse-tests-123456"
        self.mod_token = "moderator-token-for-abuse-tests-9876"
        self.enf_admin_token = "enf-admin-token-for-abuse-tests-555"
        self.replica_secret = "replica-hmac-secret-for-abuse-tests"
        self.alice_root = Ed25519KeyPair(self.tmpdir.name, "alice_root")
        self.alice_ack = Ed25519KeyPair(self.tmpdir.name, "alice_ack")
        self.alice_x = b64(secrets.token_bytes(32))
        self.alice_tok = "alice-token-secret-abuse-123456789"
        self.alice_rec = "alice-recovery-secret-abuse-123456"

        self.bob_root = Ed25519KeyPair(self.tmpdir.name, "bob_root")
        self.bob_ack = Ed25519KeyPair(self.tmpdir.name, "bob_ack")
        self.bob_x = b64(secrets.token_bytes(32))
        self.bob_tok = "bob-token-secret-abuse-12345678901"
        self.bob_rec = "bob-recovery-secret-abuse-12345678"

        self.carol_root = Ed25519KeyPair(self.tmpdir.name, "carol_root")
        self.carol_ack = Ed25519KeyPair(self.tmpdir.name, "carol_ack")
        self.carol_x = b64(secrets.token_bytes(32))
        self.carol_tok = "carol-token-secret-abuse-123456789"
        self.carol_rec = "carol-recovery-secret-abuse-123456"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _make_config(self, name: str, *, policy: AbusePolicy | None = None, replica_urls: tuple[str, ...] = ()) -> RelayConfig:
        return RelayConfig(
            host="127.0.0.1",
            port=0,
            db_path=os.path.join(self.tmpdir.name, f"{name}.sqlite3"),
            admin_token=self.admin_token,
            moderator_token=self.mod_token,
            enforcement_admin_token=self.enf_admin_token,
            replica_urls=replica_urls,
            replica_secret=self.replica_secret,
            allow_insecure_replica_http=True,
            pow_difficulty_bits=0,
            sweep_interval_seconds=0,
            rate_limit_requests_per_min=5000,
            register_rate_limit_per_min=1000,
            recovery_rate_limit_per_min=1000,
            abuse_policy=policy or AbusePolicy(base_pow_difficulty_bits=0, moderator_token=self.mod_token, enforcement_admin_token=self.enf_admin_token),
        )

    def _register_user(
        self,
        relay: RunningRelay,
        username: str,
        root: Ed25519KeyPair,
        device_id: str,
        token: str,
        x_pub: str,
        ack_kp: Ed25519KeyPair,
        rec_code: str,
    ) -> None:
        sig = root.sign(canonical_device_binding_v2(
            username=username, device_id=device_id, x25519_pubkey_b64=x_pub, ed25519_ack_pubkey_b64=ack_kp.pub_b64
        ))
        code, payload = relay.request(
            "POST",
            "/v1/identities/register",
            {
                "username": username,
                "identity_ed25519_pubkey_b64": root.pub_b64,
                "recovery_commitment_sha256": sha256_hex(rec_code.encode("utf-8")),
                "device_id": device_id,
                "auth_token": token,
                "x25519_pubkey_b64": x_pub,
                "ed25519_ack_pubkey_b64": ack_kp.pub_b64,
                "device_key_signature_b64": sig,
            },
        )
        self.assertEqual(code, 201, f"register {username} failed: {payload}")

    def _register_extra_device(
        self,
        relay: RunningRelay,
        username: str,
        root: Ed25519KeyPair,
        device_id: str,
        token: str,
    ) -> tuple[int, dict]:
        ack_kp = Ed25519KeyPair(self.tmpdir.name, f"{username}_{device_id}_ack")
        x_pub = b64(secrets.token_bytes(32))
        sig = root.sign(canonical_device_binding_v2(
            username=username, device_id=device_id, x25519_pubkey_b64=x_pub, ed25519_ack_pubkey_b64=ack_kp.pub_b64
        ))
        return relay.request(
            "POST",
            "/v1/devices/register",
            {
                "username": username,
                "device_id": device_id,
                "auth_token": token,
                "x25519_pubkey_b64": x_pub,
                "ed25519_ack_pubkey_b64": ack_kp.pub_b64,
                "device_key_signature_b64": sig,
            },
        )

    def _send_cipher_msg(
        self,
        relay: RunningRelay,
        *,
        sender: str,
        sender_dev: str,
        sender_tok: str,
        recipient: str,
        recipient_dev: str,
        message_id: str,
        cipher_bytes: bytes | None = None,
    ):
        raw = cipher_bytes if cipher_bytes is not None else secrets.token_bytes(48)
        return relay.request_with_headers(
            "POST",
            "/v1/messages",
            {
                "message_id": message_id,
                "sender_username": sender,
                "sender_device_id": sender_dev,
                "recipient_username": recipient,
                "recipient_device_id": recipient_dev,
                "ciphertext_b64": b64(raw),
                "nonce_b64": b64(secrets.token_bytes(12)),
                "eph_pubkey_b64": b64(secrets.token_bytes(32)),
                "ttl_seconds": 3600,
            },
            token=sender_tok,
        )

    def _user_headers(self, username: str, device_id: str, token: str) -> dict[str, str]:
        return {"X-WAE-Username": username, "X-WAE-Device-Id": device_id, "Authorization": f"Bearer {token}"}

    # --- Group A: Adaptive Rate Limiting ---
    def test_A_rate_limiting_burst_cooldown_restart_and_replica_sync(self) -> None:
        policy = AbusePolicy(
            base_pow_difficulty_bits=0,
            msg_burst_limit_10s_new=3,
            msg_limit_new_account_per_min=10,
            msg_limit_per_recipient_per_min=3,
            base_cooldown_seconds=2,
            moderator_token=self.mod_token,
        )
        replica = RunningRelay(self._make_config("a_replica", policy=policy))
        primary_cfg = self._make_config("a_primary", policy=policy, replica_urls=(replica.base_url,))
        primary = RunningRelay(primary_cfg)
        try:
            self._register_user(primary, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(primary, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)

            # Normal traffic accepted
            for i in range(3):
                c, body, _ = self._send_cipher_msg(
                    primary, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                    recipient="bob", recipient_dev="devB1", message_id=f"m-a-{i}",
                )
                self.assertEqual(c, 202, body)

            # Burst throttled with 429 + Retry-After
            c4, b4, h4 = self._send_cipher_msg(
                primary, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                recipient="bob", recipient_dev="devB1", message_id="m-a-burst",
            )
            self.assertEqual(c4, 429, b4)
            self.assertIn("retry-after", h4)
            self.assertGreaterEqual(int(h4["retry-after"]), 1)

            # Cooldown synced to replica (rejects burst immediately on failover!)
            cr, br, _ = self._send_cipher_msg(
                replica, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                recipient="bob", recipient_dev="devB1", message_id="m-a-replica",
            )
            self.assertEqual(cr, 429, br)

            # Restart primary -> cooldown survives!
            primary.stop()
            primary = RunningRelay(primary_cfg)
            c5, b5, _ = self._send_cipher_msg(
                primary, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                recipient="bob", recipient_dev="devB1", message_id="m-a-after-restart",
            )
            self.assertEqual(c5, 429, b5)

            # After cooldown #1 (2s) expires while still inside the 10s burst window, progressive backoff escalates to level 2!
            time.sleep(2.2)
            c6, b6, _ = self._send_cipher_msg(
                primary, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                recipient="bob", recipient_dev="devB1", message_id="m-a-backoff",
            )
            self.assertEqual(c6, 429, b6)
            self.assertEqual(b6["cooldown_level"], 2)
            self.assertGreaterEqual(b6["retry_after_seconds"], 3)

            # Verify clean expiry once both cooldown and sliding window have elapsed (deterministic now_ms check)
            future_ms = int(time.time() * 1000) + 120_000
            dec_recovered = primary.app.abuse.rate_limiter.check_message_submission(
                sender_username="alice",
                sender_device_id="devA1",
                recipient_username="bob",
                raw_ip="127.0.0.1",
                is_new_account=True,
                now_ms=future_ms,
            )
            self.assertTrue(dec_recovered.allowed, dec_recovered)
        finally:
            primary.stop()
            replica.stop()

    # --- Group B: Spam & Flood Detection (metadata-only, retry exempt) ---
    def test_B_spam_detection_repeat_ciphertext_retry_exempt_and_fanout(self) -> None:
        policy = AbusePolicy(
            base_pow_difficulty_bits=0,
            msg_burst_limit_10s_new=30,
            msg_limit_new_account_per_min=60,
            msg_limit_per_device_per_min=60,
            msg_limit_per_recipient_per_min=60,
            repeat_ciphertext_threshold=3,
            fanout_unique_recipients_new=3,
            moderator_token=self.mod_token,
        )
        relay = RunningRelay(self._make_config("b_relay", policy=policy))
        try:
            self._register_user(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(relay, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)
            self._register_user(relay, "carol", self.carol_root, "devC1", self.carol_tok, self.carol_x, self.carol_ack, self.carol_rec)
            dave_r = Ed25519KeyPair(self.tmpdir.name, "dave_r")
            dave_a = Ed25519KeyPair(self.tmpdir.name, "dave_a")
            self._register_user(relay, "dave", dave_r, "devD1", "dave-token-secret-123456789", b64(secrets.token_bytes(32)), dave_a, "dave-rec-secret-123456789")
            erin_r = Ed25519KeyPair(self.tmpdir.name, "erin_r")
            erin_a = Ed25519KeyPair(self.tmpdir.name, "erin_a")
            self._register_user(relay, "erin", erin_r, "devE1", "erin-token-secret-123456789", b64(secrets.token_bytes(32)), erin_a, "erin-rec-secret-123456789")

            # Idempotent retry of same message_id does NOT trigger spam flags
            same_ct = secrets.token_bytes(48)
            for _ in range(5):
                c, b, _ = self._send_cipher_msg(
                    relay, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                    recipient="bob", recipient_dev="devB1", message_id="idem-1", cipher_bytes=same_ct,
                )
                self.assertEqual(c, 202, b)
            _, risk_after_retry = relay.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
            self.assertEqual(risk_after_retry["total_score"], 0.0)

            # Repeated identical ciphertext under NEW message_ids triggers burst signal
            for i in range(3):
                self._send_cipher_msg(
                    relay, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                    recipient="bob", recipient_dev="devB1", message_id=f"dupct-{i}", cipher_bytes=same_ct,
                )
            _, risk_after_repeat = relay.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
            self.assertGreater(risk_after_repeat["contributions"]["burst_score"], 0.0)

            # Fan-out across >3 unique recipients triggers fanout signal
            for uname, dev in (("carol", "devC1"), ("dave", "devD1"), ("erin", "devE1")):
                self._send_cipher_msg(
                    relay, sender="alice", sender_dev="devA1", sender_tok=self.alice_tok,
                    recipient=uname, recipient_dev=dev, message_id=f"fan-{uname}",
                )
            _, risk_after_fanout = relay.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
            self.assertGreater(risk_after_fanout["contributions"]["fanout_score"], 0.0)
        finally:
            relay.stop()

    # --- Group C: Recipient Protection & Account-Level Blocking ---
    def test_C_blocking_non_disclosing_new_device_restart_and_contact_policies(self) -> None:
        replica = RunningRelay(self._make_config("c_replica"))
        primary_cfg = self._make_config("c_primary", replica_urls=(replica.base_url,))
        primary = RunningRelay(primary_cfg)
        try:
            self._register_user(primary, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(primary, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)
            self._register_user(primary, "carol", self.carol_root, "devC1", self.carol_tok, self.carol_x, self.carol_ack, self.carol_rec)

            # Alice blocks Bob
            cb, bb = primary.request("POST", "/v1/safety/blocks", {"blocked_username": "bob"}, extra_headers=self._user_headers("alice", "devA1", self.alice_tok))
            self.assertEqual(cb, 200, bb)

            # Blocked sender receives generic non-disclosing error
            cm, bm, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB1", sender_tok=self.bob_tok,
                recipient="alice", recipient_dev="devA1", message_id="blk-1",
            )
            self.assertEqual(cm, 403)
            self.assertEqual(bm["error"], "Message cannot be delivered")
            self.assertNotIn("block", bm["error"].lower())

            # New device under blocked account Bob remains blocked!
            cd, bd = self._register_extra_device(primary, "bob", self.bob_root, "devB2", "bob-dev2-token-secret-123456")
            self.assertEqual(cd, 201, bd)
            cm2, bm2, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB2", sender_tok="bob-dev2-token-secret-123456",
                recipient="alice", recipient_dev="devA1", message_id="blk-2",
            )
            self.assertEqual(cm2, 403)
            self.assertEqual(bm2["error"], "Message cannot be delivered")

            # Replica enforces block too
            cr, _ = self._send_cipher_msg(
                replica, sender="bob", sender_dev="devB1", sender_tok=self.bob_tok,
                recipient="alice", recipient_dev="devA1", message_id="blk-rep",
            )[:2]
            self.assertEqual(cr, 403)

            # Block survives restart
            primary.stop()
            primary = RunningRelay(primary_cfg)
            cm3, _, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB1", sender_tok=self.bob_tok,
                recipient="alice", recipient_dev="devA1", message_id="blk-after-restart",
            )
            self.assertEqual(cm3, 403)

            # Unblock restores delivery on primary AND replica!
            cu, _ = primary.request("DELETE", "/v1/safety/blocks/bob", extra_headers=self._user_headers("alice", "devA1", self.alice_tok))
            self.assertEqual(cu, 200)
            cm4, _, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB1", sender_tok=self.bob_tok,
                recipient="alice", recipient_dev="devA1", message_id="unblk-1",
            )
            self.assertEqual(cm4, 202)
            cm5, _, _ = self._send_cipher_msg(
                replica, sender="bob", sender_dev="devB1", sender_tok=self.bob_tok,
                recipient="alice", recipient_dev="devA1", message_id="unblk-rep",
            )
            self.assertEqual(cm5, 202)

            # Contact policy: contacts_only rejects Carol identically without leaking policy
            cp, _ = primary.request(
                "PUT", "/v1/safety/policy",
                {"contact_policy": "contacts_only", "allow_unknown_senders": False, "allow_invitations": True},
                extra_headers=self._user_headers("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(cp, 200)
            cm6, bm6, _ = self._send_cipher_msg(
                primary, sender="carol", sender_dev="devC1", sender_tok=self.carol_tok,
                recipient="alice", recipient_dev="devA1", message_id="pol-1",
            )
            self.assertEqual(cm6, 403)
            self.assertEqual(bm6["error"], "Message cannot be delivered")

            # Policy nobody blocks contact requests non-disclosingly
            primary.request(
                "PUT", "/v1/safety/policy",
                {"contact_policy": "nobody", "allow_unknown_senders": False, "allow_invitations": False},
                extra_headers=self._user_headers("alice", "devA1", self.alice_tok),
            )
            ccr, bcr = primary.request(
                "POST", "/v1/safety/contact-requests",
                {"recipient_username": "alice"},
                extra_headers=self._user_headers("carol", "devC1", self.carol_tok),
            )
            self.assertEqual(ccr, 403)
            self.assertEqual(bcr["status"], "unavailable")
        finally:
            primary.stop()
            replica.stop()

    # --- Group D: Sybil & Account-Farming Protection ---
    def test_D_sybil_adaptive_pow_device_quota_shared_wifi_and_recovery_abuse(self) -> None:
        policy = AbusePolicy(
            base_pow_difficulty_bits=8,
            elevated_pow_difficulty_bits=14,
            ip_reg_soft_threshold_per_hour=2,
            register_limit_per_ip_per_hour=10,
            max_active_devices_per_account=2,
            recovery_limit_per_account_per_hour=2,
            rapid_recovery_threshold_24h=2,
            moderator_token=self.mod_token,
        )
        cfg = RelayConfig(
            host="127.0.0.1",
            port=0,
            db_path=os.path.join(self.tmpdir.name, "d_relay.sqlite3"),
            admin_token=self.admin_token,
            moderator_token=self.mod_token,
            pow_difficulty_bits=8,
            sweep_interval_seconds=0,
            rate_limit_requests_per_min=5000,
            register_rate_limit_per_min=1000,
            recovery_rate_limit_per_min=1000,
            abuse_policy=policy,
        )
        relay = RunningRelay(cfg)
        try:
            # Record 2 registrations from the same IP hash -> adaptive PoW escalates, unrelated users NOT banned!
            ip_hash = relay.app.abuse.rate_limiter.hash_ip("127.0.0.1")
            self.assertEqual(relay.app.abuse.behavior.adaptive_pow_difficulty_for_ip(ip_hash), 8)
            relay.app.abuse.behavior.record_event(event_type="identity_registered", username="user1", ip_hash=ip_hash)
            relay.app.abuse.behavior.record_event(event_type="identity_registered", username="user2", ip_hash=ip_hash)
            self.assertEqual(relay.app.abuse.behavior.adaptive_pow_difficulty_for_ip(ip_hash), 14)

            # Shared Wi-Fi check: unrelated existing user alice on same IP is NOT auto-banned (level 0)
            self.assertEqual(relay.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Challenge endpoint advertises the escalated difficulty
            c_ch, ch_body = relay.request("GET", "/v1/auth/challenge")
            self.assertEqual(c_ch, 200)
            self.assertEqual(ch_body["difficulty_bits"], 14)

            # Device quota check (max 2 active devices) using direct store/engine with pow=0 relay
            relay2 = RunningRelay(self._make_config("d_quota", policy=policy))
            try:
                self._register_user(relay2, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
                c2, _ = self._register_extra_device(relay2, "alice", self.alice_root, "devA2", "alice-dev2-token-1234567890")
                self.assertEqual(c2, 201)
                c3, b3 = self._register_extra_device(relay2, "alice", self.alice_root, "devA3", "alice-dev3-token-1234567890")
                self.assertEqual(c3, 429, b3)

                # Rapid recovery rate limiting triggers 429 + sybil signal
                for i in range(2):
                    dec = relay2.app.abuse.check_recovery_limits("alice")
                    self.assertTrue(dec.allowed)
                dec3 = relay2.app.abuse.check_recovery_limits("alice")
                self.assertFalse(dec3.allowed)
                _, risk = relay2.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
                self.assertGreater(risk["contributions"]["suspicious_registration_score"], 0.0)
            finally:
                relay2.stop()
        finally:
            relay.stop()

    # --- Group E: Reputation Score & False-Positive Safeguards ---
    def test_E_reputation_determinism_time_decay_single_report_cap_and_dismissal(self) -> None:
        relay = RunningRelay(self._make_config("e_relay"))
        try:
            rep = relay.app.abuse.reputation
            t0 = 1_700_000_000_000
            # Single report CANNOT restrict or ban
            single = rep.assess(
                username="target",
                behavior_signals=[],
                reports=[{"reporter_username": "bob", "status": "open", "created_at_ms": t0}],
                now_ms=t0,
            )
            self.assertLessEqual(single.total_score, relay.app.abuse.policy.single_report_max_score)
            self.assertLessEqual(single.recommended_level, 1)

            # Even 10 spam reports from ONE reporter count as only 1 reporter
            spam_single = rep.assess(
                username="target",
                behavior_signals=[],
                reports=[{"reporter_username": "bob", "status": "open", "created_at_ms": t0 + i} for i in range(10)],
                now_ms=t0 + 100,
            )
            self.assertEqual(spam_single.total_score, single.total_score)

            # Determinism
            a1 = rep.assess(username="target", behavior_signals=[{"event_type": "signal_burst", "severity": 1.0, "created_at_ms": t0}], reports=[], now_ms=t0)
            a2 = rep.assess(username="target", behavior_signals=[{"event_type": "signal_burst", "severity": 1.0, "created_at_ms": t0}], reports=[], now_ms=t0)
            self.assertEqual(a1.total_score, a2.total_score)

            # Time decay: after 1 half-life (6h), score halves
            half_ms = relay.app.abuse.policy.score_half_life_seconds * 1000
            decayed = rep.assess(username="target", behavior_signals=[{"event_type": "signal_burst", "severity": 1.0, "created_at_ms": t0}], reports=[], now_ms=t0 + half_ms)
            self.assertAlmostEqual(decayed.total_score, a1.total_score / 2.0, places=2)

            # Corroborated distinct reports raise score; dismissing them drops it back to 0.0
            self._register_user(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(relay, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)
            self._register_user(relay, "carol", self.carol_root, "devC1", self.carol_tok, self.carol_x, self.carol_ack, self.carol_rec)
            _, r1 = relay.request("POST", "/v1/safety/reports", {"reported_username": "alice", "category": "spam"}, extra_headers=self._user_headers("bob", "devB1", self.bob_tok))
            _, r2 = relay.request("POST", "/v1/safety/reports", {"reported_username": "alice", "category": "spam"}, extra_headers=self._user_headers("carol", "devC1", self.carol_tok))
            _, risk_corr = relay.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
            self.assertGreater(risk_corr["contributions"]["corroborated_report_score"], 20.0)
            relay.request("POST", f"/v1/mod/reports/{r1['report_id']}/resolve", {"status": "resolved_dismissed", "resolution_note": "false positive"}, token=self.mod_token)
            relay.request("POST", f"/v1/mod/reports/{r2['report_id']}/resolve", {"status": "resolved_dismissed", "resolution_note": "false positive"}, token=self.mod_token)
            _, risk_clean = relay.request("GET", "/v1/mod/risk/alice", token=self.mod_token)
            self.assertEqual(risk_clean["total_score"], 0.0)
        finally:
            relay.stop()

    # --- Group F: Reporting, Consent Gate, RBAC, Flood Limit & Retention TTL ---
    def test_F_reporting_consent_rbac_flood_and_ttl_purge(self) -> None:
        policy = AbusePolicy(base_pow_difficulty_bits=0, report_limit_per_account_per_hour=2, report_retention_seconds=1, moderator_token=self.mod_token)
        relay = RunningRelay(self._make_config("f_relay", policy=policy))
        try:
            self._register_user(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(relay, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)
            self._register_user(relay, "carol", self.carol_root, "devC1", self.carol_tok, self.carol_x, self.carol_ack, self.carol_rec)

            # Evidence REJECTED without explicit consent
            c_no, b_no = relay.request(
                "POST", "/v1/safety/reports",
                {"reported_username": "bob", "category": "scam", "user_evidence_text": "bad link", "evidence_consent_confirmed": False},
                extra_headers=self._user_headers("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_no, 400, b_no)

            # Evidence ACCEPTED with explicit consent
            c_ok, b_ok = relay.request(
                "POST", "/v1/safety/reports",
                {"reported_username": "bob", "category": "scam", "user_evidence_text": "bad link", "evidence_consent_confirmed": True},
                extra_headers=self._user_headers("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_ok, 201, b_ok)
            self.assertTrue(b_ok["has_user_submitted_evidence"])
            rep_id = b_ok["report_id"]

            # Reporter can see own status; Carol CANNOT see Alice's report
            c_own, _ = relay.request("GET", f"/v1/safety/reports/{rep_id}", extra_headers=self._user_headers("alice", "devA1", self.alice_tok))
            self.assertEqual(c_own, 200)
            c_other, _ = relay.request("GET", f"/v1/safety/reports/{rep_id}", extra_headers=self._user_headers("carol", "devC1", self.carol_tok))
            self.assertEqual(c_other, 404)

            # Unauthorized access to moderator reports returns 403 (even admin token is NOT moderator token!)
            c_unauth, _ = relay.request("GET", "/v1/mod/reports", token=self.admin_token)
            self.assertEqual(c_unauth, 403)
            c_mod, b_mod = relay.request("GET", "/v1/mod/reports", token=self.mod_token)
            self.assertEqual(c_mod, 200)
            self.assertEqual(len(b_mod["reports"]), 1)

            # Second report allowed, third report throttled with 429
            c_r2, _ = relay.request("POST", "/v1/safety/reports", {"reported_username": "carol", "category": "spam"}, extra_headers=self._user_headers("alice", "devA1", self.alice_tok))
            self.assertEqual(c_r2, 201)
            c_r3, _ = relay.request("POST", "/v1/safety/reports", {"reported_username": "carol", "category": "spam"}, extra_headers=self._user_headers("alice", "devA1", self.alice_tok))
            self.assertEqual(c_r3, 429)

            # Retention TTL purges expired reports
            time.sleep(1.2)
            purged = relay.app.abuse.sweep_expired()
            self.assertGreaterEqual(purged["reports_purged"], 2)
        finally:
            relay.stop()

    # --- Group G: Graduated Enforcement (0..6), Appeals, Circuit Breaker, Rollback & Revocation Distinction ---
    def test_G_enforcement_levels_appeals_circuit_breaker_replica_sync_and_revocation_distinction(self) -> None:
        policy = AbusePolicy(base_pow_difficulty_bits=0, max_auto_restrictions_per_hour=1, moderator_token=self.mod_token)
        replica = RunningRelay(self._make_config("g_replica", policy=policy))
        primary = RunningRelay(self._make_config("g_primary", policy=policy, replica_urls=(replica.base_url,)))
        try:
            self._register_user(primary, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(primary, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)
            self._register_extra_device(primary, "bob", self.bob_root, "devB2", "bob-dev2-token-secret-123456")

            # System cannot assign Level 6 permanent ban when disabled by policy or without confirmation
            primary.app.abuse.update_policy_overrides({"automated_permanent_ban_enabled": False}, actor_role="owner", actor_id="test")
            with self.assertRaises(PermissionError):
                primary.app.abuse.enforcement.apply_level(
                    username="alice", level=6, reason="auto", triggered_by_algorithm="test", actor_type="system", confirm_permanent=True
                )
            primary.app.abuse.update_policy_overrides({"automated_permanent_ban_enabled": True}, actor_role="owner", actor_id="test")
            with self.assertRaises(ValueError):
                primary.app.abuse.enforcement.apply_level(
                    username="alice", level=6, reason="auto", triggered_by_algorithm="test", actor_type="system", confirm_permanent=False
                )

            # Temporary restriction auto-expires back to Level 0
            now = int(time.time() * 1000)
            primary.app.abuse.enforcement.apply_level(
                username="alice", level=2, reason="cooldown test", triggered_by_algorithm="test", actor_type="system", duration_seconds=1, now_ms=now
            )
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice", now_ms=now)["level"], 2)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice", now_ms=now + 2000)["level"], 0)

            # Circuit breaker caps automated restrictions (limit=1 already consumed above)
            st_cb = primary.app.abuse.enforcement.apply_level(
                username="bob", level=4, reason="mass ban test", triggered_by_algorithm="test", actor_type="system", now_ms=now
            )
            self.assertEqual(st_cb["level"], 0)

            # Device revocation affects ONLY devB1; devB2 keeps working (distinct from Level 6 suspension!)
            rev_sig = self.bob_root.sign(canonical_revocation_v2(
                username="bob", device_id="devB1", reason="user_revoked", timestamp_ms=now, nonce="rev-n1"
            ))
            cr, _ = primary.request("POST", "/v1/devices/revoke", {"username": "bob", "device_id": "devB1", "reason": "user_revoked", "timestamp_ms": now, "nonce": "rev-n1", "signature_b64": rev_sig})
            self.assertEqual(cr, 200)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 0)
            cs_dev2, _, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB2", sender_tok="bob-dev2-token-secret-123456",
                recipient="alice", recipient_dev="devA1", message_id="dev2-still-ok",
            )
            self.assertEqual(cs_dev2, 202)

            # Ops admin_token cannot access moderation (403); moderator requires explicit confirm_permanent=True (400 without)
            cu, _ = primary.request("POST", "/v1/mod/enforcement", {"username": "bob", "level": 6, "reason": "bad", "confirm_permanent": True}, token=self.admin_token)
            self.assertEqual(cu, 403)
            cm_noconfirm, _ = primary.request("POST", "/v1/mod/enforcement", {"username": "bob", "level": 6, "reason": "bad", "confirm_permanent": False}, token=self.mod_token)
            self.assertEqual(cm_noconfirm, 400)

            # Authorized enforcement_admin suspends Bob (Level 6, explicit confirm_permanent=True) -> syncs to replica and blocks ALL devices!
            cm, bm = primary.request("POST", "/v1/mod/enforcement", {"username": "bob", "level": 6, "reason": "confirmed abuse", "confirm_permanent": True}, token=self.enf_admin_token)
            self.assertEqual(cm, 200, bm)
            cs_blocked, _, _ = self._send_cipher_msg(
                primary, sender="bob", sender_dev="devB2", sender_tok="bob-dev2-token-secret-123456",
                recipient="alice", recipient_dev="devA1", message_id="dev2-suspended",
            )
            self.assertEqual(cs_blocked, 403)
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("bob")["level"], 6)

            # Bob submits an appeal -> moderator lists appeals -> enforcement_admin accepts -> restores to Level 0 on primary & replica
            ca, ba = primary.request("POST", "/v1/safety/appeals", {"message": "Account compromised, rotated keys"}, extra_headers=self._user_headers("bob", "devB2", "bob-dev2-token-secret-123456"))
            self.assertEqual(ca, 201, ba)
            cl, bl = primary.request("GET", "/v1/mod/appeals?status=open", token=self.mod_token)
            self.assertEqual(cl, 200)
            self.assertEqual(len(bl["appeals"]), 1)
            cres, bres = primary.request("POST", f"/v1/mod/appeals/{ba['appeal_id']}/resolve", {"decision": "accepted", "note": "restored"}, token=self.enf_admin_token)
            self.assertEqual(cres, 200, bres)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 0)
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("bob")["level"], 0)

            # Audit log recorded transitions and policy rollback succeeds for enforcement_admin
            _, aud = primary.request("GET", "/v1/mod/audit?username=bob", token=self.mod_token)
            self.assertGreaterEqual(len(aud["audit_log"]), 2)
            crb, brb = primary.request("POST", "/v1/mod/policy/rollback", {}, token=self.enf_admin_token)
            self.assertEqual(crb, 200)
            self.assertTrue(brb["rolled_back"])
        finally:
            primary.stop()
            replica.stop()

    # --- Group H: Security & Privacy Boundaries ---
    def test_H_security_spoofed_replica_bypass_restart_persistence_and_no_plaintext(self) -> None:
        cfg = self._make_config("h_relay")
        relay = RunningRelay(cfg)
        try:
            self._register_user(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._register_user(relay, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)

            # Spoofed X-WAE-Replica: 1 header rejected on /v1/internal/abuse/sync
            cs, bs = relay.request("POST", "/v1/internal/abuse/sync", {"enforcement": {"states": []}}, extra_headers={"X-WAE-Replica": "1"})
            self.assertEqual(cs, 403, bs)

            # Unauthenticated safety endpoint rejected
            cu, _ = relay.request("GET", "/v1/safety/blocks")
            self.assertEqual(cu, 401)

            # Durable enforcement survives restart
            relay.request("POST", "/v1/mod/enforcement", {"username": "alice", "level": 4, "reason": "persist check"}, token=self.mod_token)
            relay.stop()
            relay = RunningRelay(cfg)
            st = relay.app.abuse.enforcement.get_effective_state("alice")
            self.assertEqual(st["level"], 4)

            # Verify zero plaintext message fields exist in SQLite schema/contents
            secret_plaintext = "SUPER_SECRET_PLAINTEXT_DO_NOT_STORE_9911"
            c_plain, _ = relay.request(
                "POST", "/v1/messages",
                {"message_id": "pl-1", "sender_username": "bob", "sender_device_id": "devB1", "recipient_username": "alice", "recipient_device_id": "devA1", "body": secret_plaintext},
                token=self.bob_tok,
            )
            self.assertEqual(c_plain, 400)
            conn = sqlite3.connect(cfg.db_path)
            try:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                for tbl in tables:
                    for row in conn.execute(f"SELECT * FROM {tbl}").fetchall():
                        self.assertNotIn(secret_plaintext, str(row))
            finally:
                conn.close()
        finally:
            relay.stop()


if __name__ == "__main__":
    unittest.main()
