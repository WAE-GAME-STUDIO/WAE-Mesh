# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from relay.abuse_policy import AbusePolicy
from relay.config import RelayConfig
from relay.security import canonical_device_binding_v2
from tests.test_relay import Ed25519KeyPair, RunningRelay, b64, sha256_hex


class DualIndependentModerationTest(unittest.TestCase):
    """Explicit verification of all 10 dual-moderation requirements + owner governance."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.owner_token = "owner-super-secret-token-12345678"
        self.enf_admin_token = "enf-admin-secret-token-1234567890"
        self.mod_token = "moderator-secret-token-1234567890"
        self.reviewer_token = "reviewer-secret-token-12345678901"
        self.admin_token = "ops-admin-secret-token-1234567890"
        self.replica_secret = "replica-hmac-secret-dual-tests-01"

        self.users: dict[str, tuple[Ed25519KeyPair, str, str, str]] = {}
        for name in ("alice", "bob", "carol", "dave"):
            root = Ed25519KeyPair(self.tmpdir.name, f"{name}_root")
            tok = f"{name}-device-token-secret-1234567"
            xp = b64(secrets.token_bytes(32))
            rec = f"{name}-recovery-secret-123456789"
            self.users[name] = (root, tok, xp, rec)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _cfg(self, name: str, *, replicas: tuple[str, ...] = ()) -> RelayConfig:
        p = AbusePolicy(
            base_pow_difficulty_bits=0,
            reviewer_token=self.reviewer_token,
            moderator_token=self.mod_token,
            enforcement_admin_token=self.enf_admin_token,
            owner_token=self.owner_token,
        )
        return RelayConfig(
            host="127.0.0.1",
            port=0,
            db_path=os.path.join(self.tmpdir.name, f"{name}.sqlite3"),
            admin_token=self.admin_token,
            reviewer_token=self.reviewer_token,
            moderator_token=self.mod_token,
            enforcement_admin_token=self.enf_admin_token,
            owner_token=self.owner_token,
            replica_urls=replicas,
            replica_secret=self.replica_secret,
            allow_insecure_replica_http=True,
            pow_difficulty_bits=0,
            sweep_interval_seconds=0,
            rate_limit_requests_per_min=5000,
            register_rate_limit_per_min=1000,
            mod_rate_limit_per_min=500,
            abuse_policy=p,
        )

    def _reg(self, relay: RunningRelay, name: str) -> None:
        root, tok, xp, rec = self.users[name]
        ack = Ed25519KeyPair(self.tmpdir.name, f"{name}_ack_{id(relay)}")
        dev = f"dev-{name}-1"
        sig = root.sign(canonical_device_binding_v2(username=name, device_id=dev, x25519_pubkey_b64=xp, ed25519_ack_pubkey_b64=ack.pub_b64))
        code, body = relay.request("POST", "/v1/identities/register", {
            "username": name,
            "identity_ed25519_pubkey_b64": root.pub_b64,
            "recovery_commitment_sha256": sha256_hex(rec.encode("utf-8")),
            "device_id": dev,
            "auth_token": tok,
            "x25519_pubkey_b64": xp,
            "ed25519_ack_pubkey_b64": ack.pub_b64,
            "device_key_signature_b64": sig,
        })
        self.assertEqual(code, 201, body)

    def _uh(self, name: str) -> dict[str, str]:
        _, tok, _, _ = self.users[name]
        return {"X-WAE-Username": name, "X-WAE-Device-Id": f"dev-{name}-1", "Authorization": f"Bearer {tok}"}

    def test_01_all_ten_dual_moderation_guarantees(self) -> None:
        rep_cfg = self._cfg("dual_rep")
        replica = RunningRelay(rep_cfg)
        prim_cfg = self._cfg("dual_prim", replicas=(replica.base_url,))
        primary = RunningRelay(prim_cfg)
        try:
            for u in ("alice", "bob", "carol", "dave"):
                self._reg(primary, u)

            t0 = int(time.time() * 1000)

            # (1) Automation independently suspends/restricts abusive account (alice) WITHOUT human approval
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t0)
            risk_a = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t0)
            self.assertGreaterEqual(risk_a.recommended_level, 4)
            alice_state = primary.app.abuse.enforcement.get_effective_state("alice")
            self.assertGreaterEqual(alice_state["level"], 4)
            self.assertEqual(alice_state["origin"], "AUTOMATED")
            # Replicate automated restriction across replicas via sync helper
            replica.app.abuse.import_state(primary.app.abuse.export_state())
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["origin"], "AUTOMATED")
            self.assertGreaterEqual(replica.app.abuse.enforcement.get_effective_state("alice")["level"], 4)

            # (9) Ordinary users CANNOT access moderation controls
            self.assertEqual(primary.request("GET", "/v1/mod/overview", extra_headers=self._uh("dave"))[0], 403)
            self.assertEqual(primary.request("GET", "/v1/mod/users/search?q=bob", extra_headers=self._uh("dave"))[0], 403)
            self.assertEqual(primary.request("POST", "/v1/mod/enforcement", {"username": "bob", "level": 4, "reason": "hack"}, extra_headers=self._uh("dave"))[0], 403)
            self.assertEqual(primary.request("GET", "/v1/mod/owner/operators", extra_headers=self._uh("dave"))[0], 403)

            # (3) Human investigates low-risk account (bob, risk score 0) via search & complaint workflow
            c_srch, srch = primary.request("GET", "/v1/mod/users/search?q=bo", token=self.mod_token)
            self.assertEqual(c_srch, 200, srch)
            self.assertEqual([u["username"] for u in srch["users"]], ["bob"])
            self.assertEqual(srch["users"][0]["risk_score"], 0.0)
            # SQL LIKE wildcard safety: '%' matches only literal '%' (not all accounts)
            _, srch_wild = primary.request("GET", "/v1/mod/users/search?q=%25", token=self.mod_token)
            self.assertEqual(srch_wild["users"], [])

            # Dave submits a complaint about low-risk Bob -> immediately enters moderation queue as USER_COMPLAINT!
            c_rep, rep = primary.request(
                "POST",
                "/v1/safety/reports",
                {
                    "reported_username": "bob",
                    "category": "harassment",
                    "summary_note": "Targeted threats outside automated burst limits",
                    "user_evidence_text": "Voluntarily shared threat excerpt",
                    "evidence_consent_confirmed": True,
                },
                extra_headers=self._uh("dave"),
            )
            self.assertEqual(c_rep, 201, rep)
            bob_case_id = rep["case_id"]
            self.assertTrue(bob_case_id.startswith("WAE-"))
            # Single unverified report MUST NOT auto-ban Bob!
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 0)

            # Reporter gets safe non-disclosing status update
            c_rs, rs = primary.request("GET", f"/v1/safety/reports/{rep['report_id']}", extra_headers=self._uh("dave"))
            self.assertEqual(c_rs, 200, rs)
            self.assertIn("status_message", rs)
            self.assertNotIn("risk_score", rs)
            self.assertNotIn("moderator", rs.get("resolution_note", ""))

            # Moderator opens Bob's investigation view (low automated risk score) and requests more evidence
            c_inv, inv = primary.request("GET", "/v1/mod/users/bob", token=self.mod_token, extra_headers={"X-WAE-Actor-Id": "mod-sam"})
            self.assertEqual(c_inv, 200, inv)
            self.assertLess(inv["risk"]["total_score"], 15.0)
            self.assertEqual(inv["enforcement"]["level"], 0)
            self.assertEqual(len(inv["reports"]), 1)
            c_req, _ = primary.request(
                "POST",
                f"/v1/mod/cases/{bob_case_id}/action",
                {"action": "request_evidence", "reason": "Need timestamped context"},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-sam"},
            )
            self.assertEqual(c_req, 200)
            c_ev, ev = primary.request(
                "POST",
                f"/v1/mod/cases/{bob_case_id}/evidence",
                {"source_type": "server_metadata", "description": "Corroborated harassment note", "mitigating": False},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-sam"},
            )
            self.assertEqual(c_ev, 201, ev)

            # (2) Human moderator independently suspends Bob (L4) whom automation missed!
            c_ms, b_ms = primary.request(
                "POST",
                f"/v1/mod/cases/{bob_case_id}/action",
                {"action": "temp_suspend", "reason": "Confirmed harassment via complaint", "evidence_refs": [ev["evidence_id"]]},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-sam"},
            )
            self.assertEqual(c_ms, 200, b_ms)
            self.assertEqual(b_ms["enforcement"]["level"], 4)
            self.assertEqual(b_ms["enforcement"]["origin"], "HUMAN_MODERATOR")
            self.assertEqual(b_ms["enforcement"]["actor_id"], "mod-sam")
            self.assertIn(ev["evidence_id"], b_ms["enforcement"]["evidence_refs"])

            # (7) Verify BOTH enforcement origins (AUTOMATED + HUMAN_MODERATOR) synced to replica
            rep_alice = replica.app.abuse.enforcement.get_effective_state("alice")
            rep_bob = replica.app.abuse.enforcement.get_effective_state("bob")
            self.assertEqual(rep_alice["origin"], "AUTOMATED")
            self.assertEqual(rep_bob["origin"], "HUMAN_MODERATOR")
            self.assertEqual(rep_bob["level"], 4)

            # (4) Owner unlocks false-positive automated suspension (alice)
            c_un, b_un = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "alice", "level": 0, "reason": "Verified false positive"},
                token=self.owner_token,
                extra_headers={"X-WAE-Actor-Id": "owner-root"},
            )
            self.assertEqual(c_un, 200, b_un)
            self.assertEqual(b_un["level"], 0)
            self.assertEqual(b_un["origin"], "OWNER_ADMINISTRATOR")
            alice_cleared = int(b_un["cleared_events_before_ms"])

            # (5) Owner reverses an incorrect moderator decision (bob) -> moderator CANNOT override Owner back!
            c_ow, b_ow = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 0, "reason": "Owner reversed incorrect mod suspension"},
                token=self.owner_token,
                extra_headers={"X-WAE-Actor-Id": "owner-root"},
            )
            self.assertEqual(c_ow, 200, b_ow)
            self.assertEqual(b_ow["origin"], "OWNER_ADMINISTRATOR")
            c_mod_fight, _ = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 4, "reason": "Moderator tries to override owner"},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-sam"},
            )
            self.assertEqual(c_mod_fight, 403)

            # Manually suspend carol (L4) so we can verify persistence across restarts
            c_cs, b_cs = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "carol", "level": 4, "reason": "Manual impersonation suspension"},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-sam"},
            )
            self.assertEqual(c_cs, 200, b_cs)
            self.assertEqual(b_cs["origin"], "HUMAN_MODERATOR")

            # (6) Restart BOTH primary & replica -> manual suspension on carol & owner overrides survive!
            primary.stop()
            replica.stop()
            replica = RunningRelay(rep_cfg)
            primary = RunningRelay(prim_cfg)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("carol")["level"], 4)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("carol")["origin"], "HUMAN_MODERATOR")
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("carol")["level"], 4)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 0)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["origin"], "OWNER_ADMINISTRATOR")

            # (8) New independent abuse remains detectable after unlock (alice)
            t_new = alice_cleared + 5000
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t_new)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t_new)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t_new)
            new_risk = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t_new)
            self.assertGreaterEqual(new_risk.recommended_level, 3)
            self.assertGreaterEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 3)

            # (10) Audit trail records every action across AUTOMATED, HUMAN_MODERATOR, OWNER_ADMINISTRATOR & hash chain is VALID
            _, a_auto = primary.request("GET", "/v1/mod/audit?origin=AUTOMATED", token=self.reviewer_token)
            _, a_mod = primary.request("GET", "/v1/mod/audit?origin=HUMAN_MODERATOR", token=self.reviewer_token)
            _, a_owner = primary.request("GET", "/v1/mod/audit?origin=OWNER_ADMINISTRATOR", token=self.reviewer_token)
            self.assertGreaterEqual(len(a_auto["audit_log"]), 1)
            self.assertGreaterEqual(len(a_mod["audit_log"]), 2)
            self.assertGreaterEqual(len(a_owner["audit_log"]), 2)
            _, chain_ver = primary.request("GET", "/v1/mod/audit/verify", token=self.reviewer_token)
            self.assertTrue(chain_ver["valid"], chain_ver)
        finally:
            primary.stop()
            replica.stop()

    def test_02_owner_operator_grants_and_automated_policy_toggle_persist(self) -> None:
        cfg = self._cfg("dual_owner")
        relay = RunningRelay(cfg)
        try:
            self._reg(relay, "alice")

            # enforcement_admin CANNOT grant owner privileges; only owner can!
            dyn_owner_tok = "dynamic-owner-token-secret-999999"
            dyn_mod_tok = "dynamic-mod-token-secret-88888888"
            c_no, _ = relay.request(
                "POST",
                "/v1/mod/owner/operators",
                {"operator_id": "co-owner", "role": "owner", "token": dyn_owner_tok},
                token=self.enf_admin_token,
            )
            self.assertEqual(c_no, 403)

            # Owner CAN grant moderator and co-owner (stored as salted SHA-256 hash only)
            c_g1, b_g1 = relay.request(
                "POST",
                "/v1/mod/owner/operators",
                {"operator_id": "mod-nina", "role": "moderator", "token": dyn_mod_tok},
                token=self.owner_token,
            )
            self.assertEqual(c_g1, 201, b_g1)
            c_g2, _ = relay.request(
                "POST",
                "/v1/mod/owner/operators",
                {"operator_id": "co-owner", "role": "owner", "token": dyn_owner_tok},
                token=self.owner_token,
            )
            self.assertEqual(c_g2, 201)

            # Dynamic moderator token works & operator listing leaks NO token hashes
            self.assertEqual(relay.request("GET", "/v1/mod/overview", token=dyn_mod_tok)[0], 200)
            _, ops = relay.request("GET", "/v1/mod/owner/operators", token=self.owner_token)
            for op in ops["operators"]:
                self.assertNotIn("token_hash", op)
                self.assertNotIn("token_salt", op)

            # enforcement_admin CANNOT revoke an owner grant
            self.assertEqual(relay.request("POST", "/v1/mod/owner/operators/co-owner/revoke", token=self.enf_admin_token)[0], 403)

            # Owner revokes moderator -> immediately denied
            self.assertEqual(relay.request("POST", "/v1/mod/owner/operators/mod-nina/revoke", token=self.owner_token)[0], 200)
            self.assertEqual(relay.request("GET", "/v1/mod/overview", token=dyn_mod_tok)[0], 403)

            # Owner disables automated enforcement -> score still computes, auto-enforcement stops, setting persists across restart
            c_pol, b_pol = relay.request(
                "POST",
                "/v1/mod/owner/policy",
                {"automated_moderation_enabled": False, "threshold_warning": 20.0},
                token=self.owner_token,
            )
            self.assertEqual(c_pol, 200, b_pol)
            self.assertFalse(b_pol["policy"]["automated_moderation_enabled"])
            relay.stop()
            relay = RunningRelay(cfg)
            self.assertFalse(relay.app.abuse.policy.automated_moderation_enabled)

            t0 = int(time.time() * 1000)
            relay.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t0)
            relay.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t0)
            relay.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t0)
            assessed = relay.app.abuse.evaluate_and_update_risk("alice", now_ms=t0)
            self.assertGreaterEqual(assessed.recommended_level, 3)
            self.assertEqual(relay.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Human can still enforce even while automated enforcement is paused!
            c_hm, b_hm = relay.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "alice", "level": 2, "reason": "Manual cooldown while auto paused"},
                token=self.mod_token,
            )
            self.assertEqual(c_hm, 200, b_hm)
            self.assertEqual(b_hm["origin"], "HUMAN_MODERATOR")

            # Rollback restores default policy (automated_moderation_enabled=True)
            c_rb, _ = relay.request("POST", "/v1/mod/policy/rollback", token=self.owner_token)
            self.assertEqual(c_rb, 200)
            self.assertTrue(relay.app.abuse.policy.automated_moderation_enabled)
        finally:
            relay.stop()

    def test_03_automated_and_moderator_permanent_bans_and_reversal(self) -> None:
        rep_cfg = self._cfg("perm_rep")
        replica = RunningRelay(rep_cfg)
        prim_cfg = self._cfg("perm_prim", replicas=(replica.base_url,))
        primary = RunningRelay(prim_cfg)
        try:
            for u in ("alice", "bob", "carol", "dave"):
                self._reg(primary, u)

            t0 = int(time.time() * 1000)

            # Single unverified report MUST NOT trigger an automated permanent ban (or even a warning)
            c_rep, _ = primary.request(
                "POST",
                "/v1/safety/reports",
                {"reported_username": "bob", "category": "spam", "summary_note": "One-off report"},
                extra_headers=self._uh("dave"),
            )
            self.assertEqual(c_rep, 201)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 0)

            # 1) Automated moderation independently issues Level 6 permanent ban on alice
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=5.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=5.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=5.0, created_at_ms=t0)
            risk_a = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t0)
            self.assertGreaterEqual(risk_a.total_score, primary.app.abuse.policy.threshold_permanent_ban)
            self.assertEqual(risk_a.recommended_level, 6)
            alice_st = primary.app.abuse.enforcement.get_effective_state("alice")
            self.assertEqual(alice_st["level"], 6)
            self.assertEqual(alice_st["origin"], "AUTOMATED")
            self.assertIsNone(alice_st["expires_at_ms"])
            alice_case_id = alice_st["case_id"]
            self.assertTrue(alice_case_id.startswith("WAE-"))

            # Account row is preserved and username reuse is blocked while permanently banned
            self.assertIsNotNone(primary.app.store.get_account_created_at_ms("alice"))
            new_root = Ed25519KeyPair(self.tmpdir.name, "alice_hijack_root")
            new_ack = Ed25519KeyPair(self.tmpdir.name, "alice_hijack_ack")
            new_xp = b64(secrets.token_bytes(32))
            hijack_sig = new_root.sign(
                canonical_device_binding_v2(
                    username="alice",
                    device_id="dev-hijack-1",
                    x25519_pubkey_b64=new_xp,
                    ed25519_ack_pubkey_b64=new_ack.pub_b64,
                )
            )
            c_reuse, _ = primary.request("POST", "/v1/identities/register", {
                "username": "alice",
                "identity_ed25519_pubkey_b64": new_root.pub_b64,
                "recovery_commitment_sha256": sha256_hex(b"other-recovery-secret-12345"),
                "device_id": "dev-hijack-1",
                "auth_token": "hijack-device-token-123456",
                "x25519_pubkey_b64": new_xp,
                "ed25519_ack_pubkey_b64": new_ack.pub_b64,
                "device_key_signature_b64": hijack_sig,
            })
            self.assertEqual(c_reuse, 409)

            # Automated permanent ban syncs to replica
            replica.app.abuse.import_state(primary.app.abuse.export_state())
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["level"], 6)
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["origin"], "AUTOMATED")

            # 2) Moderator independently permanently bans bob (missed by automation, risk < 15.0)
            c_bob_nc, _ = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 6, "reason": "Confirmed severe abuse", "confirm_permanent": False},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-claire"},
            )
            self.assertEqual(c_bob_nc, 400)
            c_bob_ban, b_bob_ban = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 6, "reason": "Confirmed severe abuse", "confirm_permanent": True},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-claire"},
            )
            self.assertEqual(c_bob_ban, 200, b_bob_ban)
            self.assertEqual(b_bob_ban["level"], 6)
            self.assertEqual(b_bob_ban["origin"], "HUMAN_MODERATOR")
            self.assertEqual(b_bob_ban["actor_id"], "mod-claire")
            self.assertIsNone(b_bob_ban["expires_at_ms"])

            # Capture stale pre-reversal snapshot of alice's automated permanent ban
            stale_snapshot = primary.app.abuse.export_state()

            # 3) Moderator reverses the automated permanent ban on alice
            c_rev, b_rev = primary.request(
                "POST",
                f"/v1/mod/cases/{alice_case_id}/action",
                {"action": "restore", "reason": "Automated false positive verified", "clear_prior_events": True},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-claire"},
            )
            self.assertEqual(c_rev, 200, b_rev)
            self.assertEqual(b_rev["enforcement"]["level"], 0)
            self.assertTrue(b_rev["enforcement"]["restored"])
            self.assertEqual(b_rev["enforcement"]["origin"], "HUMAN_MODERATOR")
            cleared_ms = int(b_rev["enforcement"]["cleared_events_before_ms"])
            self.assertGreater(cleared_ms, 0)

            # Audit log and evidence preserved after reversal
            _, a_alice = primary.request("GET", "/v1/mod/audit?username=alice", token=self.reviewer_token)
            self.assertGreaterEqual(len(a_alice["audit_log"]), 2)
            _, chain_ver = primary.request("GET", "/v1/mod/audit/verify", token=self.reviewer_token)
            self.assertTrue(chain_ver["valid"], chain_ver)

            # 4) Reversal survives replica sync AND full restart of both primary and replica
            replica.app.abuse.import_state(primary.app.abuse.export_state())
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["level"], 0)
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("bob")["level"], 6)
            primary.stop()
            replica.stop()
            replica = RunningRelay(rep_cfg)
            primary = RunningRelay(prim_cfg)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)
            self.assertTrue(primary.app.abuse.enforcement.get_effective_state("alice")["restored"])
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["level"], 0)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("bob")["level"], 6)

            # 5) Stale snapshot & stale automated events cannot reapply the reversed ban
            primary.app.abuse.import_state(stale_snapshot)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=5.0, created_at_ms=cleared_ms)
            primary.app.abuse.evaluate_and_update_risk("alice", now_ms=cleared_ms)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # 6) Genuinely new independent abuse AFTER reversal still triggers fresh automated enforcement (including L6)
            t_fresh = cleared_ms + 5000
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=5.0, created_at_ms=t_fresh)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=5.0, created_at_ms=t_fresh)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=5.0, created_at_ms=t_fresh)
            fresh_risk = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t_fresh)
            self.assertEqual(fresh_risk.recommended_level, 6)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 6)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["origin"], "AUTOMATED")

            # 7) Owner overrides BOTH moderator (bob) and automated (alice) permanent bans; moderator CANNOT override owner
            c_ow_bob, b_ow_bob = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 0, "reason": "Owner overruled moderator permanent ban"},
                token=self.owner_token,
                extra_headers={"X-WAE-Actor-Id": "owner-root"},
            )
            self.assertEqual(c_ow_bob, 200, b_ow_bob)
            self.assertEqual(b_ow_bob["level"], 0)
            self.assertEqual(b_ow_bob["origin"], "OWNER_ADMINISTRATOR")

            c_ow_alice, b_ow_alice = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "alice", "level": 0, "reason": "Owner overruled automated permanent ban"},
                token=self.owner_token,
                extra_headers={"X-WAE-Actor-Id": "owner-root"},
            )
            self.assertEqual(c_ow_alice, 200, b_ow_alice)
            self.assertEqual(b_ow_alice["level"], 0)
            self.assertEqual(b_ow_alice["origin"], "OWNER_ADMINISTRATOR")

            c_mod_blocked, _ = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "bob", "level": 6, "reason": "Attempt to undo owner", "confirm_permanent": True},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-claire"},
            )
            self.assertEqual(c_mod_blocked, 403)

            # Policy toggle: disabling automated permanent bans caps automation below Level 6 while human L6 still works
            c_pol, b_pol = primary.request(
                "POST",
                "/v1/mod/owner/policy",
                {"automated_permanent_ban_enabled": False},
                token=self.owner_token,
            )
            self.assertEqual(c_pol, 200, b_pol)
            self.assertFalse(b_pol["policy"]["automated_permanent_ban_enabled"])
            t_cap = int(time.time() * 1000) + 10000
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="carol", severity=5.0, created_at_ms=t_cap)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="carol", severity=5.0, created_at_ms=t_cap)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="carol", severity=5.0, created_at_ms=t_cap)
            cap_risk = primary.app.abuse.evaluate_and_update_risk("carol", now_ms=t_cap)
            self.assertLessEqual(cap_risk.recommended_level, 5)
            self.assertLessEqual(primary.app.abuse.enforcement.get_effective_state("carol")["level"], 5)

            c_hm6, b_hm6 = primary.request(
                "POST",
                "/v1/mod/enforcement",
                {"username": "dave", "level": 6, "reason": "Manual ban while auto-L6 disabled", "confirm_permanent": True},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-claire"},
            )
            self.assertEqual(c_hm6, 200, b_hm6)
            self.assertEqual(b_hm6["level"], 6)
            self.assertEqual(b_hm6["origin"], "HUMAN_MODERATOR")
        finally:
            primary.stop()
            replica.stop()


if __name__ == "__main__":
    unittest.main()
