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
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from relay.abuse_policy import AbusePolicy
from relay.config import RelayConfig
from relay.security import canonical_device_binding_v2, canonical_revocation_v2
from relay.store import AuthError
from tests.test_relay import Ed25519KeyPair, RunningRelay, b64, sha256_hex


class ModerationAppealsAndOverrideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.admin_token = "ops-admin-token-secret-12345678"
        self.reviewer_token = "reviewer-token-secret-123456789"
        self.mod_token = "moderator-token-secret-12345678"
        self.enf_admin_token = "enf-admin-token-secret-12345678"
        self.replica_secret = "replica-hmac-secret-mod-tests-1"

        self.alice_root = Ed25519KeyPair(self.tmpdir.name, "alice_root")
        self.alice_ack = Ed25519KeyPair(self.tmpdir.name, "alice_ack")
        self.alice_x = b64(secrets.token_bytes(32))
        self.alice_tok = "alice-token-secret-mod-12345678"
        self.alice_rec = "alice-recovery-secret-mod-12345"

        self.bob_root = Ed25519KeyPair(self.tmpdir.name, "bob_root")
        self.bob_ack = Ed25519KeyPair(self.tmpdir.name, "bob_ack")
        self.bob_x = b64(secrets.token_bytes(32))
        self.bob_tok = "bob-token-secret-mod-1234567890"
        self.bob_rec = "bob-recovery-secret-mod-1234567"

        self.carol_root = Ed25519KeyPair(self.tmpdir.name, "carol_root")
        self.carol_ack = Ed25519KeyPair(self.tmpdir.name, "carol_ack")
        self.carol_x = b64(secrets.token_bytes(32))
        self.carol_tok = "carol-token-secret-mod-12345678"
        self.carol_rec = "carol-recovery-secret-mod-12345"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _cfg(self, name: str, *, policy: AbusePolicy | None = None, replicas: tuple[str, ...] = ()) -> RelayConfig:
        p = policy or AbusePolicy(
            base_pow_difficulty_bits=0,
            reviewer_token=self.reviewer_token,
            moderator_token=self.mod_token,
            enforcement_admin_token=self.enf_admin_token,
            appeal_limit_per_account_per_day=2,
        )
        return RelayConfig(
            host="127.0.0.1",
            port=0,
            db_path=os.path.join(self.tmpdir.name, f"{name}.sqlite3"),
            admin_token=self.admin_token,
            reviewer_token=self.reviewer_token,
            moderator_token=self.mod_token,
            enforcement_admin_token=self.enf_admin_token,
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

    def _reg(self, relay: RunningRelay, u: str, root: Ed25519KeyPair, dev: str, tok: str, xp: str, ack: Ed25519KeyPair, rec: str) -> None:
        sig = root.sign(canonical_device_binding_v2(username=u, device_id=dev, x25519_pubkey_b64=xp, ed25519_ack_pubkey_b64=ack.pub_b64))
        c, body = relay.request("POST", "/v1/identities/register", {
            "username": u,
            "identity_ed25519_pubkey_b64": root.pub_b64,
            "recovery_commitment_sha256": sha256_hex(rec.encode("utf-8")),
            "device_id": dev,
            "auth_token": tok,
            "x25519_pubkey_b64": xp,
            "ed25519_ack_pubkey_b64": ack.pub_b64,
            "device_key_signature_b64": sig,
        })
        self.assertEqual(c, 201, body)

    def _uh(self, u: str, dev: str, tok: str) -> dict[str, str]:
        return {"X-WAE-Username": u, "X-WAE-Device-Id": dev, "Authorization": f"Bearer {tok}"}

    def test_01_evidence_integrity_consent_source_types_and_false_positives(self) -> None:
        cfg = self._cfg("mod_ev")
        relay = RunningRelay(cfg)
        try:
            self._reg(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            # Consent gate enforced directly in EvidenceEngine
            with self.assertRaises(ValueError):
                relay.app.abuse.evidence.add_evidence(
                    username="alice",
                    source_type="user_submitted_evidence",
                    description="unconsented",
                    reliability_class="user_provided_consented",
                    user_evidence_text="private text",
                    evidence_consent_confirmed=False,
                )
            ev = relay.app.abuse.evidence.add_evidence(
                username="alice",
                source_type="user_submitted_evidence",
                description="consented evidence",
                reliability_class="user_provided_consented",
                user_evidence_text="suspicious link",
                evidence_consent_confirmed=True,
            )
            c_ok, vr_ok = relay.request("GET", f"/v1/mod/evidence/{ev['evidence_id']}/verify", token=self.reviewer_token)
            self.assertEqual(c_ok, 200)
            self.assertTrue(vr_ok["valid"])

            # Reliability & false-positive evaluation
            fp_eval = relay.app.abuse.evidence.evaluate_reliability(
                evidence_items=[], has_recent_retry_exemption=True,
            )
            self.assertEqual(fp_eval["classification"], "false_positive")
            self.assertFalse(fp_eval["is_verified_fact"])

            shared_eval = relay.app.abuse.evidence.evaluate_reliability(
                evidence_items=[], shared_ip_only=True,
            )
            self.assertEqual(shared_eval["classification"], "insufficient_evidence")

            single_rep = relay.app.abuse.evidence.evaluate_reliability(
                evidence_items=[{"source_type": "third_party_report", "reliability_class": "single_unverified_report", "mitigating": False, "description": "one report"}],
                distinct_reporters=1,
            )
            self.assertEqual(single_rep["classification"], "insufficient_evidence")

            # Tamper detection on evidence record
            conn = sqlite3.connect(cfg.db_path)
            conn.execute("UPDATE moderation_evidence SET description='tampered' WHERE evidence_id=?", (ev["evidence_id"],))
            conn.commit()
            conn.close()
            _, vr_bad = relay.request("GET", f"/v1/mod/evidence/{ev['evidence_id']}/verify", token=self.reviewer_token)
            self.assertFalse(vr_bad["valid"])
        finally:
            relay.stop()

    def test_02_cases_appeals_info_request_privacy_and_rate_limits(self) -> None:
        relay = RunningRelay(self._cfg("mod_appeals"))
        try:
            self._reg(relay, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._reg(relay, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)

            # Create automated Level 4 case for Alice
            t0 = int(time.time() * 1000)
            relay.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t0)
            relay.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t0)
            relay.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t0)
            relay.app.abuse.evaluate_and_update_risk("alice", now_ms=t0)

            # User restriction status includes case_id and NEVER exposes internal risk scores
            cr, rest = relay.request("GET", "/v1/safety/restrictions", extra_headers=self._uh("alice", "devA1", self.alice_tok))
            self.assertEqual(cr, 200)
            self.assertTrue(rest["case_id"].startswith("WAE-"))
            self.assertNotIn("risk_breakdown", rest)
            self.assertNotIn("signals", rest)
            case_id = rest["case_id"]

            # Unconsented appeal evidence rejected (400)
            c_no, _ = relay.request(
                "POST", "/v1/safety/appeals",
                {"message": "Mistake", "user_evidence_text": "proof", "evidence_consent_confirmed": False},
                extra_headers=self._uh("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_no, 400)

            # Valid appeal with consented evidence succeeds and links to case
            c_ap, ap = relay.request(
                "POST", "/v1/safety/appeals",
                {"message": "Legitimate retry burst", "user_evidence_text": "screenshot note", "evidence_consent_confirmed": True},
                extra_headers=self._uh("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_ap, 201, ap)
            self.assertEqual(ap["case_id"], case_id)
            appeal_id = ap["appeal_id"]

            # Bob cannot view Alice's appeal
            c_bob, _ = relay.request("GET", f"/v1/safety/appeals/{appeal_id}", extra_headers=self._uh("bob", "devB1", self.bob_tok))
            self.assertEqual(c_bob, 404)

            # Moderator requests more info -> Alice adds info -> status returns to open
            c_req, _ = relay.request("POST", f"/v1/mod/cases/{case_id}/action", {"action": "request_info", "reason": "Share device context"}, token=self.mod_token)
            self.assertEqual(c_req, 200)
            _, ap_st = relay.request("GET", f"/v1/safety/appeals/{appeal_id}", extra_headers=self._uh("alice", "devA1", self.alice_tok))
            self.assertEqual(ap_st["status"], "needs_more_info")

            c_info, ap_info = relay.request(
                "POST", f"/v1/safety/appeals/{appeal_id}/info",
                {"message": "Airplane mode toggled on train"},
                extra_headers=self._uh("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_info, 200)
            self.assertEqual(ap_info["status"], "open")
            self.assertEqual(len(ap_info["additional_info"]), 1)

            # Appeal rate limit (2/day): 2nd succeeds, 3rd gets 429
            c_ap2, _ = relay.request("POST", "/v1/safety/appeals", {"message": "Followup"}, extra_headers=self._uh("alice", "devA1", self.alice_tok))
            self.assertEqual(c_ap2, 201)
            c_ap3, _ = relay.request("POST", "/v1/safety/appeals", {"message": "Spam appeal"}, extra_headers=self._uh("alice", "devA1", self.alice_tok))
            self.assertEqual(c_ap3, 429)
        finally:
            relay.stop()

    def test_03_human_override_watermark_stale_replica_conflict_separation_and_audit_chain(self) -> None:
        replica = RunningRelay(self._cfg("mod_rep"))
        primary_cfg = self._cfg("mod_prim", replicas=(replica.base_url,))
        primary = RunningRelay(primary_cfg)
        try:
            self._reg(primary, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            self._reg(primary, "bob", self.bob_root, "devB1", self.bob_tok, self.bob_x, self.bob_ack, self.bob_rec)

            # Revoke a secondary device for Alice & have Bob block Alice BEFORE account unlock
            x2 = b64(secrets.token_bytes(32))
            ack2 = Ed25519KeyPair(self.tmpdir.name, "alice_ack2")
            sig2 = self.alice_root.sign(canonical_device_binding_v2(username="alice", device_id="devA2", x25519_pubkey_b64=x2, ed25519_ack_pubkey_b64=ack2.pub_b64))
            primary.request("POST", "/v1/devices/register", {
                "username": "alice", "device_id": "devA2", "auth_token": "alice-dev2-token-1234567890",
                "x25519_pubkey_b64": x2, "ed25519_ack_pubkey_b64": ack2.pub_b64, "device_key_signature_b64": sig2,
            })
            now = int(time.time() * 1000)
            rev_sig = self.alice_root.sign(canonical_revocation_v2(username="alice", device_id="devA2", reason="lost", timestamp_ms=now, nonce="rev-mod-1"))
            primary.request("POST", "/v1/devices/revoke", {"username": "alice", "device_id": "devA2", "reason": "lost", "timestamp_ms": now, "nonce": "rev-mod-1", "signature_b64": rev_sig})
            primary.request("POST", "/v1/safety/blocks", {"blocked_username": "alice"}, extra_headers=self._uh("bob", "devB1", self.bob_tok))

            # Trigger automated Level 4 restriction on Alice
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=now)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=now)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=now)
            primary.app.abuse.evaluate_and_update_risk("alice", now_ms=now)
            _, rest = primary.request("GET", "/v1/safety/restrictions", extra_headers=self._uh("alice", "devA1", self.alice_tok))
            case_id = rest["case_id"]
            self.assertGreaterEqual(rest["level"], 3)

            # Capture stale snapshot BEFORE human unlock (to test replica conflict protection!)
            stale_enforcement = primary.app.abuse.enforcement.export_state()

            # RBAC checks: ops admin cannot access /v1/mod/*; reviewer is read-only; permanent_suspend requires confirm_permanent=True
            self.assertEqual(primary.request("GET", "/v1/mod/overview", token=self.admin_token)[0], 403)
            self.assertEqual(primary.request("GET", "/v1/mod/overview", token=self.reviewer_token)[0], 200)
            self.assertEqual(primary.request("POST", f"/v1/mod/cases/{case_id}/action", {"action": "escalate", "reason": "try"}, token=self.reviewer_token)[0], 403)
            self.assertEqual(primary.request("POST", f"/v1/mod/cases/{case_id}/action", {"action": "permanent_suspend", "reason": "try", "confirm_permanent": False}, token=self.mod_token)[0], 400)
            # Permanent suspend without confirm_permanent=True rejected even for enforcement_admin
            self.assertEqual(primary.request("POST", f"/v1/mod/cases/{case_id}/action", {"action": "permanent_suspend", "reason": "try", "confirm_permanent": False}, token=self.enf_admin_token)[0], 400)
            # Bulk override without confirm_bulk=True rejected
            self.assertEqual(primary.request("POST", "/v1/mod/enforcement/bulk", {"usernames": ["alice"], "level": 0, "confirm_bulk": False}, token=self.enf_admin_token)[0], 400)

            # Authorized enforcement_admin unlocks Alice (human override)
            cu, bu = primary.request(
                "POST", f"/v1/mod/cases/{case_id}/action",
                {"action": "restore", "reason": "Confirmed false positive", "clear_prior_events": True},
                token=self.enf_admin_token,
                extra_headers={"X-WAE-Actor-Id": "admin-jane"},
            )
            self.assertEqual(cu, 200, bu)
            self.assertEqual(bu["enforcement"]["level"], 0)
            self.assertEqual(replica.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Stale replica state CANNOT undo human unlock!
            primary.app.abuse.enforcement.import_state(stale_enforcement)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Historical events BEFORE unlock watermark CANNOT immediately re-suspend Alice!
            primary.app.abuse.evaluate_and_update_risk("alice", now_ms=now + 100)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # NEW independent abuse AFTER unlock watermark IS still detected!
            later = int(time.time() * 1000) + 5000
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=later)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=later)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=later)
            new_risk = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=later)
            self.assertGreaterEqual(new_risk.recommended_level, 3)

            # Restore again so we can test restart persistence + separation guarantees
            primary.request("POST", f"/v1/mod/cases/{case_id}/action", {"action": "restore", "reason": "Reset for restart test"}, token=self.enf_admin_token)

            # Separation: revoked device devA2 stays permanently revoked, AND Bob's block on Alice stays active!
            with self.assertRaises(AuthError):
                primary.app.store.verify_device_token("alice", "devA2", "alice-dev2-token-1234567890")
            self.assertFalse(primary.app.abuse.recipient_protection.can_deliver_message("alice", "bob"))

            # Restart primary -> unlock & audit chain persist
            primary.stop()
            primary = RunningRelay(primary_cfg)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Dashboard HTML served with strict CSP & zero hardcoded tokens
            with urllib.request.urlopen(f"{primary.base_url}/mod/dashboard", timeout=5.0) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("Content-Security-Policy", resp.headers)
                self.assertNotIn(self.enf_admin_token, html)

            # Secret redaction check + tamper-evident audit chain verification
            primary.app.abuse.audit.record(
                action_type="test_redact",
                actor_role="enforcement_admin",
                actor_id="admin-jane",
                summary="redaction check",
                details={"auth_token": "SUPER_SECRET_TOK", "recovery_code": "SECRET_REC", "note": "safe"},
            )
            entries = primary.app.abuse.audit.list_entries(limit=5)
            self.assertEqual(entries[0]["details"]["auth_token"], "[REDACTED]")
            self.assertEqual(entries[0]["details"]["recovery_code"], "[REDACTED]")
            _, ver_ok = primary.request("GET", "/v1/mod/audit/verify", token=self.reviewer_token)
            self.assertTrue(ver_ok["valid"], ver_ok)

            # Tampering with a row breaks hash-chain verification!
            conn = sqlite3.connect(primary_cfg.db_path)
            conn.execute("UPDATE moderation_audit_chain SET summary='SILENT_TAMPER' WHERE seq=(SELECT MIN(seq) FROM moderation_audit_chain)")
            conn.commit()
            conn.close()
            _, ver_bad = primary.request("GET", "/v1/mod/audit/verify", token=self.reviewer_token)
            self.assertFalse(ver_bad["valid"], ver_bad)
        finally:
            primary.stop()
            replica.stop()

    def test_04_critical_12_step_acceptance_scenario(self) -> None:
        replica_cfg = self._cfg("crit12_replica")
        replica = RunningRelay(replica_cfg)
        primary_cfg = self._cfg("crit12_primary", replicas=(replica.base_url,))
        primary = RunningRelay(primary_cfg)
        try:
            # Setup: Register Alice (User A) with one active and one revoked device
            self._reg(primary, "alice", self.alice_root, "devA1", self.alice_tok, self.alice_x, self.alice_ack, self.alice_rec)
            x2 = b64(secrets.token_bytes(32))
            ack2 = Ed25519KeyPair(self.tmpdir.name, "alice_crit_ack2")
            sig2 = self.alice_root.sign(
                canonical_device_binding_v2(
                    username="alice",
                    device_id="devA2",
                    x25519_pubkey_b64=x2,
                    ed25519_ack_pubkey_b64=ack2.pub_b64,
                )
            )
            c_d2, b_d2 = primary.request("POST", "/v1/devices/register", {
                "username": "alice",
                "device_id": "devA2",
                "auth_token": "alice-crit-dev2-token-12345",
                "x25519_pubkey_b64": x2,
                "ed25519_ack_pubkey_b64": ack2.pub_b64,
                "device_key_signature_b64": sig2,
            })
            self.assertEqual(c_d2, 201, b_d2)
            t0 = int(time.time() * 1000)
            rev_sig = self.alice_root.sign(
                canonical_revocation_v2(
                    username="alice",
                    device_id="devA2",
                    reason="lost_phone",
                    timestamp_ms=t0,
                    nonce="rev-crit-1",
                )
            )
            c_rev, b_rev = primary.request("POST", "/v1/devices/revoke", {
                "username": "alice",
                "device_id": "devA2",
                "reason": "lost_phone",
                "timestamp_ms": t0,
                "nonce": "rev-crit-1",
                "signature_b64": rev_sig,
            })
            self.assertEqual(c_rev, 200, b_rev)

            # Step 1: Automated algorithm incorrectly restricts User A (Level 4)
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t0)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t0)
            primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t0)
            c_rest, rest = primary.request("GET", "/v1/safety/restrictions", extra_headers=self._uh("alice", "devA1", self.alice_tok))
            self.assertEqual(c_rest, 200, rest)
            self.assertGreaterEqual(rest["level"], 3)
            case_id = rest["case_id"]
            self.assertTrue(case_id.startswith("WAE-"))

            # Step 2: User A submits an appeal with consented mitigating evidence
            c_ap, ap = primary.request(
                "POST",
                "/v1/safety/appeals",
                {
                    "message": "Network outage retried queued messages when I reconnected.",
                    "user_evidence_text": "Carrier outage banner at 14:02 UTC",
                    "evidence_consent_confirmed": True,
                },
                extra_headers=self._uh("alice", "devA1", self.alice_tok),
            )
            self.assertEqual(c_ap, 201, ap)
            self.assertEqual(ap["case_id"], case_id)

            # Also confirm uphold action keeps restriction recorded properly before final override
            c_up, b_up = primary.request(
                "POST",
                f"/v1/mod/cases/{case_id}/action",
                {"action": "uphold", "reason": "Holding pending admin review"},
                token=self.mod_token,
                extra_headers={"X-WAE-Actor-Id": "mod-alex"},
            )
            self.assertEqual(c_up, 200, b_up)
            self.assertGreaterEqual(b_up["enforcement"]["level"], 3)

            # Step 3: Authorized enforcement_admin opens the moderation case
            c_case, detail = primary.request(
                "GET",
                f"/v1/mod/cases/{case_id}",
                token=self.enf_admin_token,
                extra_headers={"X-WAE-Actor-Id": "admin-maya"},
            )
            self.assertEqual(c_case, 200, detail)

            # Step 4: Admin inspects supporting AND contradictory/mitigating evidence + zero-secret device history
            has_supporting = any(not ev.get("mitigating", False) for ev in detail["evidence"])
            has_mitigating = any(bool(ev.get("mitigating", False)) for ev in detail["evidence"])
            self.assertTrue(has_supporting, detail["evidence"])
            self.assertTrue(has_mitigating, detail["evidence"])
            self.assertEqual(len(detail["devices"]), 2)
            by_id = {d["device_id"]: d for d in detail["devices"]}
            self.assertFalse(by_id["devA1"]["revoked"])
            self.assertTrue(by_id["devA2"]["revoked"])
            self.assertEqual(by_id["devA2"]["revoked_reason"], "lost_phone")
            for d in detail["devices"]:
                self.assertNotIn("token_hash", d)
                self.assertNotIn("token_salt", d)

            # Step 5 & 6: Admin classifies case as false_positive and unlocks User A
            c_res, b_res = primary.request(
                "POST",
                f"/v1/mod/cases/{case_id}/action",
                {
                    "action": "restore",
                    "reason": "Verified carrier-outage retry false positive",
                    "clear_prior_events": True,
                },
                token=self.enf_admin_token,
                extra_headers={"X-WAE-Actor-Id": "admin-maya"},
            )
            self.assertEqual(c_res, 200, b_res)
            self.assertEqual(b_res["case"]["classification"], "false_positive")
            self.assertEqual(b_res["case"]["review_status"], "resolved_restored")
            self.assertEqual(b_res["enforcement"]["level"], 0)
            self.assertTrue(b_res["enforcement"]["restored"])

            # Step 7: Override, reason, state_version, and watermark recorded in tamper-evident audit chain
            cleared_before_ms = int(b_res["enforcement"]["cleared_events_before_ms"])
            self.assertGreater(cleared_before_ms, 0)
            self.assertGreaterEqual(int(b_res["enforcement"]["state_version"]), 1)
            c_ver, ver = primary.request("GET", "/v1/mod/audit/verify", token=self.reviewer_token)
            self.assertEqual(c_ver, 200, ver)
            self.assertTrue(ver["valid"], ver)
            override_entries = [
                e for e in primary.app.abuse.audit.list_entries(case_id=case_id)
                if e["action_type"] == "human_override_restore"
            ]
            self.assertEqual(len(override_entries), 1)
            self.assertEqual(override_entries[0]["details"]["cleared_events_before_ms"], cleared_before_ms)
            self.assertEqual(override_entries[0]["details"]["reason"], "Verified carrier-outage retry false positive")

            # Step 8: Replica synchronizes the override
            rep_state = replica.app.abuse.enforcement.get_effective_state("alice")
            self.assertEqual(rep_state["level"], 0)
            self.assertTrue(rep_state["restored"])
            self.assertEqual(int(rep_state["cleared_events_before_ms"]), cleared_before_ms)

            # Step 9 & 10: Restart BOTH primary and replica -> User A remains unlocked on both
            primary.stop()
            replica.stop()
            replica = RunningRelay(replica_cfg)
            primary = RunningRelay(primary_cfg)
            p_after = primary.app.abuse.enforcement.get_effective_state("alice")
            r_after = replica.app.abuse.enforcement.get_effective_state("alice")
            self.assertEqual(p_after["level"], 0)
            self.assertTrue(p_after["restored"])
            self.assertEqual(r_after["level"], 0)
            self.assertTrue(r_after["restored"])

            # Step 11: Re-evaluating old detection events does NOT re-suspend User A
            primary.app.abuse.evaluate_and_update_risk("alice", now_ms=cleared_before_ms + 50)
            self.assertEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 0)

            # Step 12: Genuinely new abuse event after watermark IS detected independently
            t_new = cleared_before_ms + 5000
            primary.app.abuse.behavior.record_event(event_type="signal_burst", username="alice", severity=2.0, created_at_ms=t_new)
            primary.app.abuse.behavior.record_event(event_type="signal_fanout", username="alice", severity=2.0, created_at_ms=t_new)
            primary.app.abuse.behavior.record_event(event_type="signal_contact_flood", username="alice", severity=2.0, created_at_ms=t_new)
            new_risk = primary.app.abuse.evaluate_and_update_risk("alice", now_ms=t_new)
            self.assertGreaterEqual(new_risk.recommended_level, 3)
            self.assertGreaterEqual(primary.app.abuse.enforcement.get_effective_state("alice")["level"], 3)
        finally:
            primary.stop()
            replica.stop()


if __name__ == "__main__":
    unittest.main()
