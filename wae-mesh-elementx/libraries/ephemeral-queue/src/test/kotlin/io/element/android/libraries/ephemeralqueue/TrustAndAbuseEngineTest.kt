/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Test

class TrustAndAbuseEngineTest {
    private fun createClient(serverUrl: String, maxAttempts: Int = 1): EphemeralQueueClient {
        val ackKeys = EphemeralQueueSecurity.generateEd25519KeyPair()
        val config = EphemeralQueueConfig(
            relayBaseUrls = listOf(serverUrl),
            username = "alice",
            deviceId = "devA1",
            deviceAuthToken = "alice-device-token-1234567890",
            ed25519AckPrivateKey = ackKeys.privateKey,
            enforceHttps = false,
            maxAttemptsPerHost = maxAttempts,
        )
        val noOpCipher = object : MessageCipher {
            override suspend fun encrypt(recipientUsername: String, recipientDeviceId: String, plaintext: ByteArray): EncryptedPayload =
                error("not used in safety API test")
            override suspend fun decrypt(envelope: QueuedEnvelope, ciphertext: ByteArray, nonce: ByteArray, ephPubKey: ByteArray): ByteArray =
                error("not used in safety API test")
        }
        val noOpSink = object : DurableLocalMessageSink {
            override suspend fun persistDurably(message: DecryptedIncomingMessage): Result<Unit> = Result.success(Unit)
        }
        return EphemeralQueueClient(config = config, cipher = noOpCipher, localSink = noOpSink)
    }

    @Test
    fun `submitReport rejects evidence locally without explicit consent`() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val client = createClient(server.url("/").toString())
            val res = client.submitReport(
                reportedUsername = "bob",
                category = "scam",
                userEvidenceText = "Suspicious link",
                evidenceConsentConfirmed = false,
            )
            assertThat(res.isFailure).isTrue()
            assertThat(res.exceptionOrNull()).isInstanceOf(IllegalArgumentException::class.java)
            assertThat(server.requestCount).isEqualTo(0)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `block unblock policy report and appeal serialize against relay endpoints`() = runTest {
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                if (request.getHeader("X-WAE-Username") != "alice" || request.getHeader("X-WAE-Device-Id") != "devA1") {
                    return MockResponse().setResponseCode(401).setBody("""{"error":"missing identity headers"}""")
                }
                return when {
                    request.method == "POST" && path == "/v1/safety/blocks" ->
                        MockResponse().setResponseCode(200).setBody("""{"owner":"alice","blocked_username":"bob","blocked":true,"replica_acks":1}""")
                    request.method == "GET" && path == "/v1/safety/blocks" ->
                        MockResponse().setResponseCode(200).setBody("""{"blocks":[{"blocked_username":"bob","created_at_ms":1700000000000}]}""")
                    request.method == "DELETE" && path == "/v1/safety/blocks/bob" ->
                        MockResponse().setResponseCode(200).setBody("""{"owner":"alice","blocked_username":"bob","blocked":false,"replica_acks":1}""")
                    request.method == "PUT" && path == "/v1/safety/policy" ->
                        MockResponse().setResponseCode(200).setBody("""{"username":"alice","contact_policy":"contacts_only","allow_unknown_senders":false,"allow_invitations":true,"replica_acks":0}""")
                    request.method == "POST" && path == "/v1/safety/reports" ->
                        MockResponse().setResponseCode(201).setBody("""{"report_id":"rep-123","reported_username":"bob","category":"scam","status":"open","case_id":"WAE-1002","has_user_submitted_evidence":true,"expires_at_ms":1702592000000}""")
                    request.method == "GET" && path == "/v1/safety/reports/rep-123" ->
                        MockResponse().setResponseCode(200).setBody("""{"report_id":"rep-123","reported_username":"bob","category":"scam","status":"open","status_message":"Your report has been received and is awaiting moderator review.","created_at_ms":1700000000000,"updated_at_ms":1700000000000,"expires_at_ms":1702592000000}""")
                    request.method == "GET" && path == "/v1/safety/restrictions" ->
                        MockResponse().setResponseCode(200).setBody("""{"username":"alice","level":2,"level_label":"messaging_cooldown","reason":"Temporary cooldown","case_id":"WAE-1001","appeal_status":"none","actor_type":"system","origin":"AUTOMATED","set_at_ms":1700000000000,"expires_at_ms":1700000300000,"restored":false}""")
                    request.method == "POST" && path == "/v1/safety/appeals" ->
                        MockResponse().setResponseCode(201).setBody("""{"appeal_id":"app-456","case_id":"WAE-1001","username":"alice","enforcement_level":2,"message":"False positive","has_user_submitted_evidence":true,"evidence_consent_confirmed":true,"additional_info":[],"status":"open","decision_note":"","created_at_ms":1700000000000,"updated_at_ms":1700000000000,"expires_at_ms":1702592000000}""")
                    request.method == "GET" && path == "/v1/safety/appeals" ->
                        MockResponse().setResponseCode(200).setBody("""{"appeals":[{"appeal_id":"app-456","case_id":"WAE-1001","username":"alice","enforcement_level":2,"message":"False positive","status":"needs_more_info"}]}""")
                    request.method == "GET" && path == "/v1/safety/appeals/app-456" ->
                        MockResponse().setResponseCode(200).setBody("""{"appeal_id":"app-456","case_id":"WAE-1001","username":"alice","enforcement_level":2,"message":"False positive","status":"needs_more_info","decision_note":"Please share context"}""")
                    request.method == "POST" && path == "/v1/safety/appeals/app-456/info" ->
                        MockResponse().setResponseCode(200).setBody("""{"appeal_id":"app-456","case_id":"WAE-1001","username":"alice","enforcement_level":2,"message":"False positive","additional_info":[{"timestamp_ms":1700000010000,"message":"Airplane mode retry","has_evidence":false}],"status":"open"}""")
                    else -> MockResponse().setResponseCode(404).setBody("""{"error":"Not found"}""")
                }
            }
        }
        server.start()
        try {
            val client = createClient(server.url("/").toString())
            assertThat(client.blockUser("bob").getOrThrow().blocked).isTrue()
            assertThat(client.listBlocks().getOrThrow().blocks).hasSize(1)
            assertThat(client.unblockUser("bob").getOrThrow().blocked).isFalse()
            assertThat(client.updateSafetyPolicy("contacts_only", allowUnknownSenders = false, allowInvitations = true).getOrThrow().contactPolicy).isEqualTo("contacts_only")
            val rep = client.submitReport(
                reportedUsername = "bob",
                category = "scam",
                userEvidenceText = "spam link",
                evidenceConsentConfirmed = true,
            ).getOrThrow()
            assertThat(rep.hasUserSubmittedEvidence).isTrue()
            assertThat(rep.caseId).isEqualTo("WAE-1002")
            val repStatus = client.getOwnReportStatus(rep.reportId).getOrThrow()
            assertThat(repStatus.status).isEqualTo("open")
            assertThat(repStatus.statusMessage).contains("awaiting moderator review")
            val rest = client.refreshAccountPermissions().getOrThrow()
            assertThat(rest.level).isEqualTo(2)
            assertThat(rest.caseId).isEqualTo("WAE-1001")
            assertThat(rest.origin).isEqualTo("AUTOMATED")
            assertThat(rest.isRestricted).isTrue()
            assertThat(rest.humanReadableNotice()).contains("Temporary")

            // Consent gate on appeal evidence
            val deniedAppeal = client.submitAppeal("Oops", userEvidenceText = "proof", evidenceConsentConfirmed = false)
            assertThat(deniedAppeal.isFailure).isTrue()
            assertThat(deniedAppeal.exceptionOrNull()).isInstanceOf(IllegalArgumentException::class.java)

            val ap = client.submitAppeal("False positive", userEvidenceText = "proof", evidenceConsentConfirmed = true).getOrThrow()
            assertThat(ap.appealId).isEqualTo("app-456")
            assertThat(ap.caseId).isEqualTo("WAE-1001")
            assertThat(client.listOwnAppeals().getOrThrow().appeals).hasSize(1)
            assertThat(client.getAppealStatus("app-456").getOrThrow().status).isEqualTo("needs_more_info")
            val infoResp = client.submitAppealInfo("app-456", "Airplane mode retry").getOrThrow()
            assertThat(infoResp.additionalInfo).hasSize(1)
            assertThat(infoResp.status).isEqualTo("open")
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun `http 429 parses Retry-After into RelayHttpException`() = runTest {
        val server = MockWebServer()
        server.enqueue(
            MockResponse()
                .setResponseCode(429)
                .addHeader("Retry-After", "45")
                .setBody("""{"error":"Rate limit exceeded","scope":"msg_burst_10s","retry_after_seconds":45}""")
        )
        server.start()
        try {
            val client = createClient(server.url("/").toString(), maxAttempts = 1)
            val err = client.sendContactRequest("bob").exceptionOrNull()
            assertThat(err).isInstanceOf(RelayHttpException::class.java)
            val httpErr = err as RelayHttpException
            assertThat(httpErr.statusCode).isEqualTo(429)
            assertThat(httpErr.retryAfterSeconds).isEqualTo(45)
            assertThat(httpErr.isRetryable).isTrue()
        } finally {
            server.shutdown()
        }
    }
}
