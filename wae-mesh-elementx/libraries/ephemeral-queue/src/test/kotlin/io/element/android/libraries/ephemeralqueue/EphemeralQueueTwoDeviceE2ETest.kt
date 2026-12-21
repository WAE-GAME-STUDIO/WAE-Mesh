/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Test
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class EphemeralQueueTwoDeviceE2ETest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun `enforceHttps rejects plaintext http relay urls by default`() {
        val thrown = runCatching {
            EphemeralQueueConfig(listOf("http://relay.example.com"), "alice", "a1", "alice-token-secret-12345678", "alice-ack-key-secret-123456", enforceHttps = true)
        }.exceptionOrNull()
        assertThat(thrown).isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `pow solver satisfies verifyPow`() {
        val nonce = EphemeralQueueSecurity.solvePow("abcdef0123456789", 8)
        assertThat(EphemeralQueueSecurity.verifyPow("abcdef0123456789", nonce, 8)).isTrue()
    }

    @Test
    fun `X25519AesGcmMessageCipher encrypts per device and fails closed without recipient key`() = runTest {
        val alice = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val bob = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val eve = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val dir = InMemoryDevicePublicKeyDirectory().apply {
            put("alice", "alice-phone", alice.publicKey)
            put("bob", "bob-phone", bob.publicKey)
        }
        val aC = X25519AesGcmMessageCipher("alice", "alice-phone", alice.privateKey, dir)
        val bC = X25519AesGcmMessageCipher("bob", "bob-phone", bob.privateKey, dir)
        val eC = X25519AesGcmMessageCipher("bob", "bob-phone", eve.privateKey, dir)
        val secret = "Real X25519 + HKDF-SHA256 + AES-256-GCM secret!".toByteArray(Charsets.UTF_8)
        val enc = aC.encrypt("bob", "bob-phone", secret)
        val env = QueuedEnvelope("m1", "alice", "alice-phone", "bob", "bob-phone", Base64.getEncoder().encodeToString(enc.ciphertext), Base64.getEncoder().encodeToString(enc.nonce), Base64.getEncoder().encodeToString(enc.ephPubKey), EphemeralQueueSecurity.sha256Hex(enc.ciphertext), 1L, 2L)
        assertThat(bC.decrypt(env, enc.ciphertext, enc.nonce, enc.ephPubKey)).isEqualTo(secret)
        assertThat(runCatching { eC.decrypt(env, enc.ciphertext, enc.nonce, enc.ephPubKey) }.isFailure).isTrue()
        assertThat(runCatching { aC.encrypt("carol", "carol-phone", secret) }.exceptionOrNull()).isInstanceOf(IllegalStateException::class.java)
    }

    @Test
    fun `two-device delivery enforces save-before-ack and signed deletion`() = runTest {
        val queued = ConcurrentHashMap<String, QueuedEnvelope>()
        val acks = AtomicInteger(0)
        val bobPhoneAckKey = "bob-phone-ack-key-secret-12345678"
        val bobPhoneKeys = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val aliceKeys = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val dir = InMemoryDevicePublicKeyDirectory().apply {
            put("alice", "alice-phone", aliceKeys.publicKey)
            put("bob", "bob-phone", bobPhoneKeys.publicKey)
        }
        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(req: RecordedRequest): MockResponse {
                val p = req.requestUrl?.encodedPath.orEmpty()
                return when {
                    req.method == "POST" && p == "/v1/messages" -> {
                        val r = json.decodeFromString<EnqueueMessageRequest>(req.body.readUtf8())
                        val dev = r.recipientDeviceIds.first()
                        val sha = EphemeralQueueSecurity.sha256Hex(Base64.getDecoder().decode(r.ciphertextB64))
                        queued["${r.messageId}:$dev"] = QueuedEnvelope(r.messageId, r.senderUsername, r.senderDeviceId, r.recipientUsername, dev, r.ciphertextB64, r.nonceB64, r.ephPubKeyB64, sha, 1L, 9999999999L)
                        MockResponse().setResponseCode(202).setBody("""{"results":[{"message_id":"${r.messageId}","recipient_device_id":"$dev","ciphertext_sha256":"$sha","expires_at_ms":9999999999,"status":"queued"}],"replica_acks":0}""")
                    }
                    req.method == "GET" && p == "/v1/messages" -> {
                        val dev = req.requestUrl?.queryParameter("device_id").orEmpty()
                        val list = queued.values.filter { it.recipientDeviceId == dev }
                        val body = list.joinToString(",") { """{"message_id":"${it.messageId}","sender_username":"${it.senderUsername}","sender_device_id":"${it.senderDeviceId}","recipient_username":"${it.recipientUsername}","recipient_device_id":"${it.recipientDeviceId}","ciphertext_b64":"${it.ciphertextB64}","nonce_b64":"${it.nonceB64}","eph_pubkey_b64":"${it.ephPubKeyB64}","ciphertext_sha256":"${it.ciphertextSha256}","created_at_ms":${it.createdAtMs},"expires_at_ms":${it.expiresAtMs},"delivery_attempts":1}""" }
                        MockResponse().setResponseCode(200).setBody("""{"messages":[$body],"count":${list.size}}""")
                    }
                    req.method == "POST" && p == "/v1/messages/ack" -> {
                        val obj = json.parseToJsonElement(req.body.readUtf8()).jsonObject
                        val mid = obj["message_id"]!!.jsonPrimitive.content
                        val dev = obj["recipient_device_id"]!!.jsonPrimitive.content
                        val expected = EphemeralQueueSecurity.signAckHmac(bobPhoneAckKey, mid, obj["recipient_username"]!!.jsonPrimitive.content, dev, obj["ciphertext_sha256"]!!.jsonPrimitive.content, obj["ack_timestamp_ms"]!!.jsonPrimitive.content.toLong(), obj["ack_nonce"]!!.jsonPrimitive.content)
                        if (expected != obj["ack_signature_b64"]!!.jsonPrimitive.content) return MockResponse().setResponseCode(401)
                        acks.incrementAndGet()
                        MockResponse().setResponseCode(200).setBody("""{"message_id":"$mid","recipient_device_id":"$dev","deleted":${queued.remove("$mid:$dev") != null},"status":"deleted","replica_acks":0}""")
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start()
        try {
            val url = server.url("/").toString().trimEnd('/')
            val alice = EphemeralQueueClient(
                EphemeralQueueConfig(listOf(url), "alice", "alice-phone", "alice-token-secret-12345678", "alice-ack-key-secret-123456", enforceHttps = false),
                X25519AesGcmMessageCipher("alice", "alice-phone", aliceKeys.privateKey, dir),
                object : DurableLocalMessageSink { override suspend fun persistDurably(message: DecryptedIncomingMessage) = Result.success(Unit) },
            )
            alice.enqueueEncryptedMessage("bob", listOf("bob-phone"), "E2EE save-before-ack".toByteArray(Charsets.UTF_8), "e2e-1").getOrThrow()

            val failSave = AtomicBoolean(true)
            val saved = mutableListOf<String>()
            val bob = EphemeralQueueClient(
                EphemeralQueueConfig(listOf(url), "bob", "bob-phone", "bob-token-secret-1234567890", bobPhoneAckKey, enforceHttps = false),
                X25519AesGcmMessageCipher("bob", "bob-phone", bobPhoneKeys.privateKey, dir),
                object : DurableLocalMessageSink {
                    override suspend fun persistDurably(message: DecryptedIncomingMessage): Result<Unit> {
                        if (failSave.get()) return Result.failure(IllegalStateException("disk error"))
                        saved.add(message.plaintext.toString(Charsets.UTF_8)); return Result.success(Unit)
                    }
                },
            )
            assertThat(bob.pollAndDeliver().getOrThrow().acknowledged).isEqualTo(0)
            assertThat(acks.get()).isEqualTo(0)
            failSave.set(false)
            assertThat(bob.pollAndDeliver().getOrThrow().acknowledged).isEqualTo(1)
            assertThat(saved).containsExactly("E2EE save-before-ack")
            assertThat(queued).isEmpty()
        } finally {
            server.shutdown()
        }
    }
}
