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
    private val enc = Base64.getEncoder()

    @Test
    fun `enforceHttps rejects plaintext http relay urls by default`() {
        val ackKeys = EphemeralQueueSecurity.generateEd25519KeyPair()
        val thrown = runCatching {
            EphemeralQueueConfig(
                relayBaseUrls = listOf("http://relay.example.com"),
                username = "alice",
                deviceId = "a1",
                deviceAuthToken = "alice-token-secret-12345678",
                ed25519AckPrivateKey = ackKeys.privateKey,
                enforceHttps = true,
            )
        }.exceptionOrNull()
        assertThat(thrown).isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `validateUsername enforces lowercase permanent ASCII rules`() {
        assertThat(EphemeralQueueSecurity.validateUsername("alice_01").isSuccess).isTrue()
        assertThat(EphemeralQueueSecurity.validateUsername("Alice").isFailure).isTrue()
        assertThat(EphemeralQueueSecurity.validateUsername("ab").isFailure).isTrue()
        assertThat(EphemeralQueueSecurity.validateUsername("admin").isFailure).isTrue()
        assertThat(EphemeralQueueSecurity.validateUsername("al..ice").isFailure).isTrue()
    }

    @Test
    fun `pow solver satisfies verifyPow`() {
        val nonce = EphemeralQueueSecurity.solvePow("abcdef0123456789", 8)
        assertThat(EphemeralQueueSecurity.verifyPow("abcdef0123456789", nonce, 8)).isTrue()
    }

    @Test
    fun `verified key trust store rejects unverified peers impersonators and unsigned devices`() = runTest {
        val bobRoot = EphemeralQueueSecurity.generateEd25519KeyPair()
        val malloryRoot = EphemeralQueueSecurity.generateEd25519KeyPair()
        val bobX = X25519AesGcmMessageCipher.generateDeviceKeyPair()
        val bobAck = EphemeralQueueSecurity.generateEd25519KeyPair()
        val bobRootB64 = enc.encodeToString(bobRoot.publicKey)
        val bobXB64 = enc.encodeToString(bobX.publicKey)
        val bobAckB64 = enc.encodeToString(bobAck.publicKey)
        val validSig = EphemeralQueueSecurity.signDeviceBinding(bobRoot.privateKey, "bob", "bob-phone", bobXB64, bobAckB64)
        val bundle = PublicKeyBundleResponse(
            username = "bob",
            identityEd25519PubKeyB64 = bobRootB64,
            identityFingerprintSha256 = EphemeralQueueSecurity.sha256Hex(bobRoot.publicKey),
            devices = listOf(DeviceKeyRecord("bob-phone", bobXB64, EphemeralQueueSecurity.sha256Hex(bobX.publicKey), bobAckB64, validSig, "root_key", 1L)),
        )

        val trust = InMemoryVerifiedKeyTrustStore()
        // Unverified peer must fail closed
        assertThat(trust.verifyBundle(bundle).exceptionOrNull()).isInstanceOf(SecurityException::class.java)
        // Pin genuine root key -> passes
        trust.pinVerifiedIdentity("bob", bobRootB64)
        assertThat(trust.verifyBundle(bundle).getOrThrow()).hasSize(1)
        // Swapped root key (impersonation) -> rejected
        val spoofBundle = bundle.copy(identityEd25519PubKeyB64 = enc.encodeToString(malloryRoot.publicKey))
        assertThat(trust.verifyBundle(spoofBundle).exceptionOrNull()).isInstanceOf(SecurityException::class.java)
        // Unsigned/rogue device -> rejected
        val rogueBundle = bundle.copy(devices = listOf(bundle.devices.first().copy(deviceKeySignatureB64 = "")))
        assertThat(trust.verifyBundle(rogueBundle).exceptionOrNull()).isInstanceOf(SecurityException::class.java)
        // Recovered device requires explicit verification
        val recBundle = bundle.copy(devices = listOf(DeviceKeyRecord("bob-new", bobXB64, EphemeralQueueSecurity.sha256Hex(bobX.publicKey), bobAckB64, "", "recovery_code", 2L)))
        assertThat(trust.verifyBundle(recBundle).exceptionOrNull()).isInstanceOf(SecurityException::class.java)
        trust.markDeviceVerifiedAfterRecovery("bob", "bob-new")
        assertThat(trust.verifyBundle(recBundle).getOrThrow()).hasSize(1)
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
        val encPayload = aC.encrypt("bob", "bob-phone", secret)
        val env = QueuedEnvelope("m1", "alice", "alice-phone", "bob", "bob-phone", enc.encodeToString(encPayload.ciphertext), enc.encodeToString(encPayload.nonce), enc.encodeToString(encPayload.ephPubKey), EphemeralQueueSecurity.sha256Hex(encPayload.ciphertext), 1L, 2L)
        assertThat(bC.decrypt(env, encPayload.ciphertext, encPayload.nonce, encPayload.ephPubKey)).isEqualTo(secret)
        assertThat(runCatching { eC.decrypt(env, encPayload.ciphertext, encPayload.nonce, encPayload.ephPubKey) }.isFailure).isTrue()
        assertThat(runCatching { aC.encrypt("carol", "carol-phone", secret) }.exceptionOrNull()).isInstanceOf(IllegalStateException::class.java)
    }

    @Test
    fun `two-device delivery enforces save-before-ack and Ed25519 signed deletion`() = runTest {
        val queued = ConcurrentHashMap<String, QueuedEnvelope>()
        val acks = AtomicInteger(0)
        val aliceAck = EphemeralQueueSecurity.generateEd25519KeyPair()
        val bobPhoneAck = EphemeralQueueSecurity.generateEd25519KeyPair()
        val bobPhoneAckPubB64 = enc.encodeToString(bobPhoneAck.publicKey)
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
                        val user = obj["recipient_username"]!!.jsonPrimitive.content
                        val dev = obj["recipient_device_id"]!!.jsonPrimitive.content
                        val sha = obj["ciphertext_sha256"]!!.jsonPrimitive.content
                        val ts = obj["ack_timestamp_ms"]!!.jsonPrimitive.content.toLong()
                        val nonce = obj["ack_nonce"]!!.jsonPrimitive.content
                        val sig = obj["ack_signature_b64"]!!.jsonPrimitive.content
                        val msgBytes = EphemeralQueueSecurity.canonicalAckBytesV2(mid, user, dev, sha, ts, nonce)
                        if (!EphemeralQueueSecurity.verifyEd25519(bobPhoneAckPubB64, msgBytes, sig)) return MockResponse().setResponseCode(401)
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
                EphemeralQueueConfig(listOf(url), "alice", "alice-phone", "alice-token-secret-12345678", aliceAck.privateKey, enforceHttps = false),
                X25519AesGcmMessageCipher("alice", "alice-phone", aliceKeys.privateKey, dir),
                object : DurableLocalMessageSink { override suspend fun persistDurably(message: DecryptedIncomingMessage) = Result.success(Unit) },
            )
            alice.enqueueEncryptedMessage("bob", listOf("bob-phone"), "E2EE Ed25519 save-before-ack".toByteArray(Charsets.UTF_8), "e2e-1").getOrThrow()

            val failSave = AtomicBoolean(true)
            val saved = mutableListOf<String>()
            val bob = EphemeralQueueClient(
                EphemeralQueueConfig(listOf(url), "bob", "bob-phone", "bob-token-secret-1234567890", bobPhoneAck.privateKey, enforceHttps = false),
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
            assertThat(saved).containsExactly("E2EE Ed25519 save-before-ack")
            assertThat(queued).isEmpty()
        } finally {
            server.shutdown()
        }
    }
}
