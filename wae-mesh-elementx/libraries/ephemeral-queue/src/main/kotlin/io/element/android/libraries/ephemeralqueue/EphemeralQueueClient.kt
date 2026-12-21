/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.Base64
import java.util.UUID

class RelayHttpException(
    val statusCode: Int,
    val responseBody: String,
    val retryAfterSeconds: Int? = null,
) : IOException("Relay HTTP $statusCode: $responseBody") {
    val isRetryable: Boolean get() = statusCode == 429 || statusCode in 500..599
}

class EphemeralQueueClient(
    private val config: EphemeralQueueConfig,
    private val cipher: MessageCipher,
    private val localSink: DurableLocalMessageSink,
    private val trustStore: VerifiedKeyTrustStore? = null,
    private val httpClient: OkHttpClient = OkHttpClient(),
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    suspend fun health(): Result<RelayHealthResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(Request.Builder().url("$baseUrl/v1/health").get().build()) { raw ->
                json.decodeFromString<RelayHealthResponse>(raw)
            }
        }
    }

    suspend fun fetchChallenge(): Result<AuthChallengeResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(Request.Builder().url("$baseUrl/v1/auth/challenge").get().build()) { raw ->
                json.decodeFromString<AuthChallengeResponse>(raw)
            }
        }
    }

    suspend fun checkUsernameAvailability(username: String): Result<UsernameCheckResponse> = runCatching {
        executeWithFailover { baseUrl ->
            val url = "$baseUrl/v1/identities/check".toHttpUrl().newBuilder()
                .addQueryParameter("username", username)
                .build()
            executeRequest(Request.Builder().url(url).get().build()) { raw ->
                json.decodeFromString<UsernameCheckResponse>(raw)
            }
        }
    }

    suspend fun registerIdentity(
        rootEd25519KeyPair: Ed25519KeyPairBytes,
        x25519PubKeyB64: String,
        ed25519AckPubKeyB64: String,
        recoveryCodeB64: String,
    ): Result<RegisterIdentityResponse> = runCatching {
        val validUser = EphemeralQueueSecurity.validateUsername(config.username).getOrThrow()
        val challenge = fetchChallenge().getOrThrow()
        val powNonce = if (challenge.difficultyBits > 0) {
            withContext(Dispatchers.Default) { EphemeralQueueSecurity.solvePow(challenge.challenge, challenge.difficultyBits) }
        } else {
            ""
        }
        val sig = EphemeralQueueSecurity.signDeviceBinding(
            rootEd25519KeyPair.privateKey, validUser, config.deviceId, x25519PubKeyB64, ed25519AckPubKeyB64,
        )
        val body = RegisterIdentityRequest(
            username = validUser,
            identityEd25519PubKeyB64 = Base64.getEncoder().encodeToString(rootEd25519KeyPair.publicKey),
            recoveryCommitmentSha256 = EphemeralQueueSecurity.recoveryCommitmentSha256(validUser, recoveryCodeB64),
            deviceId = config.deviceId,
            authToken = config.deviceAuthToken,
            x25519PubKeyB64 = x25519PubKeyB64,
            ed25519AckPubKeyB64 = ed25519AckPubKeyB64,
            deviceKeySignatureB64 = sig,
            powChallenge = if (challenge.difficultyBits > 0) challenge.challenge else "",
            powNonce = powNonce,
        )
        executeWithFailover { baseUrl ->
            postJson("$baseUrl/v1/identities/register", json.encodeToString(body), includeAuth = false) { raw ->
                json.decodeFromString<RegisterIdentityResponse>(raw)
            }
        }
    }

    suspend fun registerDevice(
        rootEd25519PrivateKey: ByteArray,
        x25519PubKeyB64: String,
        ed25519AckPubKeyB64: String,
    ): Result<RegisterDeviceResponse> = runCatching {
        val challenge = fetchChallenge().getOrThrow()
        val powNonce = if (challenge.difficultyBits > 0) {
            withContext(Dispatchers.Default) { EphemeralQueueSecurity.solvePow(challenge.challenge, challenge.difficultyBits) }
        } else {
            ""
        }
        val sig = EphemeralQueueSecurity.signDeviceBinding(
            rootEd25519PrivateKey, config.username, config.deviceId, x25519PubKeyB64, ed25519AckPubKeyB64,
        )
        val body = RegisterDeviceRequest(
            username = config.username,
            deviceId = config.deviceId,
            authToken = config.deviceAuthToken,
            x25519PubKeyB64 = x25519PubKeyB64,
            ed25519AckPubKeyB64 = ed25519AckPubKeyB64,
            deviceKeySignatureB64 = sig,
            powChallenge = if (challenge.difficultyBits > 0) challenge.challenge else "",
            powNonce = powNonce,
        )
        executeWithFailover { baseUrl ->
            postJson("$baseUrl/v1/devices/register", json.encodeToString(body), includeAuth = false) { raw ->
                json.decodeFromString<RegisterDeviceResponse>(raw)
            }
        }
    }

    suspend fun fetchVerifiedKeyBundle(username: String): Result<List<DeviceKeyRecord>> = runCatching {
        val store = trustStore ?: throw SecurityException("VerifiedKeyTrustStore is required before fetching peer keys")
        val bundle = executeWithFailover { baseUrl ->
            executeRequest(Request.Builder().url("$baseUrl/v1/keys/${username.trim().lowercase()}").get().build()) { raw ->
                json.decodeFromString<PublicKeyBundleResponse>(raw)
            }
        }
        store.verifyBundle(bundle).getOrThrow()
    }

    suspend fun revokeDevice(
        rootEd25519PrivateKey: ByteArray,
        targetDeviceId: String,
        reason: String = "user_revoked",
    ): Result<RevokeDeviceResponse> = runCatching {
        val ts = config.ackClockProvider()
        val nonce = EphemeralQueueSecurity.randomNonceHex(16)
        val sig = EphemeralQueueSecurity.signRevocation(rootEd25519PrivateKey, config.username, targetDeviceId, reason, ts, nonce)
        val body = RevokeDeviceRequest(config.username, targetDeviceId, reason, ts, nonce, sig)
        executeWithFailover { baseUrl ->
            postJson("$baseUrl/v1/devices/revoke", json.encodeToString(body), includeAuth = false) { raw ->
                json.decodeFromString<RevokeDeviceResponse>(raw)
            }
        }
    }

    suspend fun recoverAccount(
        currentRecoveryCodeB64: String,
        newRecoveryCodeB64: String,
        newDeviceId: String,
        newAuthToken: String,
        newX25519PubKeyB64: String,
        newEd25519AckPubKeyB64: String,
        revokeDeviceIds: List<String> = emptyList(),
        optionalRootPrivateKey: ByteArray? = null,
    ): Result<RecoverIdentityResponse> = runCatching {
        val challenge = fetchChallenge().getOrThrow()
        val powNonce = if (challenge.difficultyBits > 0) {
            withContext(Dispatchers.Default) { EphemeralQueueSecurity.solvePow(challenge.challenge, challenge.difficultyBits) }
        } else {
            ""
        }
        val sig = optionalRootPrivateKey?.let {
            EphemeralQueueSecurity.signDeviceBinding(it, config.username, newDeviceId, newX25519PubKeyB64, newEd25519AckPubKeyB64)
        }.orEmpty()
        val body = RecoverIdentityRequest(
            username = config.username,
            recoveryCommitmentSha256 = EphemeralQueueSecurity.recoveryCommitmentSha256(config.username, currentRecoveryCodeB64),
            newRecoveryCommitmentSha256 = EphemeralQueueSecurity.recoveryCommitmentSha256(config.username, newRecoveryCodeB64),
            newDeviceId = newDeviceId,
            newAuthToken = newAuthToken,
            newX25519PubKeyB64 = newX25519PubKeyB64,
            newEd25519AckPubKeyB64 = newEd25519AckPubKeyB64,
            deviceKeySignatureB64 = sig,
            revokeDeviceIds = revokeDeviceIds,
            powChallenge = if (challenge.difficultyBits > 0) challenge.challenge else "",
            powNonce = powNonce,
        )
        executeWithFailover { baseUrl ->
            postJson("$baseUrl/v1/identities/recover", json.encodeToString(body), includeAuth = false) { raw ->
                json.decodeFromString<RecoverIdentityResponse>(raw)
            }
        }
    }

    suspend fun enqueueEncryptedMessage(
        recipientUsername: String,
        recipientDeviceIds: List<String>,
        plaintext: ByteArray,
        messageId: String = UUID.randomUUID().toString(),
        ttlSeconds: Int = config.defaultTtlSeconds,
    ): Result<EnqueueMessageResponse> = runCatching {
        require(recipientDeviceIds.isNotEmpty()) { "recipientDeviceIds must not be empty" }
        val encoder = Base64.getEncoder()
        val combined = mutableListOf<EnqueueDeviceResult>()
        var minReplicaAcks = Int.MAX_VALUE
        for (targetDevice in recipientDeviceIds) {
            val encrypted = cipher.encrypt(recipientUsername, targetDevice, plaintext)
            require(encrypted.ephPubKey.size == 32) { "Ephemeral X25519 public key must be 32 bytes" }
            val body = EnqueueMessageRequest(
                messageId = messageId,
                senderUsername = config.username,
                senderDeviceId = config.deviceId,
                recipientUsername = recipientUsername,
                recipientDeviceIds = listOf(targetDevice),
                ciphertextB64 = encoder.encodeToString(encrypted.ciphertext),
                nonceB64 = encoder.encodeToString(encrypted.nonce),
                ephPubKeyB64 = encoder.encodeToString(encrypted.ephPubKey),
                ttlSeconds = ttlSeconds,
            )
            val resp = executeWithFailover { baseUrl ->
                postJson("$baseUrl/v1/messages", json.encodeToString(body), includeAuth = true) { raw ->
                    json.decodeFromString<EnqueueMessageResponse>(raw)
                }
            }
            combined.addAll(resp.results)
            if (resp.replicaAcks < minReplicaAcks) minReplicaAcks = resp.replicaAcks
        }
        EnqueueMessageResponse(combined, if (minReplicaAcks == Int.MAX_VALUE) 0 else minReplicaAcks)
    }

    suspend fun pollAndDeliver(
        onStatusChange: suspend (messageId: String, status: EphemeralDeliveryStatus) -> Unit = { _, _ -> },
    ): Result<DeliveryCycleReport> = runCatching {
        val fetched = executeWithFailover { baseUrl ->
            val url = "$baseUrl/v1/messages".toHttpUrl().newBuilder()
                .addQueryParameter("recipient", config.username)
                .addQueryParameter("device_id", config.deviceId)
                .addQueryParameter("limit", config.fetchLimit.toString())
                .addQueryParameter("lease_seconds", config.leaseSeconds.toString())
                .build()
            val req = Request.Builder().url(url).header("Authorization", "Bearer ${config.deviceAuthToken}").get().build()
            executeRequest(req) { resp -> json.decodeFromString<FetchMessagesResponse>(resp) }
        }
        val decoder = Base64.getDecoder()
        var persisted = 0
        var acknowledged = 0
        var failed = 0
        for (env in fetched.messages) {
            try {
                val ciphertext = decoder.decode(env.ciphertextB64)
                val computedSha = EphemeralQueueSecurity.sha256Hex(ciphertext)
                if (!computedSha.equals(env.ciphertextSha256, ignoreCase = true)) {
                    onStatusChange(env.messageId, EphemeralDeliveryStatus.FAILED)
                    failed++
                    continue
                }
                val nonce = decoder.decode(env.nonceB64)
                val ephKey = decoder.decode(env.ephPubKeyB64)
                val plaintext = cipher.decrypt(env, ciphertext, nonce, ephKey)
                val saved = localSink.persistDurably(
                    DecryptedIncomingMessage(env.messageId, env.senderUsername, env.senderDeviceId, plaintext, env.createdAtMs)
                )
                if (saved.isFailure) {
                    onStatusChange(env.messageId, EphemeralDeliveryStatus.RETRY_WAITING)
                    failed++
                    continue
                }
                persisted++
                onStatusChange(env.messageId, EphemeralDeliveryStatus.PERSISTED_LOCALLY)
                val ts = config.ackClockProvider()
                val nc = EphemeralQueueSecurity.randomNonceHex(16)
                val sig = EphemeralQueueSecurity.signAckEd25519(
                    config.ed25519AckPrivateKey, env.messageId, config.username, config.deviceId, computedSha, ts, nc,
                )
                val ackBody = AckMessageRequest(env.messageId, config.username, config.deviceId, computedSha, sig, ts, nc)
                val ackResp = executeWithFailover { baseUrl ->
                    postJson("$baseUrl/v1/messages/ack", json.encodeToString(ackBody), includeAuth = true) { resp ->
                        json.decodeFromString<AckMessageResponse>(resp)
                    }
                }
                if (ackResp.deleted || ackResp.status == "already_deleted") {
                    acknowledged++
                    onStatusChange(env.messageId, EphemeralDeliveryStatus.DELIVERED_TO_DEVICE)
                } else {
                    failed++
                    onStatusChange(env.messageId, EphemeralDeliveryStatus.RETRY_WAITING)
                }
            } catch (_: Throwable) {
                failed++
            }
        }
        DeliveryCycleReport(fetched.messages.size, persisted, acknowledged, failed)
    }

    suspend fun blockUser(blockedUsername: String): Result<BlockActionResponse> = runCatching {
        val target = blockedUsername.trim().lowercase()
        require(target.isNotEmpty() && target != config.username) { "Valid blockedUsername required" }
        val payload = json.encodeToString(BlockUserRequest(target))
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/blocks").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<BlockActionResponse>(raw)
            }
        }
    }

    suspend fun unblockUser(blockedUsername: String): Result<BlockActionResponse> = runCatching {
        val target = blockedUsername.trim().lowercase()
        require(target.isNotEmpty()) { "Valid blockedUsername required" }
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/blocks/$target").delete().build()) { raw ->
                json.decodeFromString<BlockActionResponse>(raw)
            }
        }
    }

    suspend fun listBlocks(): Result<BlockListResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/blocks").get().build()) { raw ->
                json.decodeFromString<BlockListResponse>(raw)
            }
        }
    }

    suspend fun getSafetyPolicy(): Result<SafetyPolicyResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/policy").get().build()) { raw ->
                json.decodeFromString<SafetyPolicyResponse>(raw)
            }
        }
    }

    suspend fun updateSafetyPolicy(
        contactPolicy: String,
        allowUnknownSenders: Boolean,
        allowInvitations: Boolean,
    ): Result<SafetyPolicyResponse> = runCatching {
        val normalized = contactPolicy.trim().lowercase()
        require(normalized in setOf("everyone", "contacts_only", "nobody")) { "Invalid contactPolicy: $contactPolicy" }
        val payload = json.encodeToString(UpdateSafetyPolicyRequest(normalized, allowUnknownSenders, allowInvitations))
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/policy").put(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<SafetyPolicyResponse>(raw)
            }
        }
    }

    suspend fun setPeerPermission(peerUsername: String, permission: String): Result<PeerPermissionResponse> = runCatching {
        val peer = peerUsername.trim().lowercase()
        val perm = permission.trim().lowercase()
        require(peer.isNotEmpty() && perm in setOf("allow", "block", "contact_only")) { "Invalid peer permission" }
        val payload = json.encodeToString(SetPeerPermissionRequest(peer, perm))
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/permissions").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<PeerPermissionResponse>(raw)
            }
        }
    }

    suspend fun sendContactRequest(recipientUsername: String): Result<ContactRequestResponse> = runCatching {
        val recipient = recipientUsername.trim().lowercase()
        require(recipient.isNotEmpty() && recipient != config.username) { "Valid recipientUsername required" }
        val payload = json.encodeToString(ContactRequestPayload(recipient))
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/contact-requests").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<ContactRequestResponse>(raw)
            }
        }
    }

    suspend fun submitReport(
        reportedUsername: String,
        category: String,
        reportedDeviceId: String = "",
        summaryNote: String = "",
        userEvidenceText: String? = null,
        evidenceConsentConfirmed: Boolean = false,
    ): Result<SubmitReportResponse> = runCatching {
        val target = reportedUsername.trim().lowercase()
        val cat = category.trim().lowercase()
        require(target.isNotEmpty() && target != config.username) { "Valid reportedUsername required" }
        require(cat in ValidAbuseReportCategories.ALL) { "Unsupported report category: $category" }
        // Never upload user-selected message evidence without explicit user confirmation.
        if (!userEvidenceText.isNullOrEmpty() && !evidenceConsentConfirmed) {
            throw IllegalArgumentException("Explicit evidenceConsentConfirmed=true is required to attach selected message evidence")
        }
        val payload = json.encodeToString(
            SubmitReportRequest(
                reportedUsername = target,
                category = cat,
                reportedDeviceId = reportedDeviceId.trim(),
                summaryNote = summaryNote.trim(),
                userEvidenceText = userEvidenceText,
                evidenceConsentConfirmed = evidenceConsentConfirmed,
            )
        )
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/reports").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<SubmitReportResponse>(raw)
            }
        }
    }

    suspend fun getOwnReportStatus(reportId: String): Result<OwnReportStatusResponse> = runCatching {
        val id = reportId.trim()
        require(id.isNotEmpty()) { "reportId required" }
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/reports/$id").get().build()) { raw ->
                json.decodeFromString<OwnReportStatusResponse>(raw)
            }
        }
    }

    suspend fun getRestrictionStatus(): Result<EnforcementStateResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/restrictions").get().build()) { raw ->
                json.decodeFromString<EnforcementStateResponse>(raw)
            }
        }
    }

    /** Convenience alias for refreshing local account permissions after an unlock or expiry. */
    suspend fun refreshAccountPermissions(): Result<EnforcementStateResponse> = getRestrictionStatus()

    suspend fun submitAppeal(
        message: String,
        userEvidenceText: String? = null,
        evidenceConsentConfirmed: Boolean = false,
    ): Result<SubmitAppealResponse> = runCatching {
        val clean = message.trim()
        require(clean.isNotEmpty()) { "Appeal message required" }
        if (!userEvidenceText.isNullOrEmpty() && !evidenceConsentConfirmed) {
            throw IllegalArgumentException("Explicit evidenceConsentConfirmed=true is required to attach appeal evidence")
        }
        val payload = json.encodeToString(
            SubmitAppealRequest(
                message = clean,
                userEvidenceText = userEvidenceText,
                evidenceConsentConfirmed = evidenceConsentConfirmed,
            )
        )
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/appeals").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<SubmitAppealResponse>(raw)
            }
        }
    }

    suspend fun listOwnAppeals(): Result<AppealListResponse> = runCatching {
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/appeals").get().build()) { raw ->
                json.decodeFromString<AppealListResponse>(raw)
            }
        }
    }

    suspend fun getAppealStatus(appealId: String): Result<SubmitAppealResponse> = runCatching {
        val id = appealId.trim()
        require(id.isNotEmpty()) { "appealId required" }
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/appeals/$id").get().build()) { raw ->
                json.decodeFromString<SubmitAppealResponse>(raw)
            }
        }
    }

    suspend fun submitAppealInfo(
        appealId: String,
        message: String,
        userEvidenceText: String? = null,
        evidenceConsentConfirmed: Boolean = false,
    ): Result<SubmitAppealResponse> = runCatching {
        val id = appealId.trim()
        val clean = message.trim()
        require(id.isNotEmpty()) { "appealId required" }
        require(clean.isNotEmpty()) { "Additional information message required" }
        if (!userEvidenceText.isNullOrEmpty() && !evidenceConsentConfirmed) {
            throw IllegalArgumentException("Explicit evidenceConsentConfirmed=true is required to attach additional evidence")
        }
        val payload = json.encodeToString(
            SubmitAppealInfoRequest(
                message = clean,
                userEvidenceText = userEvidenceText,
                evidenceConsentConfirmed = evidenceConsentConfirmed,
            )
        )
        executeWithFailover { baseUrl ->
            executeRequest(authorizedSafetyBuilder("$baseUrl/v1/safety/appeals/$id/info").post(payload.toRequestBody(jsonMediaType)).build()) { raw ->
                json.decodeFromString<SubmitAppealResponse>(raw)
            }
        }
    }

    private fun authorizedSafetyBuilder(url: String): Request.Builder =
        Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.deviceAuthToken}")
            .header("X-WAE-Username", config.username)
            .header("X-WAE-Device-Id", config.deviceId)

    private suspend fun <T> executeWithFailover(block: suspend (String) -> T): T {
        var lastError: Throwable? = null
        for (rawBase in config.relayBaseUrls) {
            val baseUrl = rawBase.trimEnd('/')
            repeat(config.maxAttemptsPerHost) {
                try {
                    return block(baseUrl)
                } catch (httpErr: RelayHttpException) {
                    lastError = httpErr
                    if (!httpErr.isRetryable) throw httpErr
                } catch (t: IOException) {
                    lastError = t
                }
            }
        }
        throw lastError ?: IOException("All ephemeral queue relays unreachable")
    }

    private suspend fun <T> postJson(url: String, payload: String, includeAuth: Boolean, parser: (String) -> T): T {
        val builder = Request.Builder().url(url).post(payload.toRequestBody(jsonMediaType))
        if (includeAuth) builder.header("Authorization", "Bearer ${config.deviceAuthToken}")
        return executeRequest(builder.build(), parser)
    }

    private suspend fun <T> executeRequest(request: Request, parser: (String) -> T): T =
        withContext(Dispatchers.IO) {
            httpClient.newCall(request).execute().use { response ->
                val bodyStr = response.body.string()
                if (!response.isSuccessful) {
                    val retryAfter = response.header("Retry-After")?.trim()?.toIntOrNull()
                    throw RelayHttpException(response.code, bodyStr, retryAfter)
                }
                parser(bodyStr)
            }
        }
}
