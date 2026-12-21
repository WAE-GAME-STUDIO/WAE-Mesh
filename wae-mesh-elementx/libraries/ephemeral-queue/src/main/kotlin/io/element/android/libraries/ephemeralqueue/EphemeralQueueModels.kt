/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class AuthChallengeResponse(
    val challenge: String,
    @SerialName("expires_at_ms") val expiresAtMs: Long,
    @SerialName("difficulty_bits") val difficultyBits: Int,
)

@Serializable
data class RegisterDeviceRequest(
    val username: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("auth_token") val authToken: String,
    @SerialName("ack_key") val ackKey: String,
    @SerialName("pow_challenge") val powChallenge: String = "",
    @SerialName("pow_nonce") val powNonce: String = "",
)

@Serializable
data class RegisterDeviceResponse(
    val username: String,
    @SerialName("device_id") val deviceId: String,
    val created: Boolean,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class EnqueueMessageRequest(
    @SerialName("message_id") val messageId: String,
    @SerialName("sender_username") val senderUsername: String,
    @SerialName("sender_device_id") val senderDeviceId: String,
    @SerialName("recipient_username") val recipientUsername: String,
    @SerialName("recipient_device_ids") val recipientDeviceIds: List<String>,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("nonce_b64") val nonceB64: String,
    @SerialName("eph_pubkey_b64") val ephPubKeyB64: String = "",
    @SerialName("ttl_seconds") val ttlSeconds: Int = 7 * 24 * 3600,
)

@Serializable
data class QueuedEnvelope(
    @SerialName("message_id") val messageId: String,
    @SerialName("sender_username") val senderUsername: String,
    @SerialName("sender_device_id") val senderDeviceId: String,
    @SerialName("recipient_username") val recipientUsername: String,
    @SerialName("recipient_device_id") val recipientDeviceId: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
    @SerialName("nonce_b64") val nonceB64: String,
    @SerialName("eph_pubkey_b64") val ephPubKeyB64: String = "",
    @SerialName("ciphertext_sha256") val ciphertextSha256: String,
    @SerialName("created_at_ms") val createdAtMs: Long,
    @SerialName("expires_at_ms") val expiresAtMs: Long,
    @SerialName("delivery_attempts") val deliveryAttempts: Int = 1,
)

@Serializable
data class FetchMessagesResponse(
    val messages: List<QueuedEnvelope>,
    val count: Int,
)

@Serializable
data class AckMessageRequest(
    @SerialName("message_id") val messageId: String,
    @SerialName("recipient_username") val recipientUsername: String,
    @SerialName("recipient_device_id") val recipientDeviceId: String,
    @SerialName("ciphertext_sha256") val ciphertextSha256: String,
    @SerialName("ack_signature_b64") val ackSignatureB64: String,
    @SerialName("ack_timestamp_ms") val ackTimestampMs: Long,
    @SerialName("ack_nonce") val ackNonce: String,
)

@Serializable
data class AckMessageResponse(
    @SerialName("message_id") val messageId: String,
    @SerialName("recipient_device_id") val recipientDeviceId: String,
    val deleted: Boolean,
    val status: String,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class EnqueueDeviceResult(
    @SerialName("message_id") val messageId: String,
    @SerialName("recipient_device_id") val recipientDeviceId: String,
    @SerialName("ciphertext_sha256") val ciphertextSha256: String,
    @SerialName("expires_at_ms") val expiresAtMs: Long,
    val status: String,
)

@Serializable
data class EnqueueMessageResponse(
    val results: List<EnqueueDeviceResult>,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class RelayHealthResponse(
    val status: String,
    @SerialName("storage_backend") val storageBackend: String,
    @SerialName("journal_mode") val journalMode: String,
    @SerialName("pending_messages") val pendingMessages: Int,
    @SerialName("pending_bytes") val pendingBytes: Long,
    @SerialName("utilization_pct") val utilizationPct: Double,
    @SerialName("oldest_pending_age_s") val oldestPendingAgeS: Double,
    @SerialName("replication_enabled") val replicationEnabled: Boolean = false,
    @SerialName("tls_enabled") val tlsEnabled: Boolean = false,
    @SerialName("signed_ack_required") val signedAckRequired: Boolean = true,
    @SerialName("pow_difficulty_bits") val powDifficultyBits: Int = 0,
)

enum class EphemeralDeliveryStatus {
    PENDING_ENCRYPT,
    QUEUED_RELAY,
    RETRY_WAITING,
    DELIVERED_TO_DEVICE,
    PERSISTED_LOCALLY,
    EXPIRED,
    FAILED,
}

data class OutboundQueueRecord(
    val messageId: String,
    val recipientUsername: String,
    val recipientDeviceIds: List<String>,
    val plaintext: ByteArray,
    val ttlSeconds: Int,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val attempts: Int = 0,
    val nextRetryAtMs: Long = createdAtMs,
    val status: EphemeralDeliveryStatus = EphemeralDeliveryStatus.PENDING_ENCRYPT,
    val lastError: String? = null,
)

data class EncryptedPayload(
    val ciphertext: ByteArray,
    val nonce: ByteArray,
    val ephPubKey: ByteArray = ByteArray(0),
)

data class DecryptedIncomingMessage(
    val messageId: String,
    val senderUsername: String,
    val senderDeviceId: String,
    val plaintext: ByteArray,
    val createdAtMs: Long,
)

data class DeliveryCycleReport(
    val fetched: Int,
    val persisted: Int,
    val acknowledged: Int,
    val failed: Int,
)

data class OutboundFlushReport(
    val attempted: Int,
    val queued: Int,
    val rescheduled: Int,
    val expired: Int,
    val failed: Int,
)
