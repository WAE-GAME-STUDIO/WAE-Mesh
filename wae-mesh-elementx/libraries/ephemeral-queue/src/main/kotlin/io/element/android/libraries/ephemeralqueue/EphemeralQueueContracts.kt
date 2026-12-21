/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import java.util.concurrent.ConcurrentHashMap

interface MessageCipher {
    suspend fun encrypt(recipientUsername: String, recipientDeviceId: String, plaintext: ByteArray): EncryptedPayload
    suspend fun decrypt(envelope: QueuedEnvelope, ciphertext: ByteArray, nonce: ByteArray, ephPubKey: ByteArray): ByteArray
}

interface DurableLocalMessageSink {
    suspend fun persistDurably(message: DecryptedIncomingMessage): Result<Unit>
}

interface EphemeralQueueLocalStore {
    suspend fun upsertOutbound(record: OutboundQueueRecord)
    suspend fun getPendingOutbound(nowMs: Long): List<OutboundQueueRecord>
    suspend fun removeOutbound(messageId: String)
    suspend fun updateStatus(messageId: String, status: EphemeralDeliveryStatus)
    suspend fun getStatus(messageId: String): EphemeralDeliveryStatus?
    suspend fun getAllStatuses(): Map<String, EphemeralDeliveryStatus>
}

class InMemoryEphemeralQueueLocalStore : EphemeralQueueLocalStore {
    private val outbound = ConcurrentHashMap<String, OutboundQueueRecord>()
    private val statuses = ConcurrentHashMap<String, EphemeralDeliveryStatus>()

    override suspend fun upsertOutbound(record: OutboundQueueRecord) {
        outbound[record.messageId] = record
        statuses[record.messageId] = record.status
    }

    override suspend fun getPendingOutbound(nowMs: Long): List<OutboundQueueRecord> =
        outbound.values
            .filter {
                (it.status == EphemeralDeliveryStatus.PENDING_ENCRYPT ||
                    it.status == EphemeralDeliveryStatus.RETRY_WAITING) &&
                    it.nextRetryAtMs <= nowMs
            }
            .sortedBy { it.createdAtMs }

    override suspend fun removeOutbound(messageId: String) { outbound.remove(messageId) }
    override suspend fun updateStatus(messageId: String, status: EphemeralDeliveryStatus) { statuses[messageId] = status }
    override suspend fun getStatus(messageId: String): EphemeralDeliveryStatus? = statuses[messageId]
    override suspend fun getAllStatuses(): Map<String, EphemeralDeliveryStatus> = statuses.toMap()
}

data class EphemeralQueueConfig(
    val relayBaseUrls: List<String>,
    val username: String,
    val deviceId: String,
    val deviceAuthToken: String,
    val ed25519AckPrivateKey: ByteArray,
    val enforceHttps: Boolean = true,
    val defaultTtlSeconds: Int = 7 * 24 * 3600,
    val fetchLimit: Int = 50,
    val leaseSeconds: Int = 60,
    val maxAttemptsPerHost: Int = 2,
    val ackClockProvider: () -> Long = System::currentTimeMillis,
) {
    init {
        require(relayBaseUrls.isNotEmpty()) { "At least one relay base URL is required" }
        require(username.isNotBlank() && deviceId.isNotBlank()) { "username and deviceId must not be blank" }
        require(deviceAuthToken.length >= 16) { "deviceAuthToken must be at least 16 characters" }
        require(ed25519AckPrivateKey.size == 32) { "ed25519AckPrivateKey must be 32 bytes" }
        if (enforceHttps) {
            relayBaseUrls.forEach { url ->
                require(url.trim().startsWith("https://", ignoreCase = true)) {
                    "Relay URL must use HTTPS when enforceHttps=true: $url"
                }
            }
        }
    }
}
