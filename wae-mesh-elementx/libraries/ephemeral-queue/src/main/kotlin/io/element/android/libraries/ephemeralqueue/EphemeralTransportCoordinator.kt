/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException
import java.util.UUID
import kotlin.math.min

class EphemeralTransportCoordinator(
    private val client: EphemeralQueueClient,
    private val localStore: EphemeralQueueLocalStore,
    private val defaultTtlSeconds: Int = 7 * 24 * 3600,
    private val baseBackoffMs: Long = 2_000L,
    private val maxBackoffMs: Long = 300_000L,
    private val maxSendAttempts: Int = 10,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private val flushMutex = Mutex()
    private val _deliveryStatuses = MutableStateFlow<Map<String, EphemeralDeliveryStatus>>(emptyMap())
    val deliveryStatuses: StateFlow<Map<String, EphemeralDeliveryStatus>> = _deliveryStatuses.asStateFlow()

    suspend fun sendMessage(
        recipientUsername: String,
        recipientDeviceIds: List<String>,
        plaintext: ByteArray,
        messageId: String = UUID.randomUUID().toString(),
        ttlSeconds: Int = defaultTtlSeconds,
    ): Result<EphemeralDeliveryStatus> {
        val now = clockMs()
        val record = OutboundQueueRecord(
            messageId = messageId,
            recipientUsername = recipientUsername,
            recipientDeviceIds = recipientDeviceIds,
            plaintext = plaintext,
            ttlSeconds = ttlSeconds,
            createdAtMs = now,
            expiresAtMs = now + ttlSeconds * 1000L,
            status = EphemeralDeliveryStatus.PENDING_ENCRYPT,
        )
        localStore.upsertOutbound(record)
        refreshStatuses()
        val outcome = attemptSend(record, now)
        refreshStatuses()
        return Result.success(outcome)
    }

    suspend fun flushOutboundQueue(): OutboundFlushReport = flushMutex.withLock {
        val now = clockMs()
        var attempted = 0; var queued = 0; var rescheduled = 0; var expired = 0; var failed = 0
        for (record in localStore.getPendingOutbound(now)) {
            attempted++
            when (attemptSend(record, now)) {
                EphemeralDeliveryStatus.QUEUED_RELAY -> queued++
                EphemeralDeliveryStatus.RETRY_WAITING -> rescheduled++
                EphemeralDeliveryStatus.EXPIRED -> expired++
                EphemeralDeliveryStatus.FAILED -> failed++
                else -> Unit
            }
        }
        refreshStatuses()
        OutboundFlushReport(attempted, queued, rescheduled, expired, failed)
    }

    suspend fun syncIncoming(): Result<DeliveryCycleReport> {
        val result = client.pollAndDeliver { messageId, status -> localStore.updateStatus(messageId, status) }
        refreshStatuses()
        return result
    }

    private suspend fun attemptSend(record: OutboundQueueRecord, nowMs: Long): EphemeralDeliveryStatus {
        if (nowMs >= record.expiresAtMs) {
            localStore.removeOutbound(record.messageId)
            localStore.updateStatus(record.messageId, EphemeralDeliveryStatus.EXPIRED)
            return EphemeralDeliveryStatus.EXPIRED
        }
        val remainingTtl = ((record.expiresAtMs - nowMs) / 1000L).toInt().coerceAtLeast(1)
        val result = client.enqueueEncryptedMessage(record.recipientUsername, record.recipientDeviceIds, record.plaintext, record.messageId, remainingTtl)
        return if (result.isSuccess) {
            localStore.removeOutbound(record.messageId)
            localStore.updateStatus(record.messageId, EphemeralDeliveryStatus.QUEUED_RELAY)
            EphemeralDeliveryStatus.QUEUED_RELAY
        } else {
            val err = result.exceptionOrNull()
            val retryable = err !is RelayHttpException || err.isRetryable
            val nextAttempt = record.attempts + 1
            if (!retryable || nextAttempt >= maxSendAttempts || (err !is IOException && err !is IllegalStateException)) {
                localStore.removeOutbound(record.messageId)
                localStore.updateStatus(record.messageId, EphemeralDeliveryStatus.FAILED)
                EphemeralDeliveryStatus.FAILED
            } else {
                val backoff = min(maxBackoffMs, baseBackoffMs * (1L shl (nextAttempt - 1).coerceIn(0, 16)))
                localStore.upsertOutbound(record.copy(attempts = nextAttempt, nextRetryAtMs = nowMs + backoff, status = EphemeralDeliveryStatus.RETRY_WAITING, lastError = err.message))
                EphemeralDeliveryStatus.RETRY_WAITING
            }
        }
    }

    private suspend fun refreshStatuses() { _deliveryStatuses.value = localStore.getAllStatuses() }
}
