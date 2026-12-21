/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object EphemeralQueueSecurity {
    private val secureRandom = SecureRandom()

    fun canonicalAckString(
        messageId: String,
        recipientUsername: String,
        recipientDeviceId: String,
        ciphertextSha256: String,
        timestampMs: Long,
        nonce: String,
    ): String {
        return "WAE_ACK_V1|$messageId|$recipientUsername|$recipientDeviceId|" +
            "${ciphertextSha256.lowercase()}|$timestampMs|$nonce"
    }

    fun signAckHmac(
        ackKey: String,
        messageId: String,
        recipientUsername: String,
        recipientDeviceId: String,
        ciphertextSha256: String,
        timestampMs: Long,
        nonce: String,
    ): String {
        val msg = canonicalAckString(
            messageId = messageId,
            recipientUsername = recipientUsername,
            recipientDeviceId = recipientDeviceId,
            ciphertextSha256 = ciphertextSha256,
            timestampMs = timestampMs,
            nonce = nonce,
        ).toByteArray(Charsets.UTF_8)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(ackKey.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return Base64.getEncoder().encodeToString(mac.doFinal(msg))
    }

    fun sha256Hex(bytes: ByteArray): String = toLowerHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun randomNonceHex(numBytes: Int = 16): String = toLowerHex(ByteArray(numBytes).also { secureRandom.nextBytes(it) })

    fun countLeadingZeroBits(digest: ByteArray): Int {
        var count = 0
        for (b in digest) {
            val v = b.toInt() and 0xFF
            if (v == 0) {
                count += 8
            } else {
                for (bit in 7 downTo 0) {
                    if ((v and (1 shl bit)) != 0) return count
                    count++
                }
            }
        }
        return count
    }

    fun verifyPow(challenge: String, nonce: String, difficultyBits: Int): Boolean {
        if (difficultyBits <= 0) return true
        if (challenge.isBlank() || nonce.isBlank()) return false
        val digest = MessageDigest.getInstance("SHA-256").digest("$challenge:$nonce".toByteArray(Charsets.UTF_8))
        return countLeadingZeroBits(digest) >= difficultyBits
    }

    fun solvePow(challenge: String, difficultyBits: Int): String {
        if (difficultyBits <= 0) return ""
        var i = 0L
        while (true) {
            val cand = i.toString()
            if (verifyPow(challenge, cand, difficultyBits)) return cand
            i++
        }
    }

    private fun toLowerHex(bytes: ByteArray): String {
        val alphabet = "0123456789abcdef"
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = alphabet[v ushr 4]
            chars[i * 2 + 1] = alphabet[v and 0x0F]
        }
        return String(chars)
    }
}
