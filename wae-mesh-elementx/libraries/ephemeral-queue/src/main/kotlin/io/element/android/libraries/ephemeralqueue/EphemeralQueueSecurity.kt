/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class Ed25519KeyPairBytes(val privateKey: ByteArray, val publicKey: ByteArray)

object EphemeralQueueSecurity {
    private val secureRandom = SecureRandom()
    private val usernameRegex = Regex("^[a-z0-9](?:[a-z0-9._-]{1,30}[a-z0-9])?$")
    private val reservedUsernames = setOf(
        "admin", "administrator", "root", "system", "support", "security",
        "waemesh", "wae-mesh", "relay", "postmaster", "abuse", "null", "none",
    )

    fun validateUsername(raw: String): Result<String> {
        val trimmed = raw.trim()
        if (trimmed != trimmed.lowercase()) return Result.failure(IllegalArgumentException("Username must be lowercase ASCII only"))
        if (trimmed.length !in 3..32) return Result.failure(IllegalArgumentException("Username must be 3 to 32 characters"))
        if (".." in trimmed) return Result.failure(IllegalArgumentException("Username cannot contain consecutive dots"))
        if (!usernameRegex.matches(trimmed)) return Result.failure(IllegalArgumentException("Use only a-z, 0-9, '.', '_', '-'"))
        if (trimmed in reservedUsernames) return Result.failure(IllegalArgumentException("Username is reserved"))
        return Result.success(trimmed)
    }

    fun generateEd25519KeyPair(): Ed25519KeyPairBytes {
        val pair = Ed25519Sign.KeyPair.newKeyPair()
        return Ed25519KeyPairBytes(pair.privateKey, pair.publicKey)
    }

    fun signEd25519(privateKey: ByteArray, message: ByteArray): String {
        require(privateKey.size == 32) { "Ed25519 private key must be 32 bytes" }
        return Base64.getEncoder().encodeToString(Ed25519Sign(privateKey).sign(message))
    }

    fun verifyEd25519(publicKeyB64: String, message: ByteArray, signatureB64: String): Boolean = runCatching {
        val pub = Base64.getDecoder().decode(publicKeyB64)
        val sig = Base64.getDecoder().decode(signatureB64)
        if (pub.size != 32 || sig.size != 64) return false
        Ed25519Verify(pub).verify(sig, message)
        true
    }.getOrDefault(false)

    fun canonicalAckBytesV2(
        messageId: String,
        recipientUsername: String,
        recipientDeviceId: String,
        ciphertextSha256: String,
        timestampMs: Long,
        nonce: String,
    ): ByteArray = (
        "WAE_ACK_V2|$messageId|$recipientUsername|$recipientDeviceId|" +
            "${ciphertextSha256.lowercase()}|$timestampMs|$nonce"
        ).toByteArray(Charsets.UTF_8)

    fun canonicalDeviceBindingBytesV2(
        username: String,
        deviceId: String,
        x25519PubKeyB64: String,
        ed25519AckPubKeyB64: String,
    ): ByteArray = "WAE_DEVICE_V2|$username|$deviceId|$x25519PubKeyB64|$ed25519AckPubKeyB64".toByteArray(Charsets.UTF_8)

    fun canonicalRevocationBytesV2(
        username: String,
        deviceId: String,
        reason: String,
        timestampMs: Long,
        nonce: String,
    ): ByteArray = "WAE_REVOKE_V2|$username|$deviceId|$reason|$timestampMs|$nonce".toByteArray(Charsets.UTF_8)

    fun signAckEd25519(
        ackPrivateKey: ByteArray,
        messageId: String,
        recipientUsername: String,
        recipientDeviceId: String,
        ciphertextSha256: String,
        timestampMs: Long,
        nonce: String,
    ): String = signEd25519(
        ackPrivateKey,
        canonicalAckBytesV2(messageId, recipientUsername, recipientDeviceId, ciphertextSha256, timestampMs, nonce),
    )

    fun signDeviceBinding(
        rootPrivateKey: ByteArray,
        username: String,
        deviceId: String,
        x25519PubKeyB64: String,
        ed25519AckPubKeyB64: String,
    ): String = signEd25519(
        rootPrivateKey,
        canonicalDeviceBindingBytesV2(username, deviceId, x25519PubKeyB64, ed25519AckPubKeyB64),
    )

    fun signRevocation(
        rootPrivateKey: ByteArray,
        username: String,
        deviceId: String,
        reason: String,
        timestampMs: Long,
        nonce: String,
    ): String = signEd25519(
        rootPrivateKey,
        canonicalRevocationBytesV2(username, deviceId, reason, timestampMs, nonce),
    )

    fun generateRecoveryCodeB64(): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also { secureRandom.nextBytes(it) })

    fun recoveryCommitmentSha256(username: String, recoveryCodeB64: String): String =
        sha256Hex("WAE_RECOVERY_V1|${username.trim().lowercase()}|${recoveryCodeB64.trim()}".toByteArray(Charsets.UTF_8))

    fun formatSafetyNumber(fingerprintHex: String): String =
        fingerprintHex.lowercase().take(48).chunked(4).joinToString(" ")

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
