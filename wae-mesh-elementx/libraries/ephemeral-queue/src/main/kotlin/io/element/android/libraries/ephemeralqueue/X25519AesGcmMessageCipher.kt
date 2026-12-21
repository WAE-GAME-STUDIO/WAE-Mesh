/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import com.google.crypto.tink.subtle.AesGcmJce
import com.google.crypto.tink.subtle.Hkdf
import com.google.crypto.tink.subtle.X25519
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

data class X25519KeyPair(val privateKey: ByteArray, val publicKey: ByteArray)

interface DevicePublicKeyDirectory {
    suspend fun getPublicKey(username: String, deviceId: String): ByteArray?
}

class InMemoryDevicePublicKeyDirectory : DevicePublicKeyDirectory {
    private val keys = ConcurrentHashMap<String, ByteArray>()
    fun put(username: String, deviceId: String, publicKey: ByteArray) {
        require(publicKey.size == 32) { "X25519 public key must be 32 bytes" }
        keys["$username:$deviceId"] = publicKey.copyOf()
    }
    override suspend fun getPublicKey(username: String, deviceId: String): ByteArray? = keys["$username:$deviceId"]?.copyOf()
}

class X25519AesGcmMessageCipher(
    private val ownUsername: String,
    private val ownDeviceId: String,
    private val ownPrivateKey: ByteArray,
    private val publicKeyDirectory: DevicePublicKeyDirectory,
) : MessageCipher {
    private val secureRandom = SecureRandom()

    init {
        require(ownUsername.isNotBlank() && ownDeviceId.isNotBlank())
        require(ownPrivateKey.size == 32) { "X25519 private key must be 32 bytes" }
    }

    override suspend fun encrypt(recipientUsername: String, recipientDeviceId: String, plaintext: ByteArray): EncryptedPayload {
        val recipientPubKey = publicKeyDirectory.getPublicKey(recipientUsername, recipientDeviceId)
            ?: error("Missing X25519 public key for $recipientUsername/$recipientDeviceId; refusing plaintext send")
        require(recipientPubKey.size == 32)
        val ephPrivate = X25519.generatePrivateKey()
        val ephPublic = X25519.publicFromPrivate(ephPrivate)
        val sharedSecret = X25519.computeSharedSecret(ephPrivate, recipientPubKey)
        val info = "WAE_E2EE_V1|$ownUsername|$ownDeviceId|$recipientUsername|$recipientDeviceId".toByteArray(Charsets.UTF_8)
        val aesKey = Hkdf.computeHkdf("HMACSHA256", sharedSecret, ephPublic, info, 32)
        val ciphertext = AesGcmJce(aesKey).encrypt(plaintext, info)
        val headerNonce = ByteArray(12).also { secureRandom.nextBytes(it) }
        ephPrivate.fill(0); sharedSecret.fill(0); aesKey.fill(0)
        return EncryptedPayload(ciphertext, headerNonce, ephPublic)
    }

    override suspend fun decrypt(envelope: QueuedEnvelope, ciphertext: ByteArray, nonce: ByteArray, ephPubKey: ByteArray): ByteArray {
        require(ephPubKey.size == 32)
        val sharedSecret = X25519.computeSharedSecret(ownPrivateKey, ephPubKey)
        val info = "WAE_E2EE_V1|${envelope.senderUsername}|${envelope.senderDeviceId}|$ownUsername|$ownDeviceId".toByteArray(Charsets.UTF_8)
        val aesKey = Hkdf.computeHkdf("HMACSHA256", sharedSecret, ephPubKey, info, 32)
        return try {
            AesGcmJce(aesKey).decrypt(ciphertext, info)
        } finally {
            sharedSecret.fill(0); aesKey.fill(0)
        }
    }

    companion object {
        fun generateDeviceKeyPair(): X25519KeyPair {
            val priv = X25519.generatePrivateKey()
            return X25519KeyPair(priv, X25519.publicFromPrivate(priv))
        }
    }
}
