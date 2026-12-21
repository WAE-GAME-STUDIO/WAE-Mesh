/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import android.content.Context
import io.element.encrypteddb.crypto.EncryptedFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

@Serializable
data class PinnedPeerIdentity(
    val username: String,
    val identityEd25519PubKeyB64: String,
    val identityFingerprintSha256: String,
    val verifiedDeviceIds: Set<String> = emptySet(),
    val pinnedAtMs: Long = System.currentTimeMillis(),
)

/**
 * Fails closed: never allows encrypting to an unverified identity or an unsigned/recovered device
 * unless explicitly verified by the user.
 */
interface VerifiedKeyTrustStore {
    suspend fun pinVerifiedIdentity(username: String, identityEd25519PubKeyB64: String)
    suspend fun markDeviceVerifiedAfterRecovery(username: String, deviceId: String)
    suspend fun getPinnedIdentity(username: String): PinnedPeerIdentity?
    suspend fun verifyBundle(bundle: PublicKeyBundleResponse): Result<List<DeviceKeyRecord>>
}

class InMemoryVerifiedKeyTrustStore : VerifiedKeyTrustStore {
    private val pinned = ConcurrentHashMap<String, PinnedPeerIdentity>()

    override suspend fun pinVerifiedIdentity(username: String, identityEd25519PubKeyB64: String) {
        val raw = Base64.getDecoder().decode(identityEd25519PubKeyB64)
        require(raw.size == 32) { "Root Ed25519 identity key must be 32 bytes" }
        val key = username.trim().lowercase()
        pinned[key] = PinnedPeerIdentity(key, identityEd25519PubKeyB64, EphemeralQueueSecurity.sha256Hex(raw))
    }

    override suspend fun markDeviceVerifiedAfterRecovery(username: String, deviceId: String) {
        val key = username.trim().lowercase()
        val cur = pinned[key] ?: error("Pin $key's root identity before verifying a recovered device")
        pinned[key] = cur.copy(verifiedDeviceIds = cur.verifiedDeviceIds + deviceId)
    }

    override suspend fun getPinnedIdentity(username: String): PinnedPeerIdentity? =
        pinned[username.trim().lowercase()]

    override suspend fun verifyBundle(bundle: PublicKeyBundleResponse): Result<List<DeviceKeyRecord>> =
        verifyBundleAgainstPin(getPinnedIdentity(bundle.username), bundle)
}

class EncryptedFileVerifiedKeyTrustStore(
    private val context: Context,
    private val file: File = File(context.filesDir, "waemesh_verified_keys.enc"),
    private val json: Json = Json { ignoreUnknownKeys = true },
) : VerifiedKeyTrustStore {
    private suspend fun loadAll(): MutableMap<String, PinnedPeerIdentity> = withContext(Dispatchers.IO) {
        if (!file.exists()) return@withContext mutableMapOf()
        runCatching {
            val raw = EncryptedFile(context, file).openFileInput().use { it.readBytes() }.toString(Charsets.UTF_8)
            json.decodeFromString<Map<String, PinnedPeerIdentity>>(raw).toMutableMap()
        }.getOrDefault(mutableMapOf())
    }

    private suspend fun saveAll(map: Map<String, PinnedPeerIdentity>) = withContext(Dispatchers.IO) {
        val bytes = json.encodeToString(map).toByteArray(Charsets.UTF_8)
        EncryptedFile(context, file).openFileOutput().use { it.write(bytes) }
    }

    override suspend fun pinVerifiedIdentity(username: String, identityEd25519PubKeyB64: String) {
        val raw = Base64.getDecoder().decode(identityEd25519PubKeyB64)
        require(raw.size == 32) { "Root Ed25519 identity key must be 32 bytes" }
        val key = username.trim().lowercase()
        val map = loadAll()
        map[key] = PinnedPeerIdentity(key, identityEd25519PubKeyB64, EphemeralQueueSecurity.sha256Hex(raw))
        saveAll(map)
    }

    override suspend fun markDeviceVerifiedAfterRecovery(username: String, deviceId: String) {
        val key = username.trim().lowercase()
        val map = loadAll()
        val cur = map[key] ?: error("Pin $key's root identity before verifying a recovered device")
        map[key] = cur.copy(verifiedDeviceIds = cur.verifiedDeviceIds + deviceId)
        saveAll(map)
    }

    override suspend fun getPinnedIdentity(username: String): PinnedPeerIdentity? =
        loadAll()[username.trim().lowercase()]

    override suspend fun verifyBundle(bundle: PublicKeyBundleResponse): Result<List<DeviceKeyRecord>> =
        verifyBundleAgainstPin(getPinnedIdentity(bundle.username), bundle)
}

internal fun verifyBundleAgainstPin(
    pin: PinnedPeerIdentity?,
    bundle: PublicKeyBundleResponse,
): Result<List<DeviceKeyRecord>> = runCatching {
    if (pin == null) {
        throw SecurityException("Unverified peer '${bundle.username}'; verify safety number before sending")
    }
    if (pin.identityEd25519PubKeyB64 != bundle.identityEd25519PubKeyB64) {
        throw SecurityException("CRITICAL: Root identity key changed for '${bundle.username}'! Possible impersonation.")
    }
    val verified = mutableListOf<DeviceKeyRecord>()
    for (dev in bundle.devices) {
        val sigOk = dev.deviceKeySignatureB64.isNotBlank() && EphemeralQueueSecurity.verifyEd25519(
            pin.identityEd25519PubKeyB64,
            EphemeralQueueSecurity.canonicalDeviceBindingBytesV2(
                username = bundle.username,
                deviceId = dev.deviceId,
                x25519PubKeyB64 = dev.x25519PubKeyB64,
                ed25519AckPubKeyB64 = dev.ed25519AckPubKeyB64,
            ),
            dev.deviceKeySignatureB64,
        )
        val explicitlyRecovered = dev.authorizedBy == "recovery_code" && dev.deviceId in pin.verifiedDeviceIds
        if (!sigOk && !explicitlyRecovered) {
            throw SecurityException("Device '${dev.deviceId}' for '${bundle.username}' is NOT verified; refusing to encrypt")
        }
        verified.add(dev)
    }
    verified
}
