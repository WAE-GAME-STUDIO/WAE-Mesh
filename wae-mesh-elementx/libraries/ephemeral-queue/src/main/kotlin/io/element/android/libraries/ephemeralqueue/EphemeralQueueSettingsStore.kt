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

@Serializable
data class EphemeralQueueSettings(
    val enabled: Boolean = false,
    val relayBaseUrls: List<String> = emptyList(),
    val username: String = "",
    val deviceId: String = "",
    val deviceAuthToken: String = "",
    val ownEd25519AckPrivateKeyB64: String = "",
    val ownEd25519AckPublicKeyB64: String = "",
    val ownX25519PrivateKeyB64: String = "",
    val ownX25519PublicKeyB64: String = "",
    val peerPublicKeysB64: Map<String, String> = emptyMap(),
) {
    fun isReadyForLiveTransport(): Boolean = enabled && relayBaseUrls.isNotEmpty() &&
        relayBaseUrls.all { it.trim().startsWith("https://", ignoreCase = true) } &&
        username.isNotBlank() && deviceId.isNotBlank() &&
        deviceAuthToken.length >= 16 &&
        ownEd25519AckPrivateKeyB64.isNotBlank() && ownEd25519AckPublicKeyB64.isNotBlank() &&
        ownX25519PrivateKeyB64.isNotBlank() && ownX25519PublicKeyB64.isNotBlank()

    fun toPeerKeyDirectory(): DevicePublicKeyDirectory {
        val dir = InMemoryDevicePublicKeyDirectory()
        val dec = Base64.getDecoder()
        for ((compoundId, pubB64) in peerPublicKeysB64) {
            val parts = compoundId.split(":", limit = 2)
            if (parts.size == 2) runCatching { dec.decode(pubB64) }.getOrNull()?.takeIf { it.size == 32 }?.let { dir.put(parts[0], parts[1], it) }
        }
        return dir
    }
}

class EphemeralQueueSettingsStore(
    private val context: Context,
    private val file: File = File(context.filesDir, "waemesh_ephemeral_settings.enc"),
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    suspend fun load(): EphemeralQueueSettings = withContext(Dispatchers.IO) {
        if (!file.exists()) return@withContext EphemeralQueueSettings()
        runCatching {
            val bytes = EncryptedFile(context, file).openFileInput().use { it.readBytes() }
            json.decodeFromString<EphemeralQueueSettings>(bytes.toString(Charsets.UTF_8))
        }.getOrDefault(EphemeralQueueSettings())
    }

    suspend fun save(settings: EphemeralQueueSettings) = withContext(Dispatchers.IO) {
        val encoded = json.encodeToString(settings).toByteArray(Charsets.UTF_8)
        EncryptedFile(context, file).openFileOutput().use { it.write(encoded) }
    }
}
