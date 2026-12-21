/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import android.content.ContentValues
import android.content.Context
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import io.element.android.libraries.androidutils.crypto.ClientSecret
import io.element.encrypteddb.passphrase.DatabaseSecretProvider
import io.element.encrypteddb.passphrase.RandomDatabaseSecretProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.io.File

class SqlCipherEphemeralQueueStore(
    private val context: Context,
    private val databaseName: String = "waemesh_ephemeral_queue.db",
    private val secretProvider: DatabaseSecretProvider = RandomDatabaseSecretProvider(context, File(context.filesDir, "waemesh_ephemeral_queue.key")),
    private val json: Json = Json { ignoreUnknownKeys = true },
) : DurableLocalMessageSink, EphemeralQueueLocalStore {
    companion object {
        init { System.loadLibrary("sqlcipher") }
    }

    private val helper: SupportSQLiteOpenHelper by lazy {
        val keyBytes = when (val secret = secretProvider.getSecret()) {
            is ClientSecret.RawKey -> secret.bytes.copyOf()
            is ClientSecret.Passphrase -> secret.value.toByteArray(Charsets.UTF_8)
        }
        val factory = SupportOpenHelperFactory(keyBytes)
        val callback = object : SupportSQLiteOpenHelper.Callback(1) {
            override fun onCreate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS incoming_messages (message_id TEXT PRIMARY KEY NOT NULL, sender_username TEXT NOT NULL, sender_device_id TEXT NOT NULL, plaintext BLOB NOT NULL, created_at_ms INTEGER NOT NULL, persisted_at_ms INTEGER NOT NULL)")
                db.execSQL("CREATE TABLE IF NOT EXISTS outbound_queue (message_id TEXT PRIMARY KEY NOT NULL, recipient_username TEXT NOT NULL, recipient_device_ids_json TEXT NOT NULL, plaintext BLOB NOT NULL, ttl_seconds INTEGER NOT NULL, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL, next_retry_at_ms INTEGER NOT NULL, status TEXT NOT NULL, last_error TEXT)")
                db.execSQL("CREATE TABLE IF NOT EXISTS delivery_status (message_id TEXT PRIMARY KEY NOT NULL, status TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)")
            }
            override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        factory.create(SupportSQLiteOpenHelper.Configuration.builder(context).name(databaseName).callback(callback).build())
    }

    override suspend fun persistDurably(message: DecryptedIncomingMessage): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val values = ContentValues().apply {
                    put("message_id", message.messageId)
                    put("sender_username", message.senderUsername)
                    put("sender_device_id", message.senderDeviceId)
                    put("plaintext", message.plaintext)
                    put("created_at_ms", message.createdAtMs)
                    put("persisted_at_ms", System.currentTimeMillis())
                }
                check(db.insert("incoming_messages", android.database.sqlite.SQLiteDatabase.CONFLICT_REPLACE, values) != -1L)
                putStatusLocked(db, message.messageId, EphemeralDeliveryStatus.PERSISTED_LOCALLY)
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    suspend fun listIncomingMessages(): List<DecryptedIncomingMessage> = withContext(Dispatchers.IO) {
        buildList {
            helper.readableDatabase.query("SELECT message_id, sender_username, sender_device_id, plaintext, created_at_ms FROM incoming_messages ORDER BY created_at_ms DESC").use { c ->
                while (c.moveToNext()) add(DecryptedIncomingMessage(c.getString(0), c.getString(1), c.getString(2), c.getBlob(3), c.getLong(4)))
            }
        }
    }

    override suspend fun upsertOutbound(record: OutboundQueueRecord) = withContext(Dispatchers.IO) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            val values = ContentValues().apply {
                put("message_id", record.messageId)
                put("recipient_username", record.recipientUsername)
                put("recipient_device_ids_json", json.encodeToString(record.recipientDeviceIds))
                put("plaintext", record.plaintext)
                put("ttl_seconds", record.ttlSeconds)
                put("created_at_ms", record.createdAtMs)
                put("expires_at_ms", record.expiresAtMs)
                put("attempts", record.attempts)
                put("next_retry_at_ms", record.nextRetryAtMs)
                put("status", record.status.name)
                put("last_error", record.lastError)
            }
            db.insert("outbound_queue", android.database.sqlite.SQLiteDatabase.CONFLICT_REPLACE, values)
            putStatusLocked(db, record.messageId, record.status)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    override suspend fun getPendingOutbound(nowMs: Long): List<OutboundQueueRecord> = withContext(Dispatchers.IO) {
        buildList {
            helper.readableDatabase.query(
                "SELECT message_id, recipient_username, recipient_device_ids_json, plaintext, ttl_seconds, created_at_ms, expires_at_ms, attempts, next_retry_at_ms, status, last_error FROM outbound_queue WHERE (status = ? OR status = ?) AND next_retry_at_ms <= ? ORDER BY created_at_ms ASC",
                arrayOf(EphemeralDeliveryStatus.PENDING_ENCRYPT.name, EphemeralDeliveryStatus.RETRY_WAITING.name, nowMs.toString()),
            ).use { c ->
                while (c.moveToNext()) add(
                    OutboundQueueRecord(c.getString(0), c.getString(1), json.decodeFromString(c.getString(2)), c.getBlob(3), c.getInt(4), c.getLong(5), c.getLong(6), c.getInt(7), c.getLong(8), EphemeralDeliveryStatus.valueOf(c.getString(9)), if (c.isNull(10)) null else c.getString(10))
                )
            }
        }
    }

    override suspend fun removeOutbound(messageId: String) = withContext(Dispatchers.IO) {
        helper.writableDatabase.delete("outbound_queue", "message_id = ?", arrayOf(messageId)); Unit
    }

    override suspend fun updateStatus(messageId: String, status: EphemeralDeliveryStatus) = withContext(Dispatchers.IO) {
        putStatusLocked(helper.writableDatabase, messageId, status)
    }

    override suspend fun getStatus(messageId: String): EphemeralDeliveryStatus? = withContext(Dispatchers.IO) {
        helper.readableDatabase.query("SELECT status FROM delivery_status WHERE message_id = ?", arrayOf(messageId)).use { c ->
            if (c.moveToFirst()) EphemeralDeliveryStatus.valueOf(c.getString(0)) else null
        }
    }

    override suspend fun getAllStatuses(): Map<String, EphemeralDeliveryStatus> = withContext(Dispatchers.IO) {
        linkedMapOf<String, EphemeralDeliveryStatus>().also { out ->
            helper.readableDatabase.query("SELECT message_id, status FROM delivery_status").use { c ->
                while (c.moveToNext()) out[c.getString(0)] = EphemeralDeliveryStatus.valueOf(c.getString(1))
            }
        }
    }

    private fun putStatusLocked(db: SupportSQLiteDatabase, messageId: String, status: EphemeralDeliveryStatus) {
        val values = ContentValues().apply {
            put("message_id", messageId)
            put("status", status.name)
            put("updated_at_ms", System.currentTimeMillis())
        }
        db.insert("delivery_status", android.database.sqlite.SQLiteDatabase.CONFLICT_REPLACE, values)
    }
}
