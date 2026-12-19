package com.sentinelx.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.MasterKey
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.io.File
import java.security.SecureRandom

@Entity(tableName = "blocked_indicators")
data class BlockedIndicatorEntity(
    @PrimaryKey val indicatorKey: String, // e.g. "domain:evil-phish-login.test" or "apk:<sha256>"
    val indicatorType: String,            // "DOMAIN" | "APK_SHA256"
    val displayLabel: String,             // domain or APK filename/package (never query strings)
    val category: String,
    val reason: String,
    val blockedAtEpochMs: Long,
    val retryBlockedCount: Int = 0
)

@Entity(tableName = "trusted_entries")
data class TrustedEntryEntity(
    @PrimaryKey val indicatorKey: String,
    val indicatorType: String,
    val displayLabel: String,
    val addedWithPinAtEpochMs: Long
)

@Entity(tableName = "held_items")
data class HeldItemEntity(
    @PrimaryKey val holdId: String,
    val indicatorKey: String,
    val itemType: String,                 // "LINK" | "APK"
    val displayTarget: String,            // domain or APK name
    val resultTier: String,               // KNOWN_BAD | LIKELY_MALICIOUS | SUSPICIOUS
    val whyDangerous: String,
    val whatTryingToDo: String,
    val quarantinePath: String?,
    val originDeviceName: String,
    val state: String,                    // "HELD" | "BLOCKED" | "ALLOWED_ONCE"
    val createdAtEpochMs: Long,
    val nextReminderAtEpochMs: Long,
    val reminderStage: Int = 0            // 0 -> +1m, >=1 -> +15m intervals
)

@Entity(tableName = "activity_log")
data class ActivityLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val action: String,                   // "HELD" | "BLOCKED" | "ALLOWED_ONCE" | "RETRY_BLOCKED"
    val itemType: String,                 // "LINK" | "APK" | "APP_AUDIT"
    val displayTarget: String,
    val deviceName: String,
    val timestampEpochMs: Long
)

@Dao
interface SentinelProtectionDao {
    @Query("SELECT * FROM blocked_indicators WHERE indicatorKey = :key LIMIT 1")
    suspend fun findBlocked(key: String): BlockedIndicatorEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertBlocked(entity: BlockedIndicatorEntity)

    @Query("UPDATE blocked_indicators SET retryBlockedCount = retryBlockedCount + 1 WHERE indicatorKey = :key")
    suspend fun incrementRetryBlocked(key: String)

    @Query("SELECT * FROM trusted_entries WHERE indicatorKey = :key LIMIT 1")
    suspend fun findTrusted(key: String): TrustedEntryEntity?

    @Query("SELECT * FROM trusted_entries ORDER BY addedWithPinAtEpochMs DESC")
    suspend fun listTrusted(): List<TrustedEntryEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertTrusted(entity: TrustedEntryEntity)

    @Query("DELETE FROM trusted_entries WHERE indicatorKey = :key")
    suspend fun deleteTrusted(key: String)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertHeldItem(entity: HeldItemEntity)

    @Query("SELECT * FROM held_items WHERE holdId = :holdId LIMIT 1")
    suspend fun findHeldById(holdId: String): HeldItemEntity?

    @Query("SELECT * FROM held_items WHERE state = 'HELD' ORDER BY createdAtEpochMs DESC")
    suspend fun listCurrentlyHeld(): List<HeldItemEntity>

    @Insert
    suspend fun insertActivity(entry: ActivityLogEntity)

    @Query("SELECT * FROM activity_log ORDER BY timestampEpochMs DESC LIMIT 200")
    suspend fun listRecentActivity(): List<ActivityLogEntity>

    @Query("SELECT COUNT(*) FROM activity_log WHERE action IN ('BLOCKED', 'RETRY_BLOCKED') AND timestampEpochMs >= :sinceEpochMs")
    suspend fun countBlockedSince(sinceEpochMs: Long): Int
}

@Database(
    entities = [
        BlockedIndicatorEntity::class,
        TrustedEntryEntity::class,
        HeldItemEntity::class,
        ActivityLogEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class SentinelEncryptedDatabase : RoomDatabase() {
    abstract fun protectionDao(): SentinelProtectionDao

    companion object {
        @Volatile
        private var instance: SentinelEncryptedDatabase? = null

        fun getInstance(context: Context): SentinelEncryptedDatabase {
            return instance ?: synchronized(this) {
                instance ?: buildEncryptedDatabase(context).also { instance = it }
            }
        }

        private fun buildEncryptedDatabase(context: Context): SentinelEncryptedDatabase {
            System.loadLibrary("sqlcipher")
            val passphrase = loadOrCreateKeystoreSealedPassphrase(context)
            val factory = SupportOpenHelperFactory(passphrase)
            return Room.databaseBuilder(
                context.applicationContext,
                SentinelEncryptedDatabase::class.java,
                "sentinelx_vault_v2.db"
            )
                .openHelperFactory(factory)
                .fallbackToDestructiveMigration()
                .build()
        }

        private fun loadOrCreateKeystoreSealedPassphrase(context: Context): ByteArray {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val keyFile = File(context.noBackupFilesDir, "db_sqlcipher_key.bin")
            val encryptedFile = EncryptedFile.Builder(
                context,
                keyFile,
                masterKey,
                EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
            ).build()

            return if (keyFile.exists()) {
                encryptedFile.openFileInput().use { it.readBytes() }
            } else {
                val freshKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
                encryptedFile.openFileOutput().use { it.write(freshKey) }
                freshKey
            }
        }
    }
}
