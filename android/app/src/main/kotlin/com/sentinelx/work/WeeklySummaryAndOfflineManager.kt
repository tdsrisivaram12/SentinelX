package com.sentinelx.work

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.sentinelx.data.SentinelEncryptedDatabase
import java.util.concurrent.TimeUnit

/**
 * Offline mode & stale-cache policy (Section 6.6):
 * SentinelX works offline from the cached Ed25519-signed bundle and local rules,
 * and truthfully labels threat data as stale once bundle sync age exceeds 24 hours.
 */
object OfflineCacheFreshnessPolicy {
    const val STALE_THRESHOLD_MS = 24 * 60 * 60 * 1000L // 24 hours

    fun isCacheStale(lastBundleSyncEpochMs: Long, nowEpochMs: Long): Boolean {
        if (lastBundleSyncEpochMs <= 0L) return true
        return (nowEpochMs - lastBundleSyncEpochMs) > STALE_THRESHOLD_MS
    }
}

/**
 * Weekly Summary Notification Worker (Section 6.4):
 * Sends a calm weekly notification reporting the total blocked count over the past 7 days.
 */
class WeeklySummaryWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val now = System.currentTimeMillis()
        val sevenDaysAgo = now - TimeUnit.DAYS.toMillis(7)
        val db = SentinelEncryptedDatabase.getInstance(applicationContext)
        val blockedCount = db.protectionDao().countBlockedSince(sevenDaysAgo)

        postWeeklySummaryNotification(applicationContext, blockedCount)
        return Result.success()
    }

    private fun postWeeklySummaryNotification(context: Context, blockedCount: Int) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "SentinelX Weekly Summary",
                    NotificationManager.IMPORTANCE_DEFAULT
                )
            )
        }
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("Weekly Protection Summary")
            .setContentText("SentinelX blocked $blockedCount dangerous links and downloads this week.")
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIFICATION_ID, notification)
    }

    companion object {
        private const val CHANNEL_ID = "sentinelx_weekly_summary"
        private const val NOTIFICATION_ID = 1099
        private const val UNIQUE_WORK = "sentinelx_weekly_summary_job"

        fun scheduleWeekly(context: Context) {
            val req = PeriodicWorkRequestBuilder<WeeklySummaryWorker>(7, TimeUnit.DAYS).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK,
                ExistingPeriodicWorkPolicy.KEEP,
                req
            )
        }
    }
}
