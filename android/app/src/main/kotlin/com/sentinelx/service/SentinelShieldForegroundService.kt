package com.sentinelx.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.sentinelx.MainActivity
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Persistent foreground service for 24/7 and Scheduled active windows (Section 2).
 * Note: Stopping protection manually from UI always requires the 4-digit PIN first;
 * the notification taps straight into the app rather than offering an unauthenticated "Stop" button.
 */
class SentinelShieldForegroundService : Service() {

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_INTERNAL_VERIFIED_STOP) {
            isRunning.set(false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        isRunning.set(true)
        lastHeartbeatEpochMs = System.currentTimeMillis()
        startForeground(NOTIFICATION_ID, buildCalmPersistentNotification())
        return START_STICKY
    }

    override fun onDestroy() {
        isRunning.set(false)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SentinelX Active Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows truthful background protection status"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildCalmPersistentNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("SentinelX Shield Active")
            .setContentText("Watching links and APK downloads quietly in the background.")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pi)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "sentinelx_shield_status"
        private const val NOTIFICATION_ID = 1001
        const val ACTION_INTERNAL_VERIFIED_STOP = "com.sentinelx.ACTION_INTERNAL_VERIFIED_STOP"

        val isRunning = AtomicBoolean(false)

        @Volatile
        var lastHeartbeatEpochMs: Long = 0L
    }
}
