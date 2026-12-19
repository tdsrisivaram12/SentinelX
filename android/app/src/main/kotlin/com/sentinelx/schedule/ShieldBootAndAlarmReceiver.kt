package com.sentinelx.schedule

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.sentinelx.SentinelApplication
import java.time.ZonedDateTime
import java.util.concurrent.TimeUnit

class AndroidExactAlarmScheduler(private val context: Context) : ExactAlarmScheduler {

    override fun scheduleNextTransition(
        triggerAtEpochMillis: Long,
        transitionType: ScheduleTransitionType
    ) {
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        val intent = Intent(context, ShieldBootAndAlarmReceiver::class.java).apply {
            action = ACTION_SCHEDULE_TRANSITION
            putExtra(EXTRA_TRANSITION_TYPE, transitionType.name)
        }
        val pi = PendingIntent.getBroadcast(
            context,
            REQUEST_CODE_TRANSITION,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val canExact = Build.VERSION.SDK_INT < Build.VERSION_CODES.S || alarmManager.canScheduleExactAlarms()
        if (canExact) {
            alarmManager.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, triggerAtEpochMillis, pi)
        } else {
            alarmManager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, triggerAtEpochMillis, pi)
        }
    }

    override fun cancelScheduledTransitions() {
        val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
        val intent = Intent(context, ShieldBootAndAlarmReceiver::class.java).apply {
            action = ACTION_SCHEDULE_TRANSITION
        }
        val pi = PendingIntent.getBroadcast(
            context,
            REQUEST_CODE_TRANSITION,
            intent,
            PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
        )
        if (pi != null) {
            alarmManager.cancel(pi)
        }
    }

    companion object {
        const val ACTION_SCHEDULE_TRANSITION = "com.sentinelx.ACTION_SCHEDULE_TRANSITION"
        const val EXTRA_TRANSITION_TYPE = "transition_type"
        private const val REQUEST_CODE_TRANSITION = 4101
    }
}

/**
 * Handles BOOT_COMPLETED, LOCKED_BOOT_COMPLETED, MY_PACKAGE_REPLACED, TIME_SET,
 * TIMEZONE_CHANGED, and exact schedule boundary alarms so Scheduled and 24/7 modes survive reboot.
 */
class ShieldBootAndAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val app = context.applicationContext as? SentinelApplication ?: return
        app.reconcileProtectionSchedule(
            now = ZonedDateTime.now(),
            triggerSource = "broadcast:$action"
        )
    }
}

/**
 * WorkManager safety net (runs every 15 minutes) to recover if an aggressive OEM delays an alarm.
 */
class ScheduleReconcileWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as? SentinelApplication ?: return Result.success()
        app.reconcileProtectionSchedule(
            now = ZonedDateTime.now(),
            triggerSource = "workmanager_watchdog"
        )
        return Result.success()
    }

    companion object {
        private const val UNIQUE_WORK_NAME = "sentinelx_schedule_watchdog"

        fun enqueuePeriodicWatchdog(context: Context) {
            val request = PeriodicWorkRequestBuilder<ScheduleReconcileWorker>(15, TimeUnit.MINUTES)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}
