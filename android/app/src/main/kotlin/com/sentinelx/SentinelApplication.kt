package com.sentinelx

import android.app.Application
import android.content.Intent
import androidx.core.content.ContextCompat
import com.sentinelx.schedule.AndroidExactAlarmScheduler
import com.sentinelx.schedule.ScheduleEngine
import com.sentinelx.schedule.ScheduleReconcileWorker
import com.sentinelx.schedule.ShieldServiceController
import com.sentinelx.security.AndroidKeystoreSealer
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.service.SentinelShieldForegroundService
import com.sentinelx.sync.AndroidTelemetryClient
import com.sentinelx.ui.home.HomeShieldController
import java.io.File
import java.time.ZonedDateTime

class SentinelApplication : Application() {

    lateinit var pinSecurityManager: PinSecurityManager
        private set

    lateinit var telemetryClient: AndroidTelemetryClient
        private set

    lateinit var scheduleEngine: ScheduleEngine
        private set

    lateinit var homeController: HomeShieldController
        private set

    override fun onCreate() {
        super.onCreate()
        telemetryClient = AndroidTelemetryClient(
            queueFile = File(filesDir, "android_telemetry_queue.tsv")
        )
        pinSecurityManager = PinSecurityManager(
            sealer = AndroidKeystoreSealer(),
            accountPasswordVerifier = { password ->
                password.isNotBlank() && telemetryClient.verifyAccountPassword(password)
            }
        )

        val serviceController = object : ShieldServiceController {
            override fun startShieldForegroundService(reason: String) {
                val intent = Intent(this@SentinelApplication, SentinelShieldForegroundService::class.java)
                ContextCompat.startForegroundService(this@SentinelApplication, intent)
            }

            override fun stopShieldForegroundService(reason: String) {
                val intent = Intent(this@SentinelApplication, SentinelShieldForegroundService::class.java).apply {
                    action = SentinelShieldForegroundService.ACTION_INTERNAL_VERIFIED_STOP
                }
                startService(intent)
            }

            override fun isShieldForegroundServiceRunning(): Boolean =
                SentinelShieldForegroundService.isRunning.get()
        }

        scheduleEngine = ScheduleEngine(
            serviceController = serviceController,
            alarmScheduler = AndroidExactAlarmScheduler(this)
        )
        homeController = HomeShieldController(pinSecurityManager, scheduleEngine)
        ScheduleReconcileWorker.enqueuePeriodicWatchdog(this)
    }

    fun reconcileProtectionSchedule(now: ZonedDateTime, triggerSource: String) {
        scheduleEngine.reconcileAndArm(
            now = now,
            mode = homeController.mode,
            config = homeController.scheduleConfig,
            isPanicHoldActive = homeController.isPanicHoldActive,
            triggerSource = triggerSource
        )
    }
}
