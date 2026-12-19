package com.sentinelx

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.sentinelx.core.PermissionSnapshot
import com.sentinelx.core.ShieldPermission
import com.sentinelx.onboarding.OnboardingController
import com.sentinelx.onboarding.OnboardingStep
import com.sentinelx.service.SentinelShieldForegroundService
import com.sentinelx.ui.home.MainAppScaffold
import com.sentinelx.ui.onboarding.OnboardingHost
import com.sentinelx.ui.theme.SentinelTheme

class MainActivity : ComponentActivity() {

    private lateinit var onboarding: OnboardingController
    private var uiTick by mutableStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as SentinelApplication
        onboarding = OnboardingController { newPin ->
            app.pinSecurityManager.setInitialOrReplacementPin(newPin)
        }

        setContent {
            // Read uiTick to trigger recomposition on state updates
            val tick = uiTick
            SentinelTheme {
                val obState = onboarding.state
                if (obState.shouldExitApp) {
                    finishAffinity()
                } else if (obState.step != OnboardingStep.COMPLETED_HOME_PROMPT && !app.pinSecurityManager.isPinConfigured) {
                    OnboardingHost(
                        state = obState,
                        onContinueWelcome = {
                            onboarding.continueFromWelcome()
                            uiTick = tick + 1
                        },
                        onRequestSystemPermission = { perm ->
                            launchSystemPermissionFlow(perm)
                            onboarding.recordPermissionChoice(granted = true)
                            uiTick = tick + 1
                        },
                        onSkipPermission = {
                            onboarding.recordPermissionChoice(granted = false)
                            uiTick = tick + 1
                        },
                        onAgreementScroll = { offset, max ->
                            onboarding.onAgreementScrollProgress(offset, max)
                            uiTick = tick + 1
                        },
                        onAgree = {
                            onboarding.acceptAgreement()
                            uiTick = tick + 1
                        },
                        onDeclineExit = {
                            onboarding.declineAgreement()
                            uiTick = tick + 1
                        },
                        onSubmitPin = { pin ->
                            onboarding.submitPinCreationStep(pin)
                            uiTick = tick + 1
                        }
                    )
                } else {
                    val perms = readRealPermissionSnapshot()
                    val status = app.homeController.currentTruthfulStatus(
                        foregroundServiceActive = SentinelShieldForegroundService.isRunning.get(),
                        vpnTunnelActive = perms.vpnConsentGranted && SentinelShieldForegroundService.isRunning.get(),
                        permissions = perms
                    )
                    MainAppScaffold(
                        status = status,
                        mode = app.homeController.mode,
                        scheduleConfig = app.homeController.scheduleConfig,
                        isPanicActive = app.homeController.isPanicHoldActive,
                        showTurnOnPrompt = app.homeController.showFirstLaunch24x7Prompt,
                        todayBlockedCount = app.homeController.todayBlockedCount,
                        pairedDevicesCount = app.homeController.pairedDevicesCount,
                        onSelect24x7 = {
                            app.homeController.enable24x7Protection()
                            uiTick = tick + 1
                        },
                        onSelectScheduled = {
                            app.homeController.enableScheduledProtection()
                            uiTick = tick + 1
                        },
                        onRequestOffWithPin = { pin ->
                            val res = app.homeController.turnOffProtectionWithPin(pin)
                            uiTick = tick + 1
                            res
                        },
                        onFixPermission = { perm ->
                            if (perm != null) launchSystemPermissionFlow(perm)
                        },
                        onActivatePanic = {
                            app.homeController.activatePanicHold()
                            uiTick = tick + 1
                        },
                        onExitPanicWithPin = { pin ->
                            val res = app.homeController.exitPanicHoldWithPin(pin)
                            uiTick = tick + 1
                            res
                        }
                    )
                }
            }
        }
    }

    private fun readRealPermissionSnapshot(): PermissionSnapshot {
        val notifications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val vpnPrepared = VpnService.prepare(this) == null
        val allFiles = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
        val overlay = Settings.canDrawOverlays(this)
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        val batteryExempt = pm.isIgnoringBatteryOptimizations(packageName)
        val camera = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED

        return PermissionSnapshot(
            notificationsGranted = notifications,
            vpnConsentGranted = vpnPrepared,
            allFilesAccessGranted = allFiles,
            overlayGranted = overlay,
            batteryExemptionGranted = batteryExempt,
            cameraGranted = camera
        )
    }

    private fun launchSystemPermissionFlow(permission: ShieldPermission) {
        when (permission) {
            ShieldPermission.VPN_CONSENT -> {
                VpnService.prepare(this)?.let { startActivity(it) }
            }
            ShieldPermission.ALL_FILES_ACCESS -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    startActivity(
                        Intent(
                            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:$packageName")
                        )
                    )
                }
            }
            ShieldPermission.DISPLAY_OVER_OTHER_APPS -> {
                startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        Uri.parse("package:$packageName")
                    )
                )
            }
            ShieldPermission.BATTERY_OPTIMIZATION_EXEMPT -> {
                startActivity(
                    Intent(
                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:$packageName")
                    )
                )
            }
            ShieldPermission.NOTIFICATIONS -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 201)
                }
            }
            ShieldPermission.CAMERA_QR_ONLY -> {
                requestPermissions(arrayOf(Manifest.permission.CAMERA), 202)
            }
        }
    }
}
