package com.sentinelx.core

import java.time.ZonedDateTime

/**
 * Protection modes selectable on Home (Section 3).
 * Switching to [OFF] or disabling active protection always requires the 4-digit PIN.
 */
enum class ProtectionMode {
    ALWAYS_ON_24_7,
    SCHEDULED,
    OFF
}

/**
 * Detection verdict tiers (Section 3 & Section 9).
 * Note: [UNKNOWN] is NEVER labeled or treated as "Safe".
 */
enum class ResultTier(val triggersHoldPopup: Boolean, val plainLabel: String) {
    KNOWN_BAD(triggersHoldPopup = true, plainLabel = "Known bad"),
    LIKELY_MALICIOUS(triggersHoldPopup = true, plainLabel = "Likely dangerous"),
    SUSPICIOUS(triggersHoldPopup = true, plainLabel = "Suspicious"),
    UNKNOWN(triggersHoldPopup = false, plainLabel = "Unknown (not verified safe)"),
    NO_KNOWN_THREAT(triggersHoldPopup = false, plainLabel = "No known threat")
}

/**
 * Permissions requested one-per-screen during onboarding (Section 3).
 * Camera is optional (only for QR scan) and does not downgrade background 24/7 status.
 */
enum class ShieldPermission(
    val requiredForFullProtection: Boolean,
    val title: String,
    val plainReason: String,
    val skippedImpact: String
) {
    NOTIFICATIONS(
        requiredForFullProtection = true,
        title = "Allow alert notifications",
        plainReason = "Shows an immediate alert and hold reminder if a dangerous link or app download is caught in the background.",
        skippedImpact = "Limited: Background hold alerts and reminders cannot appear."
    ),
    VPN_CONSENT(
        requiredForFullProtection = true,
        title = "Enable local link shield (VPN)",
        plainReason = "Checks website domains locally on your phone before they open in any browser or chat app. Never decrypts HTTPS or installs certificates.",
        skippedImpact = "Limited: Dangerous links cannot be held automatically."
    ),
    ALL_FILES_ACCESS(
        requiredForFullProtection = true,
        title = "Allow Downloads folder watch",
        plainReason = "Moves newly downloaded APK installer files into a private quarantine folder before they can be opened.",
        skippedImpact = "Limited: Downloaded APK files cannot be held automatically."
    ),
    DISPLAY_OVER_OTHER_APPS(
        requiredForFullProtection = true,
        title = "Allow full-screen hold popup",
        plainReason = "Shows the clear Block or Allow screen right over the app trying to open a risky link or installer.",
        skippedImpact = "Limited: Warnings fall back to notification shade instead of an instant popup."
    ),
    BATTERY_OPTIMIZATION_EXEMPT(
        requiredForFullProtection = true,
        title = "Keep running in the background",
        plainReason = "Prevents Android battery saver from quietly putting your 24/7 shield to sleep.",
        skippedImpact = "Limited: Android may pause background protection when idle."
    ),
    CAMERA_QR_ONLY(
        requiredForFullProtection = false,
        title = "Camera for QR code checks (optional)",
        plainReason = "Used only when you tap Scan QR inside SentinelX to check a QR link before opening it.",
        skippedImpact = "In-app QR camera scan stays off; links opened from other QR apps are still checked by VPN."
    )
}

data class PermissionSnapshot(
    val notificationsGranted: Boolean,
    val vpnConsentGranted: Boolean,
    val allFilesAccessGranted: Boolean,
    val overlayGranted: Boolean,
    val batteryExemptionGranted: Boolean,
    val cameraGranted: Boolean = false
) {
    fun missingRequiredPermissions(): List<ShieldPermission> = buildList {
        if (!vpnConsentGranted) add(ShieldPermission.VPN_CONSENT)
        if (!allFilesAccessGranted) add(ShieldPermission.ALL_FILES_ACCESS)
        if (!notificationsGranted) add(ShieldPermission.NOTIFICATIONS)
        if (!overlayGranted) add(ShieldPermission.DISPLAY_OVER_OTHER_APPS)
        if (!batteryExemptionGranted) add(ShieldPermission.BATTERY_OPTIMIZATION_EXEMPT)
    }
}

data class LimitationIssue(
    val code: String,
    val reason: String,
    val fixPermission: ShieldPermission? = null
)

/**
 * Truthful Shield status shown on Home (Section 2 & Section 7).
 * "Protected" is returned ONLY when VPN + foreground service + required permissions are ALL active.
 */
sealed class ShieldStatus {
    data class Protected(
        val isPanicHoldActive: Boolean = false,
        val isThreatCacheStale: Boolean = false
    ) : ShieldStatus()

    data class Limited(
        val issues: List<LimitationIssue>,
        val primaryFix: LimitationIssue,
        val isPanicHoldActive: Boolean = false,
        val isThreatCacheStale: Boolean = false
    ) : ShieldStatus()

    data class PausedBySchedule(
        val nextStartTime: ZonedDateTime,
        val isPanicHoldActive: Boolean = false
    ) : ShieldStatus()

    data object Off : ShieldStatus()
}

object ShieldStatusEvaluator {
    fun evaluate(
        mode: ProtectionMode,
        inScheduledWindow: Boolean,
        nextScheduledStart: ZonedDateTime?,
        foregroundServiceActive: Boolean,
        vpnTunnelActive: Boolean,
        permissions: PermissionSnapshot,
        isPanicHoldActive: Boolean = false,
        isThreatCacheStale: Boolean = false
    ): ShieldStatus {
        // Panic Hold overrides Off/Schedule pause to keep holding everything until PIN is entered
        if (!isPanicHoldActive) {
            if (mode == ProtectionMode.OFF) {
                return ShieldStatus.Off
            }
            if (mode == ProtectionMode.SCHEDULED && !inScheduledWindow) {
                return ShieldStatus.PausedBySchedule(
                    nextStartTime = requireNotNull(nextScheduledStart) {
                        "nextScheduledStart required when paused by schedule"
                    },
                    isPanicHoldActive = false
                )
            }
        }

        val issues = mutableListOf<LimitationIssue>()
        if (!foregroundServiceActive) {
            issues += LimitationIssue(
                code = "SERVICE_INACTIVE",
                reason = "Background shield service is not running"
            )
        }
        if (!permissions.vpnConsentGranted || !vpnTunnelActive) {
            issues += LimitationIssue(
                code = "VPN_INACTIVE",
                reason = "Local VPN link shield is off — dangerous links cannot be held",
                fixPermission = ShieldPermission.VPN_CONSENT
            )
        }
        if (!permissions.allFilesAccessGranted) {
            issues += LimitationIssue(
                code = "APK_HOLD_DISABLED",
                reason = "Downloads folder access is off — APK downloads cannot be quarantined",
                fixPermission = ShieldPermission.ALL_FILES_ACCESS
            )
        }
        if (!permissions.notificationsGranted) {
            issues += LimitationIssue(
                code = "NOTIFICATIONS_OFF",
                reason = "Notifications are off — background hold alerts cannot be shown",
                fixPermission = ShieldPermission.NOTIFICATIONS
            )
        }
        if (!permissions.overlayGranted) {
            issues += LimitationIssue(
                code = "OVERLAY_OFF",
                reason = "Full-screen popup permission is off — alerts show only in notification shade",
                fixPermission = ShieldPermission.DISPLAY_OVER_OTHER_APPS
            )
        }
        if (!permissions.batteryExemptionGranted) {
            issues += LimitationIssue(
                code = "BATTERY_SAVER_RISK",
                reason = "Battery saver may stop 24/7 background protection",
                fixPermission = ShieldPermission.BATTERY_OPTIMIZATION_EXEMPT
            )
        }

        return if (issues.isEmpty()) {
            ShieldStatus.Protected(
                isPanicHoldActive = isPanicHoldActive,
                isThreatCacheStale = isThreatCacheStale
            )
        } else {
            ShieldStatus.Limited(
                issues = issues,
                primaryFix = issues.first(),
                isPanicHoldActive = isPanicHoldActive,
                isThreatCacheStale = isThreatCacheStale
            )
        }
    }
}
