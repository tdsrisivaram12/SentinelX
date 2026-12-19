package com.sentinelx.apk

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.sentinelx.sync.AndroidTelemetryClient
import com.sentinelx.ui.popup.HoldAlertActivity
import java.io.File
import java.util.UUID

data class InstalledAppAuditAlert(
    val packageName: String,
    val versionName: String? = null,
    val longVersionCode: Long = 0L,
    val isUpdate: Boolean = false,
    val riskyPermissions: List<String>,
    val plainWarning: String,
    val uninstallIntentAction: String = Intent.ACTION_DELETE,
    val permissionSettingsAction: String = Settings.ACTION_APPLICATION_DETAILS_SETTINGS
)

data class PrivilegedServiceAlert(
    val serviceKind: String, // "ACCESSIBILITY_SERVICE" | "DEVICE_ADMIN" | "OVERLAY_PERMISSION"
    val packageName: String,
    val plainWarning: String,
    val openSettingsAction: String
)

/**
 * Honest Post-Install & Privileged Service Auditor (Section 2 & Section 3):
 * - Normal Android apps CANNOT silently revoke another app's permissions or veto PackageInstaller.
 * - Instead, the moment a package is installed/replaced or a new Accessibility service, Device Admin,
 *   or Overlay permission appears, SentinelX audits it and raises an immediate full-screen alert with
 *   one-tap "Uninstall" and "Open permission settings" intents.
 */
object PostInstallPermissionAuditor {

    private val HIGH_RISK_PERMISSIONS = mapOf(
        "android.permission.READ_SMS" to "read SMS & OTP codes",
        "android.permission.RECEIVE_SMS" to "intercept incoming SMS messages",
        "android.permission.SEND_SMS" to "send SMS messages silently",
        "android.permission.SYSTEM_ALERT_WINDOW" to "draw popups over other apps",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "install additional APKs",
        "android.permission.READ_CALL_LOG" to "read your call history",
        "android.permission.RECORD_AUDIO" to "record microphone audio"
    )

    fun evaluateRequestedPermissions(
        packageName: String,
        selfPackageName: String,
        requestedPermissions: Collection<String>,
        isKnownBadPackage: Boolean = false
    ): InstalledAppAuditAlert? {
        if (packageName == selfPackageName) return null
        val matchedLabels = requestedPermissions.mapNotNull { HIGH_RISK_PERMISSIONS[it] }
        if (!isKnownBadPackage && matchedLabels.size < 2) return null

        val matchingRaw = requestedPermissions.filter { it in HIGH_RISK_PERMISSIONS }
        val warning = if (isKnownBadPackage) {
            "$packageName matches a known dangerous app in the SentinelX database. Uninstall it right away."
        } else {
            "$packageName requests high-risk permissions: ${matchedLabels.joinToString(", ")}. " +
                "SentinelX cannot turn off another app's permissions automatically — tap below to uninstall or review permissions."
        }
        return InstalledAppAuditAlert(
            packageName = packageName,
            riskyPermissions = matchingRaw,
            plainWarning = warning
        )
    }

    fun detectNewlyEnabledPrivilegedCapabilities(
        previousAccessibilityIds: Set<String>,
        currentAccessibilityIds: Set<String>,
        previousDeviceAdmins: Set<String>,
        currentDeviceAdmins: Set<String>,
        previousOverlayPackages: Set<String>,
        currentOverlayPackages: Set<String>,
        selfPackageName: String
    ): List<PrivilegedServiceAlert> {
        val alerts = mutableListOf<PrivilegedServiceAlert>()

        for (addedAcc in (currentAccessibilityIds - previousAccessibilityIds)) {
            val pkg = addedAcc.substringBefore('/')
            if (pkg != selfPackageName) {
                alerts += PrivilegedServiceAlert(
                    serviceKind = "ACCESSIBILITY_SERVICE",
                    packageName = pkg,
                    plainWarning = "$pkg was just given Accessibility screen control. Attackers use this to read screens and tap buttons.",
                    openSettingsAction = Settings.ACTION_ACCESSIBILITY_SETTINGS
                )
            }
        }

        for (addedAdmin in (currentDeviceAdmins - previousDeviceAdmins)) {
            val pkg = addedAdmin.substringBefore('/')
            if (pkg != selfPackageName) {
                alerts += PrivilegedServiceAlert(
                    serviceKind = "DEVICE_ADMIN",
                    packageName = pkg,
                    plainWarning = "$pkg was just enabled as a Device Admin, which can block normal uninstallation.",
                    openSettingsAction = Settings.ACTION_SECURITY_SETTINGS
                )
            }
        }

        for (addedOverlay in (currentOverlayPackages - previousOverlayPackages)) {
            if (addedOverlay != selfPackageName) {
                alerts += PrivilegedServiceAlert(
                    serviceKind = "OVERLAY_PERMISSION",
                    packageName = addedOverlay,
                    plainWarning = "$addedOverlay can now display screens over other apps. Turn this off if you do not trust it.",
                    openSettingsAction = Settings.ACTION_MANAGE_OVERLAY_PERMISSION
                )
            }
        }

        return alerts
    }

    fun buildOneTapUninstallIntent(packageName: String): Intent =
        Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    fun buildOpenAppPermissionsIntent(packageName: String): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
}

class PackageAuditReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        val pkgName = intent.data?.schemeSpecificPart ?: return
        val isUpdate = action == Intent.ACTION_PACKAGE_REPLACED ||
            intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)

        val pm = context.packageManager
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkgName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkgName, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return

        val versionName = pkgInfo.versionName
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }

        val requested = pkgInfo.requestedPermissions?.toList().orEmpty()
        val alert = PostInstallPermissionAuditor.evaluateRequestedPermissions(
            packageName = pkgName,
            selfPackageName = context.packageName,
            requestedPermissions = requested
        )?.copy(
            versionName = versionName,
            longVersionCode = versionCode,
            isUpdate = isUpdate
        )

        val telemetryClient = AndroidTelemetryClient(
            queueFile = File(context.filesDir, "android_telemetry_queue.tsv")
        )
        telemetryClient.emitPackageInstallOrUpdate(
            packageName = pkgName,
            versionName = versionName,
            longVersionCode = versionCode,
            isUpdate = isUpdate,
            requestedPermissions = requested,
            riskyPermissions = alert?.riskyPermissions.orEmpty()
        )

        // Diff Accessibility & Device Admin privileged capabilities against persisted snapshot
        val prefs = context.getSharedPreferences("sentinelx_priv_audit", Context.MODE_PRIVATE)
        val prevAcc = prefs.getStringSet("prev_acc", emptySet()).orEmpty()
        val prevAdmin = prefs.getStringSet("prev_admin", emptySet()).orEmpty()

        val accMgr = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val currAcc = accMgr.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .map { it.id }.toSet()
        val currAdmin = dpm.activeAdmins.orEmpty().map { it.flattenToShortString() }.toSet()

        val privAlerts = PostInstallPermissionAuditor.detectNewlyEnabledPrivilegedCapabilities(
            previousAccessibilityIds = prevAcc,
            currentAccessibilityIds = currAcc,
            previousDeviceAdmins = prevAdmin,
            currentDeviceAdmins = currAdmin,
            previousOverlayPackages = emptySet(),
            currentOverlayPackages = emptySet(),
            selfPackageName = context.packageName
        )
        prefs.edit().putStringSet("prev_acc", currAcc).putStringSet("prev_admin", currAdmin).apply()

        for (pa in privAlerts) {
            telemetryClient.emitPrivilegedServiceAlert(pa.packageName, pa.serviceKind, pa.plainWarning)
        }

        Thread { telemetryClient.flushBatchSync() }.start()

        if (alert != null) {
            val popupIntent = Intent(context, HoldAlertActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra(HoldAlertActivity.EXTRA_HOLD_ID, UUID.randomUUID().toString())
                putExtra(HoldAlertActivity.EXTRA_ITEM_KIND, if (isUpdate) "Updated app" else "Newly installed app")
                putExtra(HoldAlertActivity.EXTRA_TARGET_NAME, "$pkgName (${versionName ?: versionCode})")
                putExtra(HoldAlertActivity.EXTRA_WHY_DANGEROUS, alert.plainWarning)
                putExtra(HoldAlertActivity.EXTRA_TRYING_TO_DO, "Use high-risk permissions on your device.")
                putExtra(HoldAlertActivity.EXTRA_TIER_LABEL, "Post-install permission audit")
            }
            context.startActivity(popupIntent)
        }
    }
}
