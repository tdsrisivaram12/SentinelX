package com.sentinelx.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.sentinelx.core.PermissionSnapshot
import com.sentinelx.core.ProtectionMode
import com.sentinelx.core.ShieldPermission
import com.sentinelx.core.ShieldStatus
import com.sentinelx.core.ShieldStatusEvaluator
import com.sentinelx.schedule.ScheduleConfig
import com.sentinelx.schedule.ScheduleEngine
import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

enum class BottomTab(val label: String) {
    HOME("Home"),
    DEVICES("Devices"),
    ACTIVITY("Activity"),
    SETTINGS("Settings")
}

/**
 * Pure controller enforcing Home & PIN-gated security rules (Sections 3, 6, 7):
 * - Turning protection OFF requires the 4-digit PIN.
 * - Panic button activates immediately (one tap, fail-closed) and requires the 4-digit PIN to exit.
 * - Shield status is always derived truthfully from actual VPN + service + permission state.
 */
class HomeShieldController(
    private val pinManager: PinSecurityManager,
    private val scheduleEngine: ScheduleEngine,
    private val clock: () -> ZonedDateTime = { ZonedDateTime.now() }
) {
    var mode: ProtectionMode = ProtectionMode.OFF
        private set

    var scheduleConfig: ScheduleConfig = ScheduleConfig()
        private set

    var isPanicHoldActive: Boolean = false
        private set

    var showFirstLaunch24x7Prompt: Boolean = true
        private set

    var todayBlockedCount: Int = 0
    var pairedDevicesCount: Int = 1

    fun enable24x7Protection() {
        mode = ProtectionMode.ALWAYS_ON_24_7
        showFirstLaunch24x7Prompt = false
        scheduleEngine.reconcileAndArm(clock(), mode, scheduleConfig, isPanicHoldActive, "user_24x7")
    }

    fun enableScheduledProtection(config: ScheduleConfig = scheduleConfig) {
        scheduleConfig = config
        mode = ProtectionMode.SCHEDULED
        showFirstLaunch24x7Prompt = false
        scheduleEngine.reconcileAndArm(clock(), mode, scheduleConfig, isPanicHoldActive, "user_scheduled")
    }

    fun turnOffProtectionWithPin(pin: String): PinVerificationResult {
        val check = pinManager.verifyPin(pin, PinProtectedAction.TURN_OFF_PROTECTION)
        if (check is PinVerificationResult.Verified) {
            mode = ProtectionMode.OFF
            isPanicHoldActive = false
            scheduleEngine.reconcileAndArm(clock(), mode, scheduleConfig, false, "user_pin_off")
        }
        return check
    }

    fun activatePanicHold() {
        isPanicHoldActive = true
        scheduleEngine.reconcileAndArm(clock(), mode, scheduleConfig, true, "panic_activated")
    }

    fun exitPanicHoldWithPin(pin: String): PinVerificationResult {
        val check = pinManager.verifyPin(pin, PinProtectedAction.EXIT_PANIC_MODE)
        if (check is PinVerificationResult.Verified) {
            isPanicHoldActive = false
            scheduleEngine.reconcileAndArm(clock(), mode, scheduleConfig, false, "panic_cleared")
        }
        return check
    }

    fun currentTruthfulStatus(
        foregroundServiceActive: Boolean,
        vpnTunnelActive: Boolean,
        permissions: PermissionSnapshot,
        isThreatCacheStale: Boolean = false
    ): ShieldStatus {
        val decision = scheduleEngine.evaluateAt(clock(), mode, scheduleConfig, isPanicHoldActive)
        return ShieldStatusEvaluator.evaluate(
            mode = mode,
            inScheduledWindow = decision.shouldShieldRunNow,
            nextScheduledStart = decision.nextTransitionTime,
            foregroundServiceActive = foregroundServiceActive,
            vpnTunnelActive = vpnTunnelActive,
            permissions = permissions,
            isPanicHoldActive = isPanicHoldActive,
            isThreatCacheStale = isThreatCacheStale
        )
    }
}

@Composable
fun MainAppScaffold(
    status: ShieldStatus,
    mode: ProtectionMode,
    scheduleConfig: ScheduleConfig,
    isPanicActive: Boolean,
    showTurnOnPrompt: Boolean,
    todayBlockedCount: Int,
    pairedDevicesCount: Int,
    onSelect24x7: () -> Unit,
    onSelectScheduled: () -> Unit,
    onRequestOffWithPin: (String) -> PinVerificationResult,
    onFixPermission: (ShieldPermission?) -> Unit,
    onActivatePanic: () -> Unit,
    onExitPanicWithPin: (String) -> PinVerificationResult
) {
    var currentTab by remember { mutableStateOf(BottomTab.HOME) }
    var pendingPinAction by remember { mutableStateOf<PinProtectedAction?>(null) }
    var pinFeedback by remember { mutableStateOf<String?>(null) }

    Scaffold(
        bottomBar = {
            NavigationBar {
                BottomTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = {},
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            when (currentTab) {
                BottomTab.HOME -> HomeTabContent(
                    status = status,
                    mode = mode,
                    scheduleConfig = scheduleConfig,
                    isPanicActive = isPanicActive,
                    showTurnOnPrompt = showTurnOnPrompt,
                    todayBlockedCount = todayBlockedCount,
                    pairedDevicesCount = pairedDevicesCount,
                    onSelect24x7 = onSelect24x7,
                    onSelectScheduled = onSelectScheduled,
                    onRequestTurnOff = {
                        pinFeedback = null
                        pendingPinAction = PinProtectedAction.TURN_OFF_PROTECTION
                    },
                    onFixPermission = onFixPermission,
                    onPanicClicked = {
                        if (!isPanicActive) {
                            onActivatePanic()
                        } else {
                            pinFeedback = null
                            pendingPinAction = PinProtectedAction.EXIT_PANIC_MODE
                        }
                    }
                )
                BottomTab.DEVICES -> PlaceholderTabCard(
                    title = "Paired Devices ($pairedDevicesCount)",
                    subtitle = "Add your laptop or tablet with a 10-minute invite QR and 6-digit code."
                )
                BottomTab.ACTIVITY -> PlaceholderTabCard(
                    title = "Recent Activity",
                    subtitle = "Held, blocked, and PIN-allowed items appear here with date and device."
                )
                BottomTab.SETTINGS -> PlaceholderTabCard(
                    title = "Settings",
                    subtitle = "Trusted list (PIN required), language (English / తెలుగు / हिन्दी), and Forgot PIN."
                )
            }
        }
    }

    val activeDialogAction = pendingPinAction
    if (activeDialogAction != null) {
        PinPromptDialog(
            title = if (activeDialogAction == PinProtectedAction.EXIT_PANIC_MODE) {
                "Enter PIN to exit Panic Hold"
            } else {
                "Enter PIN to turn protection off"
            },
            errorMessage = pinFeedback,
            onDismiss = { pendingPinAction = null },
            onConfirm = { enteredPin ->
                val res = if (activeDialogAction == PinProtectedAction.EXIT_PANIC_MODE) {
                    onExitPanicWithPin(enteredPin)
                } else {
                    onRequestOffWithPin(enteredPin)
                }
                when (res) {
                    is PinVerificationResult.Verified -> pendingPinAction = null
                    is PinVerificationResult.WrongPin ->
                        pinFeedback = "Incorrect PIN. ${res.remainingAttempts} tries left."
                    is PinVerificationResult.LockedOut ->
                        pinFeedback = "Too many attempts. Try again in ${(res.remainingMillis / 1000)}s."
                    PinVerificationResult.PinNotConfigured ->
                        pinFeedback = "PIN not configured."
                }
            }
        )
    }
}

@Composable
private fun HomeTabContent(
    status: ShieldStatus,
    mode: ProtectionMode,
    scheduleConfig: ScheduleConfig,
    isPanicActive: Boolean,
    showTurnOnPrompt: Boolean,
    todayBlockedCount: Int,
    pairedDevicesCount: Int,
    onSelect24x7: () -> Unit,
    onSelectScheduled: () -> Unit,
    onRequestTurnOff: () -> Unit,
    onFixPermission: (ShieldPermission?) -> Unit,
    onPanicClicked: () -> Unit
) {
    val timeFmt = remember { DateTimeFormatter.ofPattern("HH:mm") }

    if (showTurnOnPrompt && mode == ProtectionMode.OFF) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Turn on 24/7 protection", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = onSelect24x7,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                ) {
                    Text("Turn on 24/7 protection")
                }
            }
        }
    }

    // One Big Shield Card with Truthful Status
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(24.dp)) {
            val headline = when (status) {
                is ShieldStatus.Protected ->
                    if (isPanicActive) "Panic Hold Active" else "Protected"
                is ShieldStatus.Limited -> "Limited"
                is ShieldStatus.PausedBySchedule -> "Paused by schedule"
                ShieldStatus.Off -> "Off"
            }
            Text(text = headline, style = MaterialTheme.typography.headlineLarge)
            Spacer(Modifier.height(6.dp))
            when (status) {
                is ShieldStatus.Protected -> {
                    val note = if (status.isThreatCacheStale) {
                        "Working offline from cached threat database (data is stale)."
                    } else {
                        "Link shield and APK download hold are active."
                    }
                    Text(note, style = MaterialTheme.typography.bodyLarge)
                }
                is ShieldStatus.Limited -> {
                    Text(status.primaryFix.reason, style = MaterialTheme.typography.bodyLarge)
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = { onFixPermission(status.primaryFix.fixPermission) }) {
                        Text("Fix now")
                    }
                }
                is ShieldStatus.PausedBySchedule -> {
                    Text(
                        "Resumes automatically at ${status.nextStartTime.format(timeFmt)}.",
                        style = MaterialTheme.typography.bodyLarge
                    )
                }
                ShieldStatus.Off -> {
                    Text(
                        "Links and APK downloads are not being held right now.",
                        style = MaterialTheme.typography.bodyLarge
                    )
                }
            }
        }
    }

    // Mode Selector: 24/7, Scheduled, Off (PIN-gated)
    Column {
        Text("Protection mode", style = MaterialTheme.typography.titleSmall)
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            FilterChip(
                selected = mode == ProtectionMode.ALWAYS_ON_24_7,
                onClick = onSelect24x7,
                label = { Text("24/7") }
            )
            FilterChip(
                selected = mode == ProtectionMode.SCHEDULED,
                onClick = onSelectScheduled,
                label = {
                    Text("Scheduled (${scheduleConfig.startTime}–${scheduleConfig.endTime})")
                }
            )
            FilterChip(
                selected = mode == ProtectionMode.OFF,
                onClick = { if (mode != ProtectionMode.OFF) onRequestTurnOff() },
                label = { Text("Off (PIN)") }
            )
        }
    }

    // Summary row: Today's blocked count + Devices card
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(modifier = Modifier.weight(1f)) {
            Column(Modifier.padding(16.dp)) {
                Text("Blocked today", style = MaterialTheme.typography.labelLarge)
                Text("$todayBlockedCount", style = MaterialTheme.typography.headlineMedium)
            }
        }
        Card(modifier = Modifier.weight(1f)) {
            Column(Modifier.padding(16.dp)) {
                Text("Devices", style = MaterialTheme.typography.labelLarge)
                Text("$pairedDevicesCount active", style = MaterialTheme.typography.titleLarge)
            }
        }
    }

    Spacer(Modifier.height(4.dp))

    // Panic Button (Section 6.1)
    OutlinedButton(
        onClick = onPanicClicked,
        colors = if (isPanicActive) {
            ButtonDefaults.outlinedButtonColors(
                contentColor = MaterialTheme.colorScheme.error
            )
        } else {
            ButtonDefaults.outlinedButtonColors()
        },
        modifier = Modifier
            .fillMaxWidth()
            .height(56.dp)
    ) {
        Text(
            if (isPanicActive) {
                "Panic Hold ON — Tap to unlock with PIN"
            } else {
                "Panic: Hold all new links & downloads"
            }
        )
    }
}

@Composable
private fun PlaceholderTabCard(title: String, subtitle: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp)) {
            Text(title, style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(8.dp))
            Text(subtitle, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
fun PinPromptDialog(
    title: String,
    errorMessage: String?,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var pin by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                OutlinedTextField(
                    value = pin,
                    onValueChange = { if (it.length <= 4 && it.all(Char::isDigit)) pin = it },
                    label = { Text("4-digit PIN") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                if (errorMessage != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(errorMessage, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(pin) }, enabled = pin.length == 4) {
                Text("Confirm")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}
