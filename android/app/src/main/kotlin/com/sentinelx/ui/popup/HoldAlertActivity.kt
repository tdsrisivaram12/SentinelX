package com.sentinelx.ui.popup

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.sentinelx.SentinelApplication
import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinVerificationResult
import com.sentinelx.ui.home.PinPromptDialog
import com.sentinelx.ui.theme.SentinelTheme

/**
 * Full-screen heads-up Hold Popup (Section 3 & Section 7):
 * Plain words, big touch targets, zero jargon:
 * - What it is (link domain or APK name)
 * - Why it is dangerous (1–2 lines)
 * - What it was trying to do
 * - What we did: "Held. Nothing was opened or installed."
 * - BLOCK (large, one tap, no PIN) and ALLOW (asks for 4-digit PIN). Optional small "Details".
 */
class HoldAlertActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as SentinelApplication
        val holdId = intent.getStringExtra(EXTRA_HOLD_ID).orEmpty()
        val itemKind = intent.getStringExtra(EXTRA_ITEM_KIND) ?: "Link"
        val targetName = intent.getStringExtra(EXTRA_TARGET_NAME) ?: "Unknown target"
        val whyDangerous = intent.getStringExtra(EXTRA_WHY_DANGEROUS) ?: "Flagged by SentinelX protection."
        val tryingToDo = intent.getStringExtra(EXTRA_TRYING_TO_DO) ?: "Open an untrusted resource."
        val tierLabel = intent.getStringExtra(EXTRA_TIER_LABEL) ?: "Suspicious"
        val originDeviceLabel = intent.getStringExtra(EXTRA_ORIGIN_DEVICE)

        setContent {
            SentinelTheme {
                HoldPopupScreen(
                    itemKind = itemKind,
                    targetName = targetName,
                    whyDangerous = whyDangerous,
                    tryingToDo = tryingToDo,
                    tierLabel = tierLabel,
                    originDeviceLabel = originDeviceLabel,
                    holdId = holdId,
                    onBlockOneTap = {
                        finish()
                    },
                    onAllowWithPin = { enteredPin ->
                        val res = app.pinSecurityManager.verifyPin(
                            enteredPin,
                            PinProtectedAction.ALLOW_HELD_ITEM
                        )
                        if (res is PinVerificationResult.Verified) {
                            finish()
                        }
                        res
                    }
                )
            }
        }
    }

    companion object {
        const val EXTRA_HOLD_ID = "hold_id"
        const val EXTRA_ITEM_KIND = "item_kind"
        const val EXTRA_TARGET_NAME = "target_name"
        const val EXTRA_WHY_DANGEROUS = "why_dangerous"
        const val EXTRA_TRYING_TO_DO = "trying_to_do"
        const val EXTRA_TIER_LABEL = "tier_label"
        const val EXTRA_ORIGIN_DEVICE = "origin_device"
    }
}

@Composable
fun HoldPopupScreen(
    itemKind: String,
    targetName: String,
    whyDangerous: String,
    tryingToDo: String,
    tierLabel: String,
    originDeviceLabel: String?,
    holdId: String,
    onBlockOneTap: () -> Unit,
    onAllowWithPin: (String) -> PinVerificationResult
) {
    var showDetails by remember { mutableStateOf(false) }
    var showPinModal by remember { mutableStateOf(false) }
    var pinError by remember { mutableStateOf<String?>(null) }

    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(
                    text = if (originDeviceLabel != null) {
                        "Your $originDeviceLabel is trying to open this $itemKind"
                    } else {
                        "$itemKind held for your safety"
                    },
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.error
                )

                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(text = targetName, style = MaterialTheme.typography.headlineMedium)
                        Text(text = "Why it was held: $whyDangerous", style = MaterialTheme.typography.bodyLarge)
                        Text(text = "What it was trying to do: $tryingToDo", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = "Held. Nothing was opened or installed.",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }
                }

                TextButton(onClick = { showDetails = !showDetails }) {
                    Text(if (showDetails) "Hide details" else "Details")
                }

                if (showDetails) {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp)) {
                            Text("Assessment: $tierLabel", style = MaterialTheme.typography.bodySmall)
                            Text("Hold reference: ${holdId.take(12)}", style = MaterialTheme.typography.bodySmall)
                            Text("Default state: Fail-closed (HELD until you choose)", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = onBlockOneTap,
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(64.dp)
                ) {
                    Text("BLOCK (One tap — block forever)", style = MaterialTheme.typography.titleMedium)
                }

                OutlinedButton(
                    onClick = {
                        pinError = null
                        showPinModal = true
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                ) {
                    Text("ALLOW ONCE (Requires 4-digit PIN)")
                }
            }
        }
    }

    if (showPinModal) {
        PinPromptDialog(
            title = "Enter 4-digit PIN to allow once",
            errorMessage = pinError,
            onDismiss = { showPinModal = false },
            onConfirm = { pin ->
                when (val res = onAllowWithPin(pin)) {
                    is PinVerificationResult.Verified -> showPinModal = false
                    is PinVerificationResult.WrongPin ->
                        pinError = "Wrong PIN. ${res.remainingAttempts} attempts remaining."
                    is PinVerificationResult.LockedOut ->
                        pinError = "PIN locked for ${(res.remainingMillis / 1000)} seconds."
                    PinVerificationResult.PinNotConfigured ->
                        pinError = "PIN not set."
                }
            }
        )
    }
}
