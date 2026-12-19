package com.sentinelx.ui.onboarding

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.sentinelx.core.ShieldPermission
import com.sentinelx.onboarding.OnboardingController
import com.sentinelx.onboarding.OnboardingState
import com.sentinelx.onboarding.OnboardingStep

@Composable
fun OnboardingHost(
    state: OnboardingState,
    onContinueWelcome: () -> Unit,
    onRequestSystemPermission: (ShieldPermission) -> Unit,
    onSkipPermission: () -> Unit,
    onAgreementScroll: (Int, Int) -> Unit,
    onAgree: () -> Unit,
    onDeclineExit: () -> Unit,
    onSubmitPin: (String) -> Unit
) {
    when (state.step) {
        OnboardingStep.WELCOME -> WelcomeScreen(onContinueWelcome)
        OnboardingStep.PERMISSIONS -> {
            val perm = state.currentPermission ?: return
            SinglePermissionScreen(
                permission = perm,
                stepNumber = state.permissionIndex + 1,
                totalSteps = ShieldPermission.entries.size,
                onGrant = { onRequestSystemPermission(perm) },
                onSkip = onSkipPermission
            )
        }
        OnboardingStep.USER_AGREEMENT -> UserAgreementScreen(
            isAgreeEnabled = state.isAgreeButtonEnabled,
            onScrollProgress = onAgreementScroll,
            onAgree = onAgree,
            onDecline = onDeclineExit
        )
        OnboardingStep.CREATE_PIN -> CreatePinScreen(
            isConfirmStep = state.firstPinEntry != null,
            errorMessage = state.pinError,
            onSubmitPin = onSubmitPin
        )
        OnboardingStep.COMPLETED_HOME_PROMPT -> Unit
    }
}

@Composable
private fun WelcomeScreen(onGetStarted: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Spacer(Modifier.height(32.dp))
        Column {
            Text(
                text = "SentinelX",
                style = MaterialTheme.typography.headlineLarge
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text = OnboardingController.WELCOME_ONE_SENTENCE,
                style = MaterialTheme.typography.bodyLarge
            )
        }
        Button(
            onClick = onGetStarted,
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
        ) {
            Text("Continue")
        }
    }
}

@Composable
private fun SinglePermissionScreen(
    permission: ShieldPermission,
    stepNumber: Int,
    totalSteps: Int,
    onGrant: () -> Unit,
    onSkip: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = "Step $stepNumber of $totalSteps",
            style = MaterialTheme.typography.labelLarge
        )
        Column {
            Text(
                text = permission.title,
                style = MaterialTheme.typography.headlineMedium
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = permission.plainReason,
                style = MaterialTheme.typography.bodyLarge
            )
            Spacer(Modifier.height(16.dp))
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "If you skip: ${permission.skippedImpact}",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(16.dp)
                )
            }
        }
        Column {
            Button(
                onClick = onGrant,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(56.dp)
            ) {
                Text("Grant")
            }
            Spacer(Modifier.height(8.dp))
            TextButton(
                onClick = onSkip,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
            ) {
                Text("Skip for now")
            }
        }
    }
}

@Composable
private fun UserAgreementScreen(
    isAgreeEnabled: Boolean,
    onScrollProgress: (Int, Int) -> Unit,
    onAgree: () -> Unit,
    onDecline: () -> Unit
) {
    val scrollState = rememberScrollState()
    LaunchedEffect(scrollState.value, scrollState.maxValue) {
        onScrollProgress(scrollState.value, scrollState.maxValue)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp)
    ) {
        Text(
            text = "How SentinelX Works & User Agreement",
            style = MaterialTheme.typography.headlineSmall
        )
        Spacer(Modifier.height(12.dp))
        Card(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            Text(
                text = AGREEMENT_PLAIN_TEXT,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier
                    .verticalScroll(scrollState)
                    .padding(16.dp)
            )
        }
        Spacer(Modifier.height(12.dp))
        if (!isAgreeEnabled) {
            Text(
                text = "Scroll to the bottom to enable \"I Agree\".",
                style = MaterialTheme.typography.labelMedium
            )
            Spacer(Modifier.height(8.dp))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedButton(
                onClick = onDecline,
                modifier = Modifier
                    .weight(1f)
                    .height(56.dp)
            ) {
                Text("Decline")
            }
            Button(
                onClick = onAgree,
                enabled = isAgreeEnabled,
                modifier = Modifier
                    .weight(1f)
                    .height(56.dp)
            ) {
                Text("I Agree")
            }
        }
    }
}

@Composable
private fun CreatePinScreen(
    isConfirmStep: Boolean,
    errorMessage: String?,
    onSubmitPin: (String) -> Unit
) {
    var pinInput by remember(isConfirmStep) { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column {
            Text(
                text = if (!isConfirmStep) "Create your 4-digit PIN" else "Enter your 4-digit PIN again",
                style = MaterialTheme.typography.headlineMedium
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Your PIN is needed to allow a held link or app, turn off protection, or remove a paired device.",
                style = MaterialTheme.typography.bodyLarge
            )
            Spacer(Modifier.height(24.dp))
            OutlinedTextField(
                value = pinInput,
                onValueChange = { next ->
                    if (next.length <= 4 && next.all(Char::isDigit)) {
                        pinInput = next
                    }
                },
                label = { Text("4-digit PIN") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (errorMessage != null) {
                Spacer(Modifier.height(12.dp))
                Text(
                    text = errorMessage,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
        Button(
            onClick = { onSubmitPin(pinInput) },
            enabled = pinInput.length == 4,
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
        ) {
            Text(if (!isConfirmStep) "Next" else "Save PIN")
        }
    }
}

private val AGREEMENT_PLAIN_TEXT = """
1. SentinelX protects first, then you decide.
When a suspicious link or downloaded APK installer is detected, SentinelX holds it before it opens and asks you to Block (one tap) or Allow (with your 4-digit PIN).

2. Honest limits — no 100% guarantee.
No security app can catch every new threat. "Unknown" items have no known report yet and are never guaranteed safe. On Android, SentinelX cannot automatically revoke another installed app's permissions; instead, it alerts you with one-tap shortcuts to Uninstall or open Permission Settings.

3. Strict privacy.
SentinelX never decrypts your HTTPS traffic, never installs a root certificate, and never reads your private messages, photos, or personal files. When you tap Block on a bad link or APK, only anonymized cryptographic hashes and threat metadata are shared to protect other users.

4. PIN & family safety.
Your 4-digit PIN is stored only as an encrypted salted hash protected by Android Keystore. Five wrong PIN tries lock PIN entry for 5 minutes. If you forget your PIN, you can reset it using your SentinelX account password.

By tapping "I Agree", you understand these protections and platform limits.
""".trimIndent()
