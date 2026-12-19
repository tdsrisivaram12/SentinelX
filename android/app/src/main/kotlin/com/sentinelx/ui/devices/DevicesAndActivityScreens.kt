package com.sentinelx.ui.devices

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.sentinelx.data.ActivityLogEntity
import com.sentinelx.pairing.PairedDeviceSummary
import com.sentinelx.security.PinVerificationResult
import com.sentinelx.ui.home.PinPromptDialog
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
fun DevicesTabScreen(
    devices: List<PairedDeviceSummary>,
    activeInviteQrLink: String?,
    activeConfirmationCode6: String?,
    onCreateAddDeviceInvite: () -> Unit,
    onMakePrimary: (String) -> Unit,
    onRenameDevice: (String, String) -> Unit,
    onRemoveDeviceWithPin: (String, String) -> PinVerificationResult
) {
    var deviceIdPendingRemoval by remember { mutableStateOf<String?>(null) }
    var pinError by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Button(
            onClick = onCreateAddDeviceInvite,
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
        ) {
            Text("Add device (10-min QR & 6-digit code)")
        }

        if (activeInviteQrLink != null && activeConfirmationCode6 != null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Match this 6-digit code on your other device:", style = MaterialTheme.typography.labelLarge)
                    Text(activeConfirmationCode6, style = MaterialTheme.typography.headlineLarge)
                    Text("Invite link (valid 10 min, single use): $activeInviteQrLink", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            items(devices, key = { it.deviceId }) { dev ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        val roleBadge = if (dev.isPrimary) " • Primary (receives all alerts)" else ""
                        Text("${dev.name}$roleBadge", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Type: ${dev.deviceType} • Status: ${dev.status} • Last seen: ${dev.lastSeenIso}",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!dev.isPrimary) {
                                OutlinedButton(onClick = { onMakePrimary(dev.deviceId) }) {
                                    Text("Make Primary")
                                }
                            }
                            TextButton(onClick = { onRenameDevice(dev.deviceId, "${dev.name} (Renamed)") }) {
                                Text("Rename")
                            }
                            TextButton(
                                onClick = {
                                    pinError = null
                                    deviceIdPendingRemoval = dev.deviceId
                                }
                            ) {
                                Text("Remove (PIN)")
                            }
                        }
                    }
                }
            }
        }
    }

    val targetRemoveId = deviceIdPendingRemoval
    if (targetRemoveId != null) {
        PinPromptDialog(
            title = "Enter 4-digit PIN to remove device",
            errorMessage = pinError,
            onDismiss = { deviceIdPendingRemoval = null },
            onConfirm = { enteredPin ->
                when (val res = onRemoveDeviceWithPin(targetRemoveId, enteredPin)) {
                    is PinVerificationResult.Verified -> deviceIdPendingRemoval = null
                    is PinVerificationResult.WrongPin ->
                        pinError = "Wrong PIN. ${res.remainingAttempts} attempts left."
                    is PinVerificationResult.LockedOut ->
                        pinError = "Locked for ${(res.remainingMillis / 1000)}s."
                    PinVerificationResult.PinNotConfigured ->
                        pinError = "PIN not configured."
                }
            }
        )
    }
}

@Composable
fun ActivityTabScreen(entries: List<ActivityLogEntity>) {
    val fmt = remember {
        DateTimeFormatter.ofPattern("dd MMM HH:mm").withZone(ZoneId.systemDefault())
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Held, Blocked & Allowed Activity", style = MaterialTheme.typography.titleLarge)
        if (entries.isEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    "All calm. Held, blocked, and PIN-allowed items will appear here.",
                    modifier = Modifier.padding(18.dp)
                )
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(entries, key = { it.id }) { item ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp)) {
                            Text("${item.action} • ${item.displayTarget}", style = MaterialTheme.typography.titleMedium)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "${item.deviceName} • ${fmt.format(Instant.ofEpochMilli(item.timestampEpochMs))}",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            }
        }
    }
}
