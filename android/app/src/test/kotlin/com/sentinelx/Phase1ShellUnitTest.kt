package com.sentinelx

import com.sentinelx.core.PermissionSnapshot
import com.sentinelx.core.ProtectionMode
import com.sentinelx.core.ShieldStatus
import com.sentinelx.core.ShieldStatusEvaluator
import com.sentinelx.onboarding.OnboardingController
import com.sentinelx.onboarding.OnboardingStep
import com.sentinelx.schedule.ExactAlarmScheduler
import com.sentinelx.schedule.ScheduleConfig
import com.sentinelx.schedule.ScheduleEngine
import com.sentinelx.schedule.ScheduleTransitionType
import com.sentinelx.schedule.ShieldServiceController
import com.sentinelx.security.KeystoreSealer
import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZonedDateTime
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class Phase1ShellUnitTest {

    private class InMemoryAesGcmSealer : KeystoreSealer {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun seal(plaintext: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key)
            return byteArrayOf(c.iv.size.toByte()) + c.iv + c.doFinal(plaintext)
        }
        override fun unseal(ciphertextWithIv: ByteArray): ByteArray {
            val len = ciphertextWithIv[0].toInt()
            val iv = ciphertextWithIv.copyOfRange(1, 1 + len)
            val body = ciphertextWithIv.copyOfRange(1 + len, ciphertextWithIv.size)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            return c.doFinal(body)
        }
    }

    @Test
    fun onboardingScrollToAgreeAndPinCreationFlow() {
        var storedPin: String? = null
        val ob = OnboardingController { pin ->
            storedPin = pin
            true
        }
        ob.continueFromWelcome()
        // Grant 4, skip 2
        repeat(6) { idx -> ob.recordPermissionChoice(granted = idx != 2 && idx != 5) }
        assertEquals(OnboardingStep.USER_AGREEMENT, ob.state.step)
        assertFalse(ob.state.isAgreeButtonEnabled)

        ob.onAgreementScrollProgress(500, 1000)
        assertFalse(ob.state.isAgreeButtonEnabled)

        ob.onAgreementScrollProgress(1000, 1000)
        assertTrue(ob.state.isAgreeButtonEnabled)
        ob.acceptAgreement()

        assertEquals(OnboardingStep.CREATE_PIN, ob.state.step)
        assertTrue(ob.submitPinCreationStep("4829"))
        assertFalse(ob.submitPinCreationStep("9999")) // mismatch resets
        assertTrue(ob.submitPinCreationStep("4829"))
        assertTrue(ob.submitPinCreationStep("4829"))
        assertEquals("4829", storedPin)
        assertEquals(OnboardingStep.COMPLETED_HOME_PROMPT, ob.state.step)
        assertTrue(ob.state.showTurnOn24x7Prompt)
    }

    @Test
    fun pinLockoutAfterFiveWrongTriesAndForgotPinReset() = runBlocking {
        var nowMs = 1_000_000L
        val pm = PinSecurityManager(
            sealer = InMemoryAesGcmSealer(),
            clockMillis = { nowMs },
            accountPasswordVerifier = { it == "CorrectAccountPassword!123" }
        )
        assertTrue(pm.setInitialOrReplacementPin("7391"))
        repeat(4) {
            assertTrue(pm.verifyPin("0000", PinProtectedAction.TURN_OFF_PROTECTION) is PinVerificationResult.WrongPin)
        }
        val fifth = pm.verifyPin("0000", PinProtectedAction.TURN_OFF_PROTECTION)
        assertTrue(fifth is PinVerificationResult.LockedOut)

        // Even the right PIN is rejected during the 5-minute lockout
        assertTrue(pm.verifyPin("7391", PinProtectedAction.TURN_OFF_PROTECTION) is PinVerificationResult.LockedOut)

        // Advance 5 minutes + 1 ms
        nowMs += PinSecurityManager.LOCKOUT_DURATION_MS + 1L
        assertEquals(PinVerificationResult.Verified, pm.verifyPin("7391", PinProtectedAction.TURN_OFF_PROTECTION))

        // Forgot PIN reset via account password
        assertFalse(pm.resetPinViaAccountPassword("wrong-pass", "1234"))
        assertTrue(pm.resetPinViaAccountPassword("CorrectAccountPassword!123", "1234"))
        assertEquals(PinVerificationResult.Verified, pm.verifyPin("1234", PinProtectedAction.ALLOW_HELD_ITEM))
    }

    @Test
    fun scheduleStartsAndStopsAtSetTimesAndSurvivesReboot() {
        var running = false
        var scheduledAt: Long? = null
        var scheduledType: ScheduleTransitionType? = null

        val service = object : ShieldServiceController {
            override fun startShieldForegroundService(reason: String) { running = true }
            override fun stopShieldForegroundService(reason: String) { running = false }
            override fun isShieldForegroundServiceRunning(): Boolean = running
        }
        val alarms = object : ExactAlarmScheduler {
            override fun scheduleNextTransition(triggerAtEpochMillis: Long, transitionType: ScheduleTransitionType) {
                scheduledAt = triggerAtEpochMillis
                scheduledType = transitionType
            }
            override fun cancelScheduledTransitions() {
                scheduledAt = null
                scheduledType = null
            }
        }
        val engine = ScheduleEngine(service, alarms)
        val config = ScheduleConfig(LocalTime.of(8, 0), LocalTime.of(22, 0))
        val zone = ZoneId.of("Asia/Kolkata")

        // 07:59 -> before window, service stays off, next START armed at 08:00
        engine.reconcileAndArm(ZonedDateTime.of(2026, 12, 18, 7, 59, 0, 0, zone), ProtectionMode.SCHEDULED, config)
        assertFalse(running)
        assertEquals(ScheduleTransitionType.START_SHIELD, scheduledType)

        // 08:00 -> window starts, service starts automatically, next STOP armed at 22:00
        engine.reconcileAndArm(ZonedDateTime.of(2026, 12, 18, 8, 0, 0, 0, zone), ProtectionMode.SCHEDULED, config)
        assertTrue(running)
        assertEquals(ScheduleTransitionType.STOP_SHIELD, scheduledType)

        // 14:30 -> simulated device reboot (process memory wiped -> running = false)
        running = false
        scheduledAt = null
        engine.reconcileAndArm(
            ZonedDateTime.of(2026, 12, 18, 14, 30, 0, 0, zone),
            ProtectionMode.SCHEDULED,
            config,
            triggerSource = "broadcast:android.intent.action.BOOT_COMPLETED"
        )
        assertTrue("Shield must restart immediately after mid-window reboot", running)
        assertEquals(ScheduleTransitionType.STOP_SHIELD, scheduledType)

        // 22:00 -> window ends, service stops automatically, next START armed at tomorrow 08:00
        engine.reconcileAndArm(ZonedDateTime.of(2026, 12, 18, 22, 0, 0, 0, zone), ProtectionMode.SCHEDULED, config)
        assertFalse(running)
        assertEquals(ScheduleTransitionType.START_SHIELD, scheduledType)
    }

    @Test
    fun shieldStatusNeverFakesProtectedWhenPermissionSkipped() {
        val fullPerms = PermissionSnapshot(true, true, true, true, true, false)
        val statusOk = ShieldStatusEvaluator.evaluate(
            mode = ProtectionMode.ALWAYS_ON_24_7,
            inScheduledWindow = true,
            nextScheduledStart = null,
            foregroundServiceActive = true,
            vpnTunnelActive = true,
            permissions = fullPerms
        )
        assertTrue(statusOk is ShieldStatus.Protected)

        val missingApkAccess = fullPerms.copy(allFilesAccessGranted = false)
        val statusLimited = ShieldStatusEvaluator.evaluate(
            mode = ProtectionMode.ALWAYS_ON_24_7,
            inScheduledWindow = true,
            nextScheduledStart = null,
            foregroundServiceActive = true,
            vpnTunnelActive = true,
            permissions = missingApkAccess
        )
        assertTrue(statusLimited is ShieldStatus.Limited)
        assertEquals("APK_HOLD_DISABLED", (statusLimited as ShieldStatus.Limited).primaryFix.code)
    }
}
