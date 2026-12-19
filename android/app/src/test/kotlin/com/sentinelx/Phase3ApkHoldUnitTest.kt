package com.sentinelx

import com.sentinelx.apk.ApkQuarantineEngine
import com.sentinelx.apk.ApkStaticAnalyzer
import com.sentinelx.apk.PostInstallPermissionAuditor
import com.sentinelx.security.KeystoreSealer
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class Phase3ApkHoldUnitTest {

    private val passthroughSealer = object : KeystoreSealer {
        override fun seal(plaintext: ByteArray): ByteArray = plaintext.copyOf()
        override fun unseal(ciphertextWithIv: ByteArray): ByteArray = ciphertextWithIv.copyOf()
    }

    @Test
    fun apkQuarantinedUnderOneSecondBlockedRetriesAutoDeletedAndPinRestores() {
        val tempRoot = Files.createTempDirectory("sx_phase3_unit").toFile()
        val downloads = tempRoot.resolve("Downloads").apply { mkdirs() }
        val quarantine = tempRoot.resolve("Quarantine").apply { mkdirs() }

        val pm = PinSecurityManager(passthroughSealer) { true }
        pm.setInitialOrReplacementPin("6420")

        var autoDeletes = 0
        val engine = ApkQuarantineEngine(
            quarantineDir = quarantine,
            analyzer = ApkStaticAnalyzer(),
            pinManager = pm,
            onGroupedRetryAutoDeleted = { _, _, _ -> autoDeletes++ }
        )

        val eicar = downloads.resolve("eicar.com.txt")
        eicar.writeText("X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*")
        val held = engine.onCandidateFileDetected(eicar)
        assertNotNull(held)
        assertTrue("Quarantine must take < 1000ms", held!!.quarantineLatencyMs < 1000L)
        assertFalse("Original file removed from public Downloads", eicar.exists())
        assertTrue("Encrypted quarantine file exists", held.encryptedQuarantineFile.exists())

        // Wrong PIN rejected; valid PIN restores
        assertTrue(engine.allowAndRestoreOnceWithPin(held.holdId, "0000") is PinVerificationResult.WrongPin)
        assertFalse(eicar.exists())
        assertEquals(PinVerificationResult.Verified, engine.allowAndRestoreOnceWithPin(held.holdId, "6420"))
        assertTrue("File restored after right PIN", eicar.exists())

        // Fresh download -> Block deletes forever and auto-deletes re-downloads
        val second = downloads.resolve("update.apk").apply { writeBytes(eicar.readBytes()) }
        val held2 = engine.onCandidateFileDetected(second)!!
        assertTrue(engine.blockAndDeleteForever(held2.holdId))
        assertFalse(held2.encryptedQuarantineFile.exists())

        val retry = downloads.resolve("retry_same_hash.apk").apply { writeBytes(eicar.readBytes()) }
        assertNull("Blocked SHA-256 must auto-delete immediately", engine.onCandidateFileDetected(retry))
        assertFalse(retry.exists())
        assertEquals(1, autoDeletes)

        // Risky install & Accessibility alerts
        val audit = PostInstallPermissionAuditor.evaluateRequestedPermissions(
            packageName = "com.bad.helper",
            selfPackageName = "com.sentinelx",
            requestedPermissions = listOf("android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW")
        )
        assertNotNull(audit)
        tempRoot.deleteRecursively()
    }
}
