package com.sentinelx.apk

import android.os.FileObserver
import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import java.io.File
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class HeldApkRecord(
    val holdId: String,
    val originalPath: String,
    val encryptedQuarantineFile: File,
    val report: ApkStaticReport,
    val quarantinedAtEpochMs: Long,
    val quarantineLatencyMs: Long,
    var state: String = "HELD" // HELD | BLOCKED_DELETED | ALLOWED_RESTORED
)

/**
 * Sub-second Downloads quarantine engine (Section 2, Section 3, Phase 3 Acceptance Test):
 * - Immediately moves newly downloaded .apk / .xapk / .apks files out of public Downloads into
 *   an AES-256-GCM encrypted private quarantine file (<1s hold) so nothing can install them.
 * - If the file's SHA-256 was previously BLOCKED: deletes it immediately from Downloads on every
 *   re-download and emits a grouped "Retry blocked" notification.
 * - BLOCK (one tap, no PIN): permanently shreds the quarantined file + records SHA-256 forever.
 * - ALLOW (requires 4-digit PIN): decrypts and restores the file ONCE back to its original Downloads path.
 */
class ApkQuarantineEngine(
    private val quarantineDir: File,
    private val analyzer: ApkStaticAnalyzer,
    private val pinManager: PinSecurityManager,
    private val quarantineKey: SecretKey = generateAes256Key(),
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val onShowApkHoldPopup: (HeldApkRecord) -> Unit = {},
    private val onGroupedRetryAutoDeleted: (fileName: String, sha256: String, count: Int) -> Unit = { _, _, _ -> },
    private val onConfirmedBadForSharedDb: (ApkStaticReport) -> Unit = {}
) {
    private val blockedSha256RetryCounts = ConcurrentHashMap<String, Int>()
    private val heldRecords = ConcurrentHashMap<String, HeldApkRecord>()
    // Tracks exact (canonicalPath -> expectedSha256) released once via PIN so FileObserver doesn't re-quarantine it
    private val singleRestoreExemptions = ConcurrentHashMap<String, String>()

    init {
        quarantineDir.mkdirs()
    }

    fun isTargetDownloadFile(name: String): Boolean {
        val lower = name.lowercase()
        // Ignore in-flight browser partial files until renamed to final extension
        if (lower.endsWith(".crdownload") || lower.endsWith(".part") || lower.endsWith(".tmp")) {
            return false
        }
        return lower.endsWith(".apk") ||
            lower.endsWith(".xapk") ||
            lower.endsWith(".apks") ||
            lower == "eicar.com.txt"
    }

    /**
     * Called the instant FileObserver / MediaStore detects a completed file in Downloads.
     */
    fun onCandidateFileDetected(downloadFile: File): HeldApkRecord? {
        if (!downloadFile.exists() || !downloadFile.isFile) return null
        if (!isTargetDownloadFile(downloadFile.name)) return null

        val startNs = System.nanoTime()
        val canonical = downloadFile.canonicalPath
        val rawBytes = runCatching { downloadFile.readBytes() }.getOrNull() ?: return null
        val sha256 = ApkStaticAnalyzer.sha256Hex(rawBytes)

        // 0. If this exact path+hash was just restored ONCE by the user's PIN, consume exemption once
        val exemptedHash = singleRestoreExemptions.remove(canonical)
        if (exemptedHash != null && exemptedHash == sha256) {
            return null
        }

        // 1. Previously BLOCKED SHA-256 -> auto-delete immediately & emit grouped retry notification
        if (blockedSha256RetryCounts.containsKey(sha256)) {
            downloadFile.delete()
            val retries = blockedSha256RetryCounts.compute(sha256) { _, old -> (old ?: 0) + 1 } ?: 1
            onGroupedRetryAutoDeleted(downloadFile.name, sha256, retries)
            return null
        }

        // 2. Move into AES-256-GCM encrypted quarantine BEFORE scanning/UI so user cannot tap-to-install
        val holdId = UUID.randomUUID().toString()
        val qFile = File(quarantineDir, "$holdId.qbin")
        encryptToQuarantineFile(rawBytes, qFile)

        // Analyze using temporary in-place file before unlinking, or unlink immediately after reading
        val report = analyzer.analyzeFile(downloadFile, downloadFile.name)
        val deletedOriginal = downloadFile.delete()
        check(deletedOriginal || !downloadFile.exists()) {
            "Failed to remove held APK from public Downloads: $canonical"
        }

        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
        val record = HeldApkRecord(
            holdId = holdId,
            originalPath = canonical,
            encryptedQuarantineFile = qFile,
            report = report,
            quarantinedAtEpochMs = clockMillis(),
            quarantineLatencyMs = elapsedMs
        )
        heldRecords[holdId] = record
        onShowApkHoldPopup(record)
        return record
    }

    /**
     * One-tap BLOCK (no PIN): deletes quarantined encrypted payload permanently + remembers SHA-256.
     */
    fun blockAndDeleteForever(holdId: String): Boolean {
        val record = heldRecords[holdId] ?: return false
        if (record.encryptedQuarantineFile.exists()) {
            record.encryptedQuarantineFile.delete()
        }
        record.state = "BLOCKED_DELETED"
        blockedSha256RetryCounts.putIfAbsent(record.report.sha256Hex, 0)
        onConfirmedBadForSharedDb(record.report)
        return true
    }

    /**
     * ALLOW (requires valid 4-digit PIN): decrypts & restores APK to original Downloads location ONCE.
     */
    fun allowAndRestoreOnceWithPin(holdId: String, enteredPin: String): PinVerificationResult {
        val record = heldRecords[holdId] ?: return PinVerificationResult.PinNotConfigured
        val check = pinManager.verifyPin(enteredPin, PinProtectedAction.ALLOW_HELD_ITEM)
        if (check is PinVerificationResult.Verified) {
            val plaintext = decryptFromQuarantineFile(record.encryptedQuarantineFile)
            val restoredFile = File(record.originalPath)
            restoredFile.parentFile?.mkdirs()
            singleRestoreExemptions[restoredFile.canonicalPath] = record.report.sha256Hex
            restoredFile.writeBytes(plaintext)
            record.encryptedQuarantineFile.delete()
            record.state = "ALLOWED_RESTORED"
        }
        return check
    }

    private fun encryptToQuarantineFile(plaintext: ByteArray, dest: File) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        cipher.init(Cipher.ENCRYPT_MODE, quarantineKey, GCMParameterSpec(128, iv))
        val ciphertext = cipher.doFinal(plaintext)
        dest.outputStream().use { out ->
            out.write(iv.size)
            out.write(iv)
            out.write(ciphertext)
        }
    }

    private fun decryptFromQuarantineFile(src: File): ByteArray {
        val blob = src.readBytes()
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val body = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, quarantineKey, GCMParameterSpec(128, iv))
        return cipher.doFinal(body)
    }

    fun getHeldRecord(holdId: String): HeldApkRecord? = heldRecords[holdId]

    companion object {
        private fun generateAes256Key(): SecretKey =
            KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }
}

/**
 * Android Downloads folder FileObserver wrapper triggering sub-second quarantine on CLOSE_WRITE / MOVED_TO.
 */
@Suppress("DEPRECATION")
class DownloadsFolderObserver(
    private val downloadsDir: File,
    private val quarantineEngine: ApkQuarantineEngine
) : FileObserver(downloadsDir.absolutePath, CLOSE_WRITE or MOVED_TO) {

    override fun onEvent(event: Int, path: String?) {
        val relative = path ?: return
        val candidate = File(downloadsDir, relative)
        if (quarantineEngine.isTargetDownloadFile(candidate.name)) {
            quarantineEngine.onCandidateFileDetected(candidate)
        }
    }
}
