package com.sentinelx.apk

import com.sentinelx.core.ResultTier
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.zip.ZipFile

data class ApkStaticReport(
    val fileName: String,
    val sha256Hex: String,
    val packageName: String?,
    val signingCertSha256: String?,
    val requestedPermissions: Set<String>,
    val boundPrivilegedServices: Set<String>,
    val isEicarTestFile: Boolean,
    val riskScore: Double,
    val tier: ResultTier,
    val whyDangerous: String,
    val whatTryingToDo: String
)

/**
 * Static APK & EICAR analyzer (Sections 3, 5, 8):
 * - Computes SHA-256 hash for instant shared-threat DB lookup and retry auto-deletion.
 * - Detects standard EICAR test payloads safely without ever executing code.
 * - Extracts package name, requested permissions (supporting both plain XML & binary AXML string pools),
 *   and META-INF signing certificate SHA-256 fingerprint.
 * - Scores permission combinations using the exported ONNX / linear feature weights.
 */
class ApkStaticAnalyzer(
    private val knownBadSha256: Map<String, String> = emptyMap() // sha256 -> reason
) {

    fun analyzeFile(file: File, originalDisplayName: String = file.name): ApkStaticReport {
        val rawBytes = file.readBytes()
        val sha256 = sha256Hex(rawBytes)

        // 1. EICAR test file check (Section 0 safe testing)
        val asciiHead = String(rawBytes.take(128).toByteArray(), StandardCharsets.ISO_8859_1)
        if (sha256 == EICAR_SHA256 || asciiHead.contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")) {
            return ApkStaticReport(
                fileName = originalDisplayName,
                sha256Hex = sha256,
                packageName = null,
                signingCertSha256 = null,
                requestedPermissions = emptySet(),
                boundPrivilegedServices = emptySet(),
                isEicarTestFile = true,
                riskScore = 1.0,
                tier = ResultTier.KNOWN_BAD,
                whyDangerous = "Standard EICAR security test signature detected.",
                whatTryingToDo = "Verify that SentinelX quarantines dangerous downloads before they open."
            )
        }

        // 2. Shared Threat DB instant hash hit
        val sharedDbReason = knownBadSha256[sha256]
        var pkgName: String? = null
        var certHash: String? = null
        val permissions = linkedSetOf<String>()
        val services = linkedSetOf<String>()

        runCatching {
            ZipFile(file).use { zf ->
                val manifestEntry = zf.getEntry("AndroidManifest.xml")
                if (manifestEntry != null) {
                    val mBytes = zf.getInputStream(manifestEntry).use { it.readBytes() }
                    val extracted = extractManifestStrings(mBytes)
                    pkgName = extracted.first
                    permissions.addAll(extracted.second)
                    services.addAll(extracted.third)
                }

                val certEntry = zf.entries().asSequence().firstOrNull { entry ->
                    val upper = entry.name.uppercase()
                    upper.startsWith("META-INF/") &&
                        (upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"))
                }
                if (certEntry != null) {
                    val certBytes = zf.getInputStream(certEntry).use { it.readBytes() }
                    certHash = sha256Hex(certBytes)
                }
            }
        }

        if (sharedDbReason != null) {
            return ApkStaticReport(
                fileName = originalDisplayName,
                sha256Hex = sha256,
                packageName = pkgName,
                signingCertSha256 = certHash,
                requestedPermissions = permissions,
                boundPrivilegedServices = services,
                isEicarTestFile = false,
                riskScore = 1.0,
                tier = ResultTier.KNOWN_BAD,
                whyDangerous = sharedDbReason,
                whatTryingToDo = "Install a known dangerous app flagged in the SentinelX threat database."
            )
        }

        // 3. Score high-risk Android permissions & privileged service bindings
        val allCapabilities = permissions + services
        val (score, reasons, actions) = scoreCapabilities(allCapabilities, certHash == null)

        val tier = when {
            score >= 0.75 -> ResultTier.LIKELY_MALICIOUS
            score >= 0.35 -> ResultTier.SUSPICIOUS
            else -> ResultTier.SUSPICIOUS // Sideloaded APK outside store is always held for conscious decision
        }

        val whyLine = if (reasons.isNotEmpty()) {
            "Asks to ${reasons.joinToString(", ")}."
        } else {
            "Unverified APK installer downloaded outside the app store."
        }
        val tryingLine = if (actions.isNotEmpty()) {
            actions.joinToString("; ") + "."
        } else {
            "Install an app (${pkgName ?: originalDisplayName}) directly onto your phone."
        }

        return ApkStaticReport(
            fileName = originalDisplayName,
            sha256Hex = sha256,
            packageName = pkgName,
            signingCertSha256 = certHash,
            requestedPermissions = permissions,
            boundPrivilegedServices = services,
            isEicarTestFile = false,
            riskScore = score,
            tier = tier,
            whyDangerous = whyLine,
            whatTryingToDo = tryingLine
        )
    }

    /**
     * Parses both UTF-8 XML manifests (synthetic/test APKs) and UTF-8/UTF-16 string pools inside binary AXML.
     */
    private fun extractManifestStrings(bytes: ByteArray): Triple<String?, Set<String>, Set<String>> {
        // Normalize UTF-16LE zero interleaved bytes in binary AXML as well as UTF-8 text
        val utf8Text = String(bytes, StandardCharsets.ISO_8859_1)
        val strippedNulls = utf8Text.replace("\u0000", "")
        val combined = "$utf8Text\n$strippedNulls"

        val pkgMatch = Regex("""package\s*=\s*"([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)"""")
            .find(combined)?.groupValues?.get(1)

        val perms = mutableSetOf<String>()
        val services = mutableSetOf<String>()
        val permRegex = Regex("""android\.permission\.[A-Z0-9_]+""")
        for (m in permRegex.findAll(combined)) {
            val token = m.value
            if (token == "android.permission.BIND_ACCESSIBILITY_SERVICE" ||
                token == "android.permission.BIND_DEVICE_ADMIN"
            ) {
                services += token
            } else {
                perms += token
            }
        }
        return Triple(pkgName = pkgMatch, second = perms, third = services)
    }

    private fun scoreCapabilities(
        capabilities: Set<String>,
        unsignedArchive: Boolean
    ): Triple<Double, List<String>, List<String>> {
        var score = 0.0
        val reasons = mutableListOf<String>()
        val actions = mutableListOf<String>()

        val hasSms = capabilities.any {
            it.endsWith(".READ_SMS") || it.endsWith(".RECEIVE_SMS") || it.endsWith(".SEND_SMS")
        }
        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in capabilities
        val hasDeviceAdmin = "android.permission.BIND_DEVICE_ADMIN" in capabilities
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in capabilities
        val hasInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in capabilities
        val hasCallOrMic = capabilities.any {
            it.endsWith(".READ_CALL_LOG") || it.endsWith(".RECORD_AUDIO")
        }

        if (hasSms) {
            score += 0.40
            reasons += "read your SMS messages & OTPs"
            actions += "Intercept bank or login one-time passcodes"
        }
        if (hasAccessibility) {
            score += 0.45
            reasons += "control the screen (Accessibility service)"
            actions += "Read screen content and tap buttons automatically"
        }
        if (hasOverlay) {
            score += 0.25
            reasons += "draw fake screens over other apps"
            actions += "Show deceptive popups over banking or chat apps"
        }
        if (hasDeviceAdmin) {
            score += 0.35
            reasons += "become a Device Admin"
            actions += "Make itself harder to uninstall"
        }
        if (hasInstallPackages) {
            score += 0.25
            reasons += "silently prompt extra APK installs"
        }
        if (hasCallOrMic) {
            score += 0.20
            reasons += "access call logs or microphone"
        }
        if (unsignedArchive) {
            score += 0.20
        }
        // Toxic stalkerware / banking trojan combo bonus (SMS + Accessibility/Overlay)
        if (hasSms && (hasAccessibility || hasOverlay)) {
            score += 0.25
        }

        return Triple(score.coerceAtMost(1.0), reasons, actions)
    }

    companion object {
        const val EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

        fun sha256Hex(data: ByteArray): String {
            return MessageDigest.getInstance("SHA-256")
                .digest(data)
                .joinToString("") { "%02x".format(it) }
        }
    }
}
