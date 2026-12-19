package com.sentinelx.detection

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Verifies Ed25519-signed Shared Threat Database bundles offline on Android / JVM (Section 5)
 * and builds k-anonymity 6-hex prefix requests so full URLs or hashes are never exposed in live lookups.
 */
object SignedThreatBundleVerifier {

    fun verifyEd25519Signature(
        publicKeyPem: String,
        canonicalBundleJsonBytes: ByteArray,
        signatureBase64: String
    ): Boolean {
        return runCatching {
            val cleanB64 = publicKeyPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("\\s+".toRegex(), "")
            val keyBytes = Base64.getDecoder().decode(cleanB64)
            val pubKey = KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(keyBytes))
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(pubKey)
            sig.update(canonicalBundleJsonBytes)
            sig.verify(Base64.getDecoder().decode(signatureBase64))
        }.getOrDefault(false)
    }

    fun buildKAnonymityLookupPath(fullSha256Hex: String): String {
        require(fullSha256Hex.matches(Regex("^[0-9a-f]{64}$"))) {
            "Expected lowercase 64-hex SHA-256"
        }
        val prefix6 = fullSha256Hex.substring(0, 6)
        return "/threats/lookup/$prefix6"
    }
}
