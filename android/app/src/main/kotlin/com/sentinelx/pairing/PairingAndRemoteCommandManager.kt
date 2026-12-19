package com.sentinelx.pairing

import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

data class PairedDeviceSummary(
    val deviceId: String,
    val name: String,
    val deviceType: String,
    val isPrimary: Boolean,
    val status: String, // PROTECTED | LIMITED | OFFLINE
    val lastSeenIso: String
)

data class SignedRemoteCommand(
    val eventId: String,
    val targetDeviceId: String,
    val action: String, // BLOCK | ALLOW_ONCE
    val signerDeviceId: String,
    val issuedAtIso: String,
    val signatureBase64: String
)

/**
 * Android Pairing & Ed25519 Device Command Signer/Verifier (Section 4 & Phase 5):
 * - Generates device Ed25519 keypair for pairing and command verification.
 * - Primary device signs BLOCK (1 tap) and ALLOW_ONCE (strictly gated by 4-digit PIN!).
 * - Secondary device verifies Primary's Ed25519 signature before executing any remote command.
 * - Removing/revoking a paired device strictly requires the 4-digit PIN.
 */
class DeviceCommandCrypto(
    private val keyPair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
) {
    fun publicKeyPem(): String {
        val b64 = Base64.getEncoder().encodeToString(keyPair.public.encoded)
        return "-----BEGIN PUBLIC KEY-----\n$b64\n-----END PUBLIC KEY-----"
    }

    fun signPrimaryBlockCommand(
        eventId: String,
        targetDeviceId: String,
        primaryDeviceId: String,
        issuedAtIso: String
    ): SignedRemoteCommand {
        val sigB64 = signCanonical(
            keyPair.private,
            eventId,
            targetDeviceId,
            "BLOCK",
            primaryDeviceId,
            issuedAtIso
        )
        return SignedRemoteCommand(
            eventId = eventId,
            targetDeviceId = targetDeviceId,
            action = "BLOCK",
            signerDeviceId = primaryDeviceId,
            issuedAtIso = issuedAtIso,
            signatureBase64 = sigB64
        )
    }

    fun signPrimaryAllowOnceWithPin(
        pinManager: PinSecurityManager,
        enteredPin: String,
        eventId: String,
        targetDeviceId: String,
        primaryDeviceId: String,
        issuedAtIso: String
    ): Pair<PinVerificationResult, SignedRemoteCommand?> {
        val check = pinManager.verifyPin(enteredPin, PinProtectedAction.ALLOW_HELD_ITEM)
        if (check !is PinVerificationResult.Verified) {
            return check to null
        }
        val sigB64 = signCanonical(
            keyPair.private,
            eventId,
            targetDeviceId,
            "ALLOW_ONCE",
            primaryDeviceId,
            issuedAtIso
        )
        return check to SignedRemoteCommand(
            eventId = eventId,
            targetDeviceId = targetDeviceId,
            action = "ALLOW_ONCE",
            signerDeviceId = primaryDeviceId,
            issuedAtIso = issuedAtIso,
            signatureBase64 = sigB64
        )
    }

    fun authorizeDeviceRemovalWithPin(
        pinManager: PinSecurityManager,
        enteredPin: String
    ): PinVerificationResult {
        return pinManager.verifyPin(enteredPin, PinProtectedAction.REMOVE_PAIRED_DEVICE)
    }

    companion object {
        fun canonicalCommandBytes(
            eventId: String,
            targetDeviceId: String,
            action: String,
            signerDeviceId: String,
            issuedAtIso: String
        ): ByteArray =
            "sentinelx-v2-cmd:$eventId:$targetDeviceId:$action:$signerDeviceId:$issuedAtIso"
                .toByteArray(Charsets.UTF_8)

        private fun signCanonical(
            privateKey: PrivateKey,
            eventId: String,
            targetDeviceId: String,
            action: String,
            signerDeviceId: String,
            issuedAtIso: String
        ): String {
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(privateKey)
            sig.update(canonicalCommandBytes(eventId, targetDeviceId, action, signerDeviceId, issuedAtIso))
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        fun verifySignedCommand(
            primaryPublicKeyPem: String,
            command: SignedRemoteCommand
        ): Boolean {
            return runCatching {
                val cleanB64 = primaryPublicKeyPem
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replace("\\s+".toRegex(), "")
                val pubKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(cleanB64)))
                val sig = Signature.getInstance("Ed25519")
                sig.initVerify(pubKey)
                sig.update(
                    canonicalCommandBytes(
                        command.eventId,
                        command.targetDeviceId,
                        command.action,
                        command.signerDeviceId,
                        command.issuedAtIso
                    )
                )
                sig.verify(Base64.getDecoder().decode(command.signatureBase64))
            }.getOrDefault(false)
        }
    }
}
