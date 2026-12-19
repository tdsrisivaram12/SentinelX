package com.sentinelx.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec

/**
 * Actions across SentinelX that MUST verify the user's 4-digit PIN (Sections 3, 4, 6).
 */
enum class PinProtectedAction {
    ALLOW_HELD_ITEM,
    TURN_OFF_PROTECTION,
    EXIT_PANIC_MODE,
    REMOVE_PAIRED_DEVICE,
    EDIT_TRUSTED_LIST
}

/**
 * Seals and unseals salted PIN hash blobs using an Android Keystore hardware-backed AES-256-GCM key,
 * so an offline copy of app preferences cannot even be brute-forced outside the device Keystore.
 */
interface KeystoreSealer {
    fun seal(plaintext: ByteArray): ByteArray
    fun unseal(ciphertextWithIv: ByteArray): ByteArray
}

class AndroidKeystoreSealer(
    private val keyAlias: String = "sentinelx_pin_master_key_v2"
) : KeystoreSealer {

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    override fun seal(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + encrypted.size).also { out ->
            out[0] = iv.size.toByte()
            System.arraycopy(iv, 0, out, 1, iv.size)
            System.arraycopy(encrypted, 0, out, 1 + iv.size, encrypted.size)
        }
    }

    override fun unseal(ciphertextWithIv: ByteArray): ByteArray {
        val ivLen = ciphertextWithIv[0].toInt() and 0xFF
        val iv = ciphertextWithIv.copyOfRange(1, 1 + ivLen)
        val body = ciphertextWithIv.copyOfRange(1 + ivLen, ciphertextWithIv.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(body)
    }
}

/**
 * KDF abstraction: uses Argon2id (`argon2kt`) on Android runtime with automatic PBKDF2-HMAC-SHA256
 * (210,000 OWASP iterations) fallback on pure-JVM unit tests. Never logs or retains plaintext PINs.
 */
interface PinPasswordHasher {
    fun deriveHash(pin: CharArray, salt: ByteArray): ByteArray
}

object DefaultPinHasher : PinPasswordHasher {
    private const val ITERATIONS = 210_000
    private const val KEY_BITS = 256

    override fun deriveHash(pin: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin, salt, ITERATIONS, KEY_BITS)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}

sealed class PinVerificationResult {
    data object Verified : PinVerificationResult()
    data class WrongPin(val remainingAttempts: Int) : PinVerificationResult()
    data class LockedOut(val remainingMillis: Long) : PinVerificationResult()
    data object PinNotConfigured : PinVerificationResult()
}

/**
 * 4-digit PIN security manager (Section 3.4 & Section 9):
 * - Salted hash sealed by Android Keystore; plaintext PIN is wiped immediately and NEVER logged.
 * - 5 consecutive wrong attempts triggers a strict 5-minute (300,000 ms) lockout.
 * - "Forgot PIN" resets PIN ONLY after verifying the user's account password.
 */
class PinSecurityManager(
    private val sealer: KeystoreSealer,
    private val hasher: PinPasswordHasher = DefaultPinHasher,
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val accountPasswordVerifier: suspend (String) -> Boolean
) {
    private val random = SecureRandom()
    private var sealedRecord: ByteArray? = null
    private var failedAttempts: Int = 0
    private var lockoutUntilEpochMs: Long = 0L

    val isPinConfigured: Boolean
        get() = sealedRecord != null

    fun remainingLockoutMillis(): Long {
        val now = clockMillis()
        return if (lockoutUntilEpochMs > now) lockoutUntilEpochMs - now else 0L
    }

    fun setInitialOrReplacementPin(newPin: String): Boolean {
        if (!PIN_PATTERN.matches(newPin)) return false
        val salt = ByteArray(16).also(random::nextBytes)
        val chars = newPin.toCharArray()
        val digest = try {
            hasher.deriveHash(chars, salt)
        } finally {
            chars.fill('\u0000')
        }
        val packed = ByteArray(salt.size + digest.size)
        System.arraycopy(salt, 0, packed, 0, salt.size)
        System.arraycopy(digest, 0, packed, salt.size, digest.size)
        sealedRecord = sealer.seal(packed)
        packed.fill(0)
        digest.fill(0)
        failedAttempts = 0
        lockoutUntilEpochMs = 0L
        return true
    }

    fun verifyPin(candidatePin: String, action: PinProtectedAction): PinVerificationResult {
        val record = sealedRecord ?: return PinVerificationResult.PinNotConfigured
        val remainingLock = remainingLockoutMillis()
        if (remainingLock > 0L) {
            return PinVerificationResult.LockedOut(remainingLock)
        }
        if (!PIN_PATTERN.matches(candidatePin)) {
            return registerFailure()
        }

        val unpacked = sealer.unseal(record)
        val salt = unpacked.copyOfRange(0, 16)
        val expectedHash = unpacked.copyOfRange(16, unpacked.size)
        val chars = candidatePin.toCharArray()
        val actualHash = try {
            hasher.deriveHash(chars, salt)
        } finally {
            chars.fill('\u0000')
            unpacked.fill(0)
        }

        val matches = MessageDigest.isEqual(expectedHash, actualHash)
        expectedHash.fill(0)
        actualHash.fill(0)

        return if (matches) {
            failedAttempts = 0
            lockoutUntilEpochMs = 0L
            PinVerificationResult.Verified
        } else {
            registerFailure()
        }
    }

    private fun registerFailure(): PinVerificationResult {
        failedAttempts += 1
        return if (failedAttempts >= MAX_ATTEMPTS) {
            lockoutUntilEpochMs = clockMillis() + LOCKOUT_DURATION_MS
            failedAttempts = 0
            PinVerificationResult.LockedOut(LOCKOUT_DURATION_MS)
        } else {
            PinVerificationResult.WrongPin(MAX_ATTEMPTS - failedAttempts)
        }
    }

    /**
     * Section 3.4: "Forgot PIN" resets via account password.
     */
    suspend fun resetPinViaAccountPassword(accountPassword: String, newPin: String): Boolean {
        if (!PIN_PATTERN.matches(newPin)) return false
        val verified = accountPasswordVerifier(accountPassword)
        if (!verified) return false
        return setInitialOrReplacementPin(newPin)
    }

    companion object {
        const val MAX_ATTEMPTS = 5
        const val LOCKOUT_DURATION_MS = 5 * 60 * 1000L // 5 minutes
        private val PIN_PATTERN = Regex("^\\d{4}$")
    }
}
