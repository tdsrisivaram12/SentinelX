package com.sentinelx.onboarding

import com.sentinelx.core.ShieldPermission

enum class OnboardingStep {
    WELCOME,
    PERMISSIONS,
    USER_AGREEMENT,
    CREATE_PIN,
    COMPLETED_HOME_PROMPT
}

data class OnboardingState(
    val step: OnboardingStep = OnboardingStep.WELCOME,
    val permissionIndex: Int = 0,
    val grantedPermissions: Set<ShieldPermission> = emptySet(),
    val skippedPermissions: Set<ShieldPermission> = emptySet(),
    val agreementScrolledToBottom: Boolean = false,
    val agreementAccepted: Boolean = false,
    val shouldExitApp: Boolean = false,
    val firstPinEntry: String? = null,
    val pinError: String? = null,
    val showTurnOn24x7Prompt: Boolean = false
) {
    val currentPermission: ShieldPermission?
        get() = if (step == OnboardingStep.PERMISSIONS) {
            ShieldPermission.entries.getOrNull(permissionIndex)
        } else {
            null
        }

    /**
     * Section 3.3: The "I Agree" button stays strictly disabled until scrolled to the bottom.
     */
    val isAgreeButtonEnabled: Boolean
        get() = step == OnboardingStep.USER_AGREEMENT && agreementScrolledToBottom
}

/**
 * Pure state reducer for the first-launch flow (Section 3):
 * 1. Welcome (one sentence)
 * 2. One permission per screen (Grant or Skip with plain-language limitation note)
 * 3. Scrollable User Agreement ("I Agree" disabled until bottom; Decline exits app)
 * 4. Create 4-digit PIN (entered twice)
 * 5. Home screen with "Turn on 24/7 protection" prompt
 */
class OnboardingController(
    private val onPersistPin: (String) -> Boolean
) {
    var state: OnboardingState = OnboardingState()
        private set

    fun continueFromWelcome() {
        check(state.step == OnboardingStep.WELCOME) { "Not on Welcome screen" }
        state = state.copy(step = OnboardingStep.PERMISSIONS, permissionIndex = 0)
    }

    fun recordPermissionChoice(granted: Boolean) {
        val current = state.currentPermission ?: error("Not on a permission screen")
        val nextGranted = if (granted) state.grantedPermissions + current else state.grantedPermissions
        val nextSkipped = if (!granted) state.skippedPermissions + current else state.skippedPermissions
        val nextIdx = state.permissionIndex + 1

        state = if (nextIdx < ShieldPermission.entries.size) {
            state.copy(
                permissionIndex = nextIdx,
                grantedPermissions = nextGranted,
                skippedPermissions = nextSkipped
            )
        } else {
            state.copy(
                step = OnboardingStep.USER_AGREEMENT,
                grantedPermissions = nextGranted,
                skippedPermissions = nextSkipped,
                agreementScrolledToBottom = false
            )
        }
    }

    fun onAgreementScrollProgress(scrollOffsetPx: Int, maxScrollOffsetPx: Int) {
        if (state.step != OnboardingStep.USER_AGREEMENT) return
        if (maxScrollOffsetPx > 0 && scrollOffsetPx >= maxScrollOffsetPx) {
            state = state.copy(agreementScrolledToBottom = true)
        }
    }

    fun acceptAgreement() {
        check(state.isAgreeButtonEnabled) {
            "Cannot accept User Agreement before scrolling to the bottom"
        }
        state = state.copy(
            agreementAccepted = true,
            step = OnboardingStep.CREATE_PIN,
            firstPinEntry = null,
            pinError = null
        )
    }

    fun declineAgreement() {
        check(state.step == OnboardingStep.USER_AGREEMENT) { "Not on User Agreement screen" }
        state = state.copy(agreementAccepted = false, shouldExitApp = true)
    }

    fun submitPinCreationStep(pinDigits: String): Boolean {
        check(state.step == OnboardingStep.CREATE_PIN) { "Not on Create PIN screen" }
        if (!PIN_REGEX.matches(pinDigits)) {
            state = state.copy(pinError = "Enter exactly 4 digits (0–9).")
            return false
        }
        val first = state.firstPinEntry
        if (first == null) {
            state = state.copy(firstPinEntry = pinDigits, pinError = null)
            return true
        }
        if (first != pinDigits) {
            state = state.copy(
                firstPinEntry = null,
                pinError = "PINs did not match. Please enter your new 4-digit PIN twice."
            )
            return false
        }
        val saved = onPersistPin(pinDigits)
        if (!saved) {
            state = state.copy(pinError = "Could not secure PIN in device keystore.")
            return false
        }
        state = state.copy(
            step = OnboardingStep.COMPLETED_HOME_PROMPT,
            firstPinEntry = null,
            pinError = null,
            showTurnOn24x7Prompt = true
        )
        return true
    }

    companion object {
        private val PIN_REGEX = Regex("^\\d{4}$")
        const val WELCOME_ONE_SENTENCE =
            "SentinelX quietly holds dangerous links and app downloads before they open, so you can block them in one tap or allow them with your PIN."
    }
}
