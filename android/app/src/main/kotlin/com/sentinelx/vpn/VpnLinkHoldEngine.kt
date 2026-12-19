package com.sentinelx.vpn

import com.sentinelx.core.ResultTier
import com.sentinelx.detection.LocalDomainThreatEvaluator
import com.sentinelx.detection.ThreatAssessment
import com.sentinelx.security.PinProtectedAction
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

enum class DnsGateAction {
    FORWARD_UPSTREAM,
    HOLD_FAIL_CLOSED_NXDOMAIN,
    BLOCKED_FOREVER_NXDOMAIN
}

data class HeldLinkSession(
    val holdId: String,
    val domain: String,
    val assessment: ThreatAssessment,
    val heldAtEpochMs: Long,
    var state: String = "HELD", // HELD | BLOCKED | ALLOWED_ONCE
    var nextReminderEpochMs: Long = heldAtEpochMs + FIRST_REMINDER_DELAY_MS,
    var reminderCount: Int = 0
)

data class GroupedRetryNotification(
    val groupKey: String = "sentinelx_retry_blocked_group",
    val domain: String,
    val totalRetriesBlockedForDomain: Int,
    val totalDistinctBlockedDomains: Int
)

/**
 * Core fail-closed Link HOLD decision engine (Section 3):
 * - Default state while waiting for a user decision is HELD (fail-closed NXDOMAIN).
 * - Block = one tap, no PIN, blocks forever on every retry with grouped (non-spammy) notification.
 * - Allow = requires valid 4-digit PIN, grants a single-use release lease (never permanent allow).
 * - Trusted List = separate Settings list, mutated ONLY after 4-digit PIN verification.
 * - No decision = stays HELD; emits reminder at +1 minute, then every +15 minutes.
 */
class VpnLinkHoldEngine(
    private val evaluator: LocalDomainThreatEvaluator,
    private val pinManager: PinSecurityManager,
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val onShowHoldPopup: (HeldLinkSession) -> Unit = {},
    private val onGroupedRetryBlocked: (GroupedRetryNotification) -> Unit = {},
    private val onHoldReminderDue: (HeldLinkSession) -> Unit = {},
    private val onThreatConfirmedBlockedForSharedDb: (ThreatAssessment) -> Unit = {}
) {
    private val permanentlyBlocked = ConcurrentHashMap<String, Int>() // domain -> retry count
    private val trustedDomains = ConcurrentHashMap.newKeySet<String>()
    private val singleUseAllowTokens = ConcurrentHashMap<String, Long>() // domain -> expiresAtMs
    private val heldByDomain = ConcurrentHashMap<String, HeldLinkSession>()
    private val heldById = ConcurrentHashMap<String, HeldLinkSession>()

    @Volatile
    var isPanicHoldActive: Boolean = false

    fun onDnsQuery(rawQname: String): DnsGateAction {
        val domain = evaluator.normalizeDomainOnly(rawQname)
        val now = clockMillis()

        // 1. Permanently blocked domain -> block forever & group retry notification
        if (permanentlyBlocked.containsKey(domain)) {
            val retries = permanentlyBlocked.compute(domain) { _, old -> (old ?: 0) + 1 } ?: 1
            onGroupedRetryBlocked(
                GroupedRetryNotification(
                    domain = domain,
                    totalRetriesBlockedForDomain = retries,
                    totalDistinctBlockedDomains = permanentlyBlocked.size
                )
            )
            return DnsGateAction.BLOCKED_FOREVER_NXDOMAIN
        }

        // 2. Trusted list (configured in Settings behind PIN)
        if (trustedDomains.contains(domain)) {
            return DnsGateAction.FORWARD_UPSTREAM
        }

        // 3. One-time PIN release token (consumes single-release lease)
        val allowUntil = singleUseAllowTokens.remove(domain)
        if (allowUntil != null && now <= allowUntil) {
            return DnsGateAction.FORWARD_UPSTREAM
        }

        // 4. Already held and waiting for decision -> keep holding (fail-closed)
        val existingHold = heldByDomain[domain]
        if (existingHold != null && existingHold.state == "HELD") {
            return DnsGateAction.HOLD_FAIL_CLOSED_NXDOMAIN
        }

        // 5. Evaluate threat tier (or Panic Hold override)
        val assessment = evaluator.evaluateDomain(domain)
        val mustHold = isPanicHoldActive || assessment.tier.triggersHoldPopup

        if (!mustHold) {
            return DnsGateAction.FORWARD_UPSTREAM
        }

        val effectiveAssessment = if (isPanicHoldActive && !assessment.tier.triggersHoldPopup) {
            assessment.copy(
                tier = ResultTier.SUSPICIOUS,
                whyDangerous = "Panic Hold is active — all new websites are held until you decide.",
                whatTryingToDo = "Open $domain while Panic Hold is turned on."
            )
        } else {
            assessment
        }

        val session = HeldLinkSession(
            holdId = UUID.randomUUID().toString(),
            domain = domain,
            assessment = effectiveAssessment,
            heldAtEpochMs = now
        )
        heldByDomain[domain] = session
        heldById[session.holdId] = session
        onShowHoldPopup(session)
        return DnsGateAction.HOLD_FAIL_CLOSED_NXDOMAIN
    }

    /**
     * One-tap BLOCK (no PIN required): blocks forever + reports anonymized indicator to Shared Threat DB.
     */
    fun blockForever(holdId: String): Boolean {
        val session = heldById[holdId] ?: return false
        session.state = "BLOCKED"
        heldByDomain.remove(session.domain)
        permanentlyBlocked.putIfAbsent(session.domain, 0)
        onThreatConfirmedBlockedForSharedDb(session.assessment)
        return true
    }

    /**
     * PIN-gated ALLOW: releases ONCE if and only if the 4-digit PIN is verified.
     */
    fun allowOnceWithPin(holdId: String, enteredPin: String): PinVerificationResult {
        val session = heldById[holdId] ?: return PinVerificationResult.PinNotConfigured
        val check = pinManager.verifyPin(enteredPin, PinProtectedAction.ALLOW_HELD_ITEM)
        if (check is PinVerificationResult.Verified) {
            session.state = "ALLOWED_ONCE"
            heldByDomain.remove(session.domain)
            // Single-use token valid for one navigation lookup within 30s
            singleUseAllowTokens[session.domain] = clockMillis() + SINGLE_RELEASE_TTL_MS
        }
        return check
    }

    /**
     * Settings Trusted List mutation — strictly requires valid 4-digit PIN.
     */
    fun addTrustedDomainWithPin(rawDomain: String, enteredPin: String): PinVerificationResult {
        val check = pinManager.verifyPin(enteredPin, PinProtectedAction.EDIT_TRUSTED_LIST)
        if (check is PinVerificationResult.Verified) {
            trustedDomains.add(evaluator.normalizeDomainOnly(rawDomain))
        }
        return check
    }

    fun removeTrustedDomainWithPin(rawDomain: String, enteredPin: String): PinVerificationResult {
        val check = pinManager.verifyPin(enteredPin, PinProtectedAction.EDIT_TRUSTED_LIST)
        if (check is PinVerificationResult.Verified) {
            trustedDomains.remove(evaluator.normalizeDomainOnly(rawDomain))
        }
        return check
    }

    /**
     * Section 3: No decision -> stays held; reminder notification after 1 minute, then every 15 minutes.
     */
    fun dispatchDueReminders(): List<HeldLinkSession> {
        val now = clockMillis()
        val fired = mutableListOf<HeldLinkSession>()
        for (session in heldByDomain.values) {
            if (session.state == "HELD" && now >= session.nextReminderEpochMs) {
                session.reminderCount += 1
                session.nextReminderEpochMs = now + SUBSEQUENT_REMINDER_INTERVAL_MS
                onHoldReminderDue(session)
                fired += session
            }
        }
        return fired
    }

    fun getHeldSession(holdId: String): HeldLinkSession? = heldById[holdId]

    companion object {
        const val FIRST_REMINDER_DELAY_MS = 60_000L              // 1 minute
        const val SUBSEQUENT_REMINDER_INTERVAL_MS = 15 * 60_000L // 15 minutes
        const val SINGLE_RELEASE_TTL_MS = 30_000L
    }
}
