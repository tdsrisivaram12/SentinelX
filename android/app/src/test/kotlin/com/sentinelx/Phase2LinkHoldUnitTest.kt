package com.sentinelx

import com.sentinelx.core.ResultTier
import com.sentinelx.detection.CachedDomainThreat
import com.sentinelx.detection.LocalDomainThreatEvaluator
import com.sentinelx.security.KeystoreSealer
import com.sentinelx.security.PinSecurityManager
import com.sentinelx.security.PinVerificationResult
import com.sentinelx.vpn.DnsGateAction
import com.sentinelx.vpn.DnsPacketCodec
import com.sentinelx.vpn.HeldLinkSession
import com.sentinelx.vpn.VpnLinkHoldEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class Phase2LinkHoldUnitTest {

    private val passthroughSealer = object : KeystoreSealer {
        override fun seal(plaintext: ByteArray): ByteArray = plaintext.copyOf()
        override fun unseal(ciphertextWithIv: ByteArray): ByteArray = ciphertextWithIv.copyOf()
    }

    private fun buildRawDnsQuery(domain: String, txId: Int = 0x1A2B): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // QTYPE=A, QCLASS=IN
        return out.toByteArray()
    }

    @Test
    fun flaggedDomainHeldInVpnBlockForeverAndAllowOnceRequiresPin() {
        var nowMs = 5_000_000L
        val pm = PinSecurityManager(passthroughSealer, clockMillis = { nowMs }) { true }
        pm.setInitialOrReplacementPin("2580")

        val evaluator = LocalDomainThreatEvaluator(
            sharedThreatCache = mapOf(
                "evil-phish-login.test" to CachedDomainThreat(
                    domainSha256 = "abc",
                    tier = ResultTier.KNOWN_BAD,
                    category = "phishing",
                    whyDangerous = "Known phishing site reported by 42 users",
                    whatTryingToDo = "Steal login password"
                )
            )
        )

        var lastPopup: HeldLinkSession? = null
        var retryAlerts = 0
        var reminders = 0
        val engine = VpnLinkHoldEngine(
            evaluator = evaluator,
            pinManager = pm,
            clockMillis = { nowMs },
            onShowHoldPopup = { lastPopup = it },
            onGroupedRetryBlocked = { retryAlerts++ },
            onHoldReminderDue = { reminders++ }
        )

        // Parse real RFC 1035 DNS packet for evil-phish-login.test
        val parsed = DnsPacketCodec.parseDnsPayload(buildRawDnsQuery("evil-phish-login.test"))
        assertNotNull(parsed)
        assertEquals("evil-phish-login.test", parsed!!.qname)

        // 1. First navigation in Chrome -> HELD (fail-closed NXDOMAIN) + popup shown
        assertEquals(DnsGateAction.HOLD_FAIL_CLOSED_NXDOMAIN, engine.onDnsQuery(parsed.qname))
        assertNotNull(lastPopup)
        val nxReply = DnsPacketCodec.buildNxDomainResponse(parsed)
        assertEquals(3, nxReply[3].toInt() and 0x0F) // RCODE 3 = NXDOMAIN

        // 2. Undecided reminders: +1 min fires reminder #1, +15 min fires reminder #2
        nowMs += 60_000L
        assertEquals(1, engine.dispatchDueReminders().size)
        nowMs += 15 * 60_000L
        assertEquals(1, engine.dispatchDueReminders().size)
        assertEquals(2, reminders)

        // 3. ALLOW with wrong PIN -> rejected; right PIN -> releases ONCE, subsequent visit holds again!
        assertTrue(engine.allowOnceWithPin(lastPopup!!.holdId, "0000") is PinVerificationResult.WrongPin)
        assertEquals(PinVerificationResult.Verified, engine.allowOnceWithPin(lastPopup!!.holdId, "2580"))
        assertEquals(DnsGateAction.FORWARD_UPSTREAM, engine.onDnsQuery("evil-phish-login.test"))
        // Next visit is NOT permanently trusted -> held again!
        assertEquals(DnsGateAction.HOLD_FAIL_CLOSED_NXDOMAIN, engine.onDnsQuery("evil-phish-login.test"))

        // 4. BLOCK (one tap, no PIN) -> never opens again on repeated retries + grouped notification
        assertTrue(engine.blockForever(lastPopup!!.holdId))
        repeat(5) {
            assertEquals(DnsGateAction.BLOCKED_FOREVER_NXDOMAIN, engine.onDnsQuery("evil-phish-login.test"))
        }
        assertEquals(5, retryAlerts)
    }
}
