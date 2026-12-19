package com.sentinelx.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.sentinelx.SentinelApplication
import com.sentinelx.detection.LocalDomainThreatEvaluator
import com.sentinelx.ui.popup.HoldAlertActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

/**
 * System-wide local DNS-filtering VpnService (Section 2 & Phase 2):
 * - Routes ONLY virtual DNS resolver address (10.88.0.1/32) into the local TUN interface so regular
 *   TCP/HTTPS traffic flows directly through the OS network stack at full speed.
 * - NEVER decrypts HTTPS, NEVER installs a root CA, NEVER logs full URLs.
 * - Flagged domains receive an immediate fail-closed NXDOMAIN while HeldAlertActivity opens.
 */
class SentinelVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerThread: Thread? = null
    private val running = AtomicBoolean(false)

    lateinit var holdEngine: VpnLinkHoldEngine

    override fun onCreate() {
        super.onCreate()
        if (!::holdEngine.isInitialized) {
            val app = application as SentinelApplication
            holdEngine = VpnLinkHoldEngine(
                evaluator = LocalDomainThreatEvaluator(),
                pinManager = app.pinSecurityManager,
                onShowHoldPopup = { session -> launchHoldPopup(session) }
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_VPN) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!running.get()) {
            startTunnel()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun startTunnel() {
        val builder = Builder()
            .setSession("SentinelX Link Shield")
            .setMtu(1500)
            .addAddress(VIRTUAL_TUN_CLIENT_IP, 32)
            .addDnsServer(VIRTUAL_TUN_DNS_IP)
            .addRoute(VIRTUAL_TUN_DNS_IP, 32)

        // Exclude SentinelX itself so upstream protected DNS lookups never loop
        runCatching { builder.addDisallowedApplication(packageName) }

        vpnInterface = builder.establish() ?: return
        running.set(true)

        workerThread = Thread({ runDnsLoop() }, "SentinelX-DnsVpnLoop").apply {
            isDaemon = true
            start()
        }
    }

    private fun runDnsLoop() {
        val pfd = vpnInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(2048)

        while (running.get()) {
            val readLen = runCatching { input.read(buffer) }.getOrDefault(-1)
            if (readLen <= 0) continue

            val dnsPayload = DnsPacketCodec.extractUdpDnsFromIpv4(buffer, readLen) ?: continue
            val query = DnsPacketCodec.parseDnsPayload(dnsPayload) ?: continue

            val decision = holdEngine.onDnsQuery(query.qname)
            val dnsReply = when (decision) {
                DnsGateAction.HOLD_FAIL_CLOSED_NXDOMAIN,
                DnsGateAction.BLOCKED_FOREVER_NXDOMAIN -> DnsPacketCodec.buildNxDomainResponse(query)
                DnsGateAction.FORWARD_UPSTREAM -> forwardDnsUpstreamProtected(dnsPayload) ?: continue
            }

            val ipReply = DnsPacketCodec.wrapDnsReplyInIpv4(buffer.copyOf(readLen), dnsReply)
            runCatching { output.write(ipReply) }
        }
    }

    private fun forwardDnsUpstreamProtected(rawQuery: ByteArray): ByteArray? {
        return DatagramSocket().use { socket ->
            if (!protect(socket)) return null
            socket.soTimeout = 2500
            val upstream = InetAddress.getByName(UPSTREAM_DNS_SERVER)
            socket.send(DatagramPacket(rawQuery, rawQuery.size, upstream, 53))
            val respBuf = ByteArray(1500)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            runCatching {
                socket.receive(respPkt)
                respBuf.copyOf(respPkt.length)
            }.getOrNull()
        }
    }

    private fun stopTunnel() {
        running.set(false)
        workerThread?.interrupt()
        workerThread = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    fun launchHoldPopup(session: HeldLinkSession) {
        val popupIntent = Intent(this, HoldAlertActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(HoldAlertActivity.EXTRA_HOLD_ID, session.holdId)
            putExtra(HoldAlertActivity.EXTRA_ITEM_KIND, "Website link")
            putExtra(HoldAlertActivity.EXTRA_TARGET_NAME, session.domain)
            putExtra(HoldAlertActivity.EXTRA_WHY_DANGEROUS, session.assessment.whyDangerous)
            putExtra(HoldAlertActivity.EXTRA_TRYING_TO_DO, session.assessment.whatTryingToDo)
            putExtra(HoldAlertActivity.EXTRA_TIER_LABEL, session.assessment.tier.plainLabel)
        }
        startActivity(popupIntent)
    }

    companion object {
        const val ACTION_STOP_VPN = "com.sentinelx.ACTION_STOP_VPN"
        private const val VIRTUAL_TUN_CLIENT_IP = "10.88.0.2"
        private const val VIRTUAL_TUN_DNS_IP = "10.88.0.1"
        private const val UPSTREAM_DNS_SERVER = "1.1.1.1"
    }
}
