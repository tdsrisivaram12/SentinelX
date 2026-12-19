package com.sentinelx.vpn

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.Locale

data class ParsedDnsQuery(
    val transactionId: Int,
    val qname: String,
    val qtype: Int,
    val qclass: Int,
    val rawDnsPayload: ByteArray,
    val questionEndOffset: Int
)

/**
 * Pure RFC-1035 DNS & IPv4/UDP packet codec for [SentinelVpnService].
 * Strictly operates on DNS metadata ONLY — never inspects or decrypts TLS/HTTPS application payloads.
 */
object DnsPacketCodec {

    fun parseDnsPayload(dnsBytes: ByteArray): ParsedDnsQuery? {
        if (dnsBytes.size < 12) return null
        val flags = ((dnsBytes[2].toInt() and 0xFF) shl 8) or (dnsBytes[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null // Only intercept outbound queries

        val qdCount = ((dnsBytes[4].toInt() and 0xFF) shl 8) or (dnsBytes[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val txId = ((dnsBytes[0].toInt() and 0xFF) shl 8) or (dnsBytes[1].toInt() and 0xFF)
        var pos = 12
        val labels = mutableListOf<String>()
        while (pos < dnsBytes.size) {
            val len = dnsBytes[pos].toInt() and 0xFF
            pos++
            if (len == 0) break
            if ((len and 0xC0) != 0 || pos + len > dnsBytes.size) return null
            labels += String(dnsBytes, pos, len, Charsets.US_ASCII)
            pos += len
        }
        if (labels.isEmpty() || pos + 4 > dnsBytes.size) return null

        val qtype = ((dnsBytes[pos].toInt() and 0xFF) shl 8) or (dnsBytes[pos + 1].toInt() and 0xFF)
        val qclass = ((dnsBytes[pos + 2].toInt() and 0xFF) shl 8) or (dnsBytes[pos + 3].toInt() and 0xFF)
        val questionEnd = pos + 4

        return ParsedDnsQuery(
            transactionId = txId,
            qname = labels.joinToString(".").lowercase(Locale.ROOT),
            qtype = qtype,
            qclass = qclass,
            rawDnsPayload = dnsBytes,
            questionEndOffset = questionEnd
        )
    }

    /**
     * Synthesizes a clean DNS NXDOMAIN (RCODE = 3) response so held or permanently blocked domains
     * fail closed immediately without connecting to the remote server.
     */
    fun buildNxDomainResponse(query: ParsedDnsQuery): ByteArray {
        val out = ByteArrayOutputStream(query.questionEndOffset)
        // Transaction ID
        out.write((query.transactionId ushr 8) and 0xFF)
        out.write(query.transactionId and 0xFF)
        // Flags: QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN) -> 0x8183
        out.write(0x81)
        out.write(0x83)
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        // Copy original Question section verbatim
        out.write(query.rawDnsPayload, 12, query.questionEndOffset - 12)
        return out.toByteArray()
    }

    /**
     * Extracts UDP DNS payload from an IPv4 packet destined to port 53.
     */
    fun extractUdpDnsFromIpv4(packet: ByteArray, length: Int): ByteArray? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17 || length < ihl + 8) return null // 17 = UDP
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null
        val udpPayloadOffset = ihl + 8
        return packet.copyOfRange(udpPayloadOffset, length)
    }

    /**
     * Wraps a DNS response payload back into an IPv4/UDP packet swapping source and destination.
     */
    fun wrapDnsReplyInIpv4(requestIpPacket: ByteArray, dnsReply: ByteArray): ByteArray {
        val ihl = (requestIpPacket[0].toInt() and 0x0F) * 4
        val udpLen = 8 + dnsReply.size
        val totalLen = 20 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        // IPv4 header (20 bytes)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0.toShort())
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte())           // TTL
        buf.put(17.toByte())           // UDP
        buf.putShort(0.toShort())      // Checksum placeholder
        // Swap src (12..15) and dst (16..19) IP
        buf.put(requestIpPacket, 16, 4)
        buf.put(requestIpPacket, 12, 4)

        // Compute IPv4 header checksum
        val arr = buf.array()
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = sum.inv() and 0xFFFF
        buf.putShort(10, checksum.toShort())

        // UDP header (swap src/dst ports, zero UDP checksum allowed in IPv4)
        buf.position(20)
        buf.put(requestIpPacket, ihl + 2, 2) // old dst port (53) -> new src port
        buf.put(requestIpPacket, ihl, 2)     // old src port -> new dst port
        buf.putShort(udpLen.toShort())
        buf.putShort(0.toShort())
        buf.put(dnsReply)
        return arr
    }
}
