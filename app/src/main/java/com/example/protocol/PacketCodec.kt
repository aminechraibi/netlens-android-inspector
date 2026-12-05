package com.example.protocol

import java.net.InetAddress
import java.nio.ByteBuffer

data class Ip4Packet(
    val version: Int,
    val headerLength: Int,
    val protocol: Int,
    val totalLength: Int,
    val identification: Int,
    val ttl: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val payloadOffset: Int,
    val payloadLength: Int
) {
    val srcIpString: String get() = InetAddress.getByAddress(srcIp).hostAddress ?: "0.0.0.0"
    val dstIpString: String get() = InetAddress.getByAddress(dstIp).hostAddress ?: "0.0.0.0"
}

data class TcpHeader(
    val srcPort: Int,
    val dstPort: Int,
    val seqNum: Long,
    val ackNum: Long,
    val headerLength: Int,
    val flags: Int,
    val windowSize: Int
) {
    val isFin: Boolean get() = (flags and FLAG_FIN) != 0
    val isSyn: Boolean get() = (flags and FLAG_SYN) != 0
    val isRst: Boolean get() = (flags and FLAG_RST) != 0
    val isPsh: Boolean get() = (flags and FLAG_PSH) != 0
    val isAck: Boolean get() = (flags and FLAG_ACK) != 0

    fun flagLabels(): Set<String> = buildSet {
        if (isSyn) add("SYN")
        if (isAck) add("ACK")
        if (isFin) add("FIN")
        if (isRst) add("RST")
        if (isPsh) add("PSH")
    }

    companion object {
        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10
    }
}

data class UdpHeader(
    val srcPort: Int,
    val dstPort: Int,
    val length: Int
)

data class TlsClientHelloInfo(
    val tlsVersion: String,
    val sni: String?,
    val alpnProtocols: List<String>
)

object PacketCodec {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    fun parseIp4(buffer: ByteArray, length: Int): Ip4Packet? {
        if (length < 20) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val totalLen = ((buffer[2].toInt() and 0xFF) shl 8) or (buffer[3].toInt() and 0xFF)
        val effectiveTotal = minOf(totalLen, length)
        if (effectiveTotal < ihl) return null

        val id = ((buffer[4].toInt() and 0xFF) shl 8) or (buffer[5].toInt() and 0xFF)
        val ttl = buffer[8].toInt() and 0xFF
        val proto = buffer[9].toInt() and 0xFF
        val srcIp = buffer.copyOfRange(12, 16)
        val dstIp = buffer.copyOfRange(16, 20)

        return Ip4Packet(
            version = version,
            headerLength = ihl,
            protocol = proto,
            totalLength = effectiveTotal,
            identification = id,
            ttl = ttl,
            srcIp = srcIp,
            dstIp = dstIp,
            payloadOffset = ihl,
            payloadLength = effectiveTotal - ihl
        )
    }

    fun parseTcp(buffer: ByteArray, offset: Int, availableLength: Int): TcpHeader? {
        if (availableLength < 20 || offset + 20 > buffer.size) return null
        val bb = ByteBuffer.wrap(buffer, offset, availableLength)
        val srcPort = bb.short.toInt() and 0xFFFF
        val dstPort = bb.short.toInt() and 0xFFFF
        val seq = bb.int.toLong() and 0xFFFFFFFFL
        val ack = bb.int.toLong() and 0xFFFFFFFFL
        val dataOffsetAndFlags = bb.short.toInt() and 0xFFFF
        val headerLen = ((dataOffsetAndFlags ushr 12) and 0x0F) * 4
        if (headerLen < 20 || availableLength < headerLen) return null
        val flags = dataOffsetAndFlags and 0x3F
        val window = bb.short.toInt() and 0xFFFF
        return TcpHeader(
            srcPort = srcPort,
            dstPort = dstPort,
            seqNum = seq,
            ackNum = ack,
            headerLength = headerLen,
            flags = flags,
            windowSize = window
        )
    }

    fun parseUdp(buffer: ByteArray, offset: Int, availableLength: Int): UdpHeader? {
        if (availableLength < 8 || offset + 8 > buffer.size) return null
        val srcPort = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
        val dstPort = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
        val len = ((buffer[offset + 4].toInt() and 0xFF) shl 8) or (buffer[offset + 5].toInt() and 0xFF)
        return UdpHeader(srcPort, dstPort, len)
    }

    fun buildTcpIp4Packet(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        includeMssOption: Boolean = false
    ): ByteArray {
        val optionsLen = if (includeMssOption) 4 else 0
        val tcpHeaderLen = 20 + optionsLen
        val totalLen = 20 + tcpHeaderLen + payload.size
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00
        pkt[5] = 0x01
        pkt[6] = 0x40 // Don't fragment
        pkt[7] = 0x00
        pkt[8] = 64 // TTL
        pkt[9] = PROTO_TCP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val ipSum = computeChecksum(pkt, 0, 20)
        pkt[10] = ((ipSum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()

        // TCP Header
        val t = 20
        pkt[t] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[t + 1] = (srcPort and 0xFF).toByte()
        pkt[t + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[t + 3] = (dstPort and 0xFF).toByte()
        writeUInt32(pkt, t + 4, seqNum)
        writeUInt32(pkt, t + 8, ackNum)
        val dataOffsetWords = tcpHeaderLen / 4
        pkt[t + 12] = ((dataOffsetWords shl 4) and 0xF0).toByte()
        pkt[t + 13] = (flags and 0x3F).toByte()
        pkt[t + 14] = ((windowSize ushr 8) and 0xFF).toByte()
        pkt[t + 15] = (windowSize and 0xFF).toByte()

        if (includeMssOption) {
            // MSS = 1360 bytes
            pkt[t + 20] = 0x02
            pkt[t + 21] = 0x04
            pkt[t + 22] = (1360 ushr 8).toByte()
            pkt[t + 23] = (1360 and 0xFF).toByte()
        }

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, 20 + tcpHeaderLen, payload.size)
        }

        val tcpLen = tcpHeaderLen + payload.size
        val tcpSum = computeTransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, t, tcpLen)
        pkt[t + 16] = ((tcpSum ushr 8) and 0xFF).toByte()
        pkt[t + 17] = (tcpSum and 0xFF).toByte()
        return pkt
    }

    fun buildUdpIp4Packet(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[6] = 0x40
        pkt[8] = 64
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val ipSum = computeChecksum(pkt, 0, 20)
        pkt[10] = ((ipSum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipSum and 0xFF).toByte()

        val u = 20
        pkt[u] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[u + 1] = (srcPort and 0xFF).toByte()
        pkt[u + 2] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[u + 3] = (dstPort and 0xFF).toByte()
        pkt[u + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[u + 5] = (udpLen and 0xFF).toByte()
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, pkt, u + 8, payload.size)
        }

        val udpSum = computeTransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, u, udpLen)
        pkt[u + 6] = ((udpSum ushr 8) and 0xFF).toByte()
        pkt[u + 7] = (udpSum and 0xFF).toByte()
        return pkt
    }

    private fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    fun computeTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        segment: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += (protocol and 0xFF).toLong()
        sum += length.toLong()

        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((segment[i].toInt() and 0xFF) shl 8) or (segment[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (segment[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    /**
     * Parses TLS ClientHello record to extract TLS version, SNI hostname, and ALPN protocols.
     */
    fun parseTlsClientHello(data: ByteArray): TlsClientHelloInfo? {
        if (data.size < 43) return null
        if (data[0] != 0x16.toByte() || data[1] != 0x03.toByte()) return null
        val handshakeType = data[5].toInt() and 0xFF
        if (handshakeType != 0x01) return null // ClientHello

        val recordMajor = data[1].toInt() and 0xFF
        val recordMinor = data[2].toInt() and 0xFF
        var pos = 9 // Skip TLS record (5) + handshake header (4)
        if (pos + 34 > data.size) return null

        val clientVerMajor = data[pos].toInt() and 0xFF
        val clientVerMinor = data[pos + 1].toInt() and 0xFF
        var tlsVersion = formatTlsVersion(clientVerMajor, clientVerMinor, recordMajor, recordMinor)
        pos += 2 + 32 // version + random

        if (pos >= data.size) return null
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > data.size) return null

        val cipherSuitesLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherSuitesLen
        if (pos >= data.size) return null

        val compMethodsLen = data[pos].toInt() and 0xFF
        pos += 1 + compMethodsLen
        if (pos + 2 > data.size) return TlsClientHelloInfo(tlsVersion, null, emptyList())

        val extTotalLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = minOf(data.size, pos + extTotalLen)

        var sni: String? = null
        val alpn = mutableListOf<String>()

        while (pos + 4 <= extEnd) {
            val extType = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val extLen = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + extLen > extEnd) break

            when (extType) {
                0x0000 -> { // server_name
                    if (extLen >= 5) {
                        val nameType = data[pos + 2].toInt() and 0xFF
                        val nameLen = ((data[pos + 3].toInt() and 0xFF) shl 8) or (data[pos + 4].toInt() and 0xFF)
                        if (nameType == 0 && pos + 5 + nameLen <= extEnd) {
                            sni = String(data, pos + 5, nameLen, Charsets.UTF_8)
                        }
                    }
                }
                0x0010 -> { // ALPN
                    if (extLen >= 2) {
                        var p = pos + 2
                        val endAlpn = pos + extLen
                        while (p < endAlpn) {
                            val protoLen = data[p].toInt() and 0xFF
                            p += 1
                            if (protoLen > 0 && p + protoLen <= endAlpn) {
                                alpn.add(String(data, p, protoLen, Charsets.UTF_8))
                            }
                            p += protoLen
                        }
                    }
                }
                0x002B -> { // supported_versions
                    if (extLen >= 3) {
                        val listLen = data[pos].toInt() and 0xFF
                        var p = pos + 1
                        while (p + 1 < pos + 1 + listLen && p + 1 < extEnd) {
                            val maj = data[p].toInt() and 0xFF
                            val min = data[p + 1].toInt() and 0xFF
                            if (maj == 0x03 && min == 0x04) {
                                tlsVersion = "TLS 1.3"
                                break
                            }
                            p += 2
                        }
                    }
                }
            }
            pos += extLen
        }

        return TlsClientHelloInfo(tlsVersion, sni, alpn)
    }

    private fun formatTlsVersion(cMaj: Int, cMin: Int, rMaj: Int, rMin: Int): String {
        return when {
            cMaj == 3 && cMin == 4 -> "TLS 1.3"
            cMaj == 3 && cMin == 3 -> "TLS 1.2"
            cMaj == 3 && cMin == 2 -> "TLS 1.1"
            cMaj == 3 && cMin == 1 -> "TLS 1.0"
            rMaj == 3 && rMin == 1 -> "TLS 1.0+"
            else -> "TLS ($cMaj.$cMin)"
        }
    }

    fun isQuicPacket(data: ByteArray, dstPort: Int): Boolean {
        if (dstPort != 443 && dstPort != 8443) return false
        if (data.size < 20) return false
        val first = data[0].toInt() and 0xFF
        // QUIC long header (bit 7 = 1, bit 6 = 1) + version != 0
        return (first and 0xC0) == 0xC0 || (first and 0x80) == 0x00 && data.size >= 32
    }

    fun formatHexDump(bytes: ByteArray, maxBytes: Int = 8192): String {
        if (bytes.isEmpty()) return "(empty)"
        val limit = minOf(bytes.size, maxBytes)
        val sb = StringBuilder()
        var offset = 0
        while (offset < limit) {
            sb.append("%08X  ".format(offset))
            val lineEnd = minOf(offset + 16, limit)
            for (i in 0 until 16) {
                if (offset + i < lineEnd) {
                    sb.append("%02X ".format(bytes[offset + i].toInt() and 0xFF))
                } else {
                    sb.append("   ")
                }
                if (i == 7) sb.append(' ')
            }
            sb.append(" |")
            for (i in offset until lineEnd) {
                val c = bytes[i].toInt() and 0xFF
                sb.append(if (c in 32..126) c.toChar() else '.')
            }
            sb.append("|\n")
            offset += 16
        }
        if (bytes.size > maxBytes) {
            sb.append("... (${bytes.size - maxBytes} more bytes truncated in preview)")
        }
        return sb.toString()
    }
}
