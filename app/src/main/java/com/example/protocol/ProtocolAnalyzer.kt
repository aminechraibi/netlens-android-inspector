package com.example.protocol

import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.InspectionStatus
import com.example.model.ProtocolType
import com.example.model.WebSocketFrame
import java.io.ByteArrayOutputStream

/**
 * Coordinates protocol classification and reassembly across TCP/TLS/UDP payload chunks.
 */
object ProtocolAnalyzer {

    fun analyzeFlow(flow: CapturedFlow): CapturedFlow {
        if (flow.transport == "UDP") {
            return analyzeUdpFlow(flow)
        }

        // If TLS failed or passthrough is active, preserve explicit opaque status
        if (flow.inspectionStatus == InspectionStatus.TLS_PASSTHROUGH ||
            flow.inspectionStatus == InspectionStatus.TLS_PINNED_OR_UNTRUSTED
        ) {
            return flow.copy(protocol = ProtocolType.HTTPS)
        }

        val clientOut = ByteArrayOutputStream()
        val serverOut = ByteArrayOutputStream()
        for (chunk in flow.chunks) {
            if (chunk.direction == Direction.CLIENT_TO_SERVER) {
                clientOut.write(chunk.bytes)
            } else {
                serverOut.write(chunk.bytes)
            }
        }
        val clientBytes = clientOut.toByteArray()
        val serverBytes = serverOut.toByteArray()
        val isTls = flow.inspectionStatus == InspectionStatus.TLS_DECRYPTED
        val scheme = if (isTls) "https" else "http"
        val fallbackHost = flow.displayHost

        if (clientBytes.isEmpty() && serverBytes.isEmpty()) {
            return flow
        }

        // 1. Check HTTP/2
        if (flow.alpn == "h2" || Http2Parser.hasHttp2Preface(clientBytes)) {
            val exchanges = Http2Parser.parseConversation(clientBytes, serverBytes, scheme, fallbackHost)
            val host = exchanges.firstOrNull()?.requestHeaders?.get(":authority")
                ?: flow.host
            return flow.copy(
                protocol = ProtocolType.HTTP_2,
                host = host,
                httpExchanges = exchanges,
                inspectionNote = if (isTls) "Decrypted TLS (ALPN h2) -> HTTP/2 frames decoded" else "Cleartext HTTP/2 frames decoded"
            )
        }

        // 2. Check HTTP/1.1 & potential WebSocket upgrade
        if (Http1Parser.looksLikeHttpRequest(clientBytes)) {
            val (exchanges, consumedClientOffset) = Http1Parser.parseConversation(
                clientBytes,
                serverBytes,
                scheme,
                fallbackHost
            )
            val host = exchanges.firstOrNull()?.requestHeaders?.entries
                ?.firstOrNull { it.key.equals("host", true) }?.value ?: flow.host

            val isWsUpgrade = exchanges.any { ex ->
                ex.statusCode == 101 ||
                    ex.requestHeaders.entries.any { it.key.equals("upgrade", true) && it.value.contains("websocket", true) }
            }

            if (isWsUpgrade) {
                val wsFrames = extractWebSocketFramesAfterUpgrade(flow.chunks, consumedClientOffset)
                return flow.copy(
                    protocol = if (isTls) ProtocolType.WSS else ProtocolType.WS,
                    host = host,
                    httpExchanges = exchanges,
                    webSocketFrames = wsFrames,
                    inspectionNote = if (isTls) "Decrypted TLS -> WebSocket (WSS) frames decoded" else "Cleartext WebSocket (WS) frames decoded"
                )
            }

            return flow.copy(
                protocol = if (isTls) ProtocolType.HTTPS else ProtocolType.HTTP_1_1,
                host = host,
                httpExchanges = exchanges,
                inspectionNote = if (isTls) "Decrypted TLS -> HTTP/1.1 decoded" else "Cleartext HTTP/1.1 decoded"
            )
        }

        // 3. Check MQTT
        if (MqttParser.looksLikeMqtt(clientBytes, flow.destPort) ||
            MqttParser.looksLikeMqtt(serverBytes, flow.destPort)
        ) {
            val mqttPackets = flow.chunks.flatMap { chunk ->
                MqttParser.parsePackets(chunk.bytes, chunk.direction, chunk.timestampMs)
            }
            if (mqttPackets.isNotEmpty()) {
                return flow.copy(
                    protocol = ProtocolType.MQTT,
                    mqttPackets = mqttPackets,
                    inspectionNote = if (isTls) "Decrypted TLS -> MQTT packets decoded" else "Cleartext MQTT packets decoded"
                )
            }
        }

        // 4. Fallback: raw TCP (cleartext or unsupported binary)
        val hasPrintableAscii = hasMostlyPrintableBytes(clientBytes) || hasMostlyPrintableBytes(serverBytes)
        return flow.copy(
            protocol = if (isTls) ProtocolType.HTTPS else ProtocolType.TCP,
            inspectionStatus = if (isTls) InspectionStatus.TLS_DECRYPTED else if (hasPrintableAscii) InspectionStatus.CLEARTEXT else InspectionStatus.UNSUPPORTED_PROTOCOL,
            inspectionNote = when {
                isTls -> "Decrypted TLS stream (non-HTTP binary payload; view Hex)"
                hasPrintableAscii -> "TCP stream captured"
                else -> "Binary / unsupported application protocol over TCP (raw Hex available)"
            }
        )
    }

    private fun extractWebSocketFramesAfterUpgrade(
        chunks: List<com.example.model.PayloadChunk>,
        clientUpgradeEndOffset: Int
    ): List<WebSocketFrame> {
        val frames = mutableListOf<WebSocketFrame>()
        var clientSeen = 0
        var passedServerUpgrade = false

        val clientWsBuf = ByteArrayOutputStream()
        val serverWsBuf = ByteArrayOutputStream()

        for (chunk in chunks) {
            if (chunk.direction == Direction.CLIENT_TO_SERVER) {
                val start = clientSeen
                clientSeen += chunk.bytes.size
                if (clientSeen > clientUpgradeEndOffset) {
                    val sliceFrom = maxOf(0, clientUpgradeEndOffset - start)
                    clientWsBuf.write(chunk.bytes, sliceFrom, chunk.bytes.size - sliceFrom)
                }
            } else {
                if (!passedServerUpgrade) {
                    val str = String(chunk.bytes, Charsets.ISO_8859_1)
                    val endIdx = str.indexOf("\r\n\r\n")
                    if (endIdx >= 0) {
                        passedServerUpgrade = true
                        val remStart = endIdx + 4
                        if (remStart < chunk.bytes.size) {
                            serverWsBuf.write(chunk.bytes, remStart, chunk.bytes.size - remStart)
                        }
                    }
                } else {
                    serverWsBuf.write(chunk.bytes)
                }
            }
        }

        val (cFrames, _) = WebSocketParser.parseFrames(clientWsBuf.toByteArray(), Direction.CLIENT_TO_SERVER)
        val (sFrames, _) = WebSocketParser.parseFrames(serverWsBuf.toByteArray(), Direction.SERVER_TO_CLIENT)
        frames.addAll(cFrames)
        frames.addAll(sFrames)
        return frames
    }

    private fun analyzeUdpFlow(flow: CapturedFlow): CapturedFlow {
        if (flow.dnsInfo != null) {
            return flow.copy(
                protocol = ProtocolType.DNS,
                inspectionStatus = InspectionStatus.CLEARTEXT,
                inspectionNote = "DNS wire-format query/response decoded"
            )
        }
        val firstBytes = flow.chunks.firstOrNull()?.bytes ?: ByteArray(0)
        if (PacketCodec.isQuicPacket(firstBytes, flow.destPort)) {
            return flow.copy(
                protocol = ProtocolType.UDP,
                inspectionStatus = InspectionStatus.QUIC_ENCRYPTED,
                inspectionNote = "Encrypted QUIC/HTTP3 UDP traffic — TLS 1.3 QUIC payload decryption is not supported; raw packets captured"
            )
        }
        return flow.copy(
            protocol = ProtocolType.UDP,
            inspectionStatus = InspectionStatus.CLEARTEXT,
            inspectionNote = "UDP datagram stream captured"
        )
    }

    private fun hasMostlyPrintableBytes(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val limit = minOf(bytes.size, 256)
        var printable = 0
        for (i in 0 until limit) {
            val b = bytes[i].toInt() and 0xFF
            if (b in 32..126 || b == 9 || b == 10 || b == 13) printable++
        }
        return printable >= limit * 0.7
    }
}
