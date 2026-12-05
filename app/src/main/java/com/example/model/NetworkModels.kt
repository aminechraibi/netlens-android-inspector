package com.example.model

import kotlinx.serialization.Serializable

@Serializable
enum class ProtocolType(val label: String) {
    HTTP_1_1("HTTP/1.1"),
    HTTP_2("HTTP/2"),
    HTTPS("HTTPS"),
    WS("WS"),
    WSS("WSS"),
    TCP("TCP"),
    UDP("UDP"),
    DNS("DNS"),
    MQTT("MQTT"),
    UNKNOWN("UNKNOWN")
}

@Serializable
enum class InspectionStatus(val label: String, val isOpaque: Boolean) {
    CLEARTEXT("Cleartext", false),
    TLS_DECRYPTED("TLS Decrypted", false),
    TLS_PASSTHROUGH("Encrypted TLS (MITM Off)", true),
    TLS_PINNED_OR_UNTRUSTED("Encrypted (Pinned / Untrusted CA)", true),
    QUIC_ENCRYPTED("Encrypted QUIC / UDP", true),
    UNSUPPORTED_PROTOCOL("Unsupported Binary Protocol", true)
}

@Serializable
enum class FlowStatus {
    ACTIVE,
    CLOSED,
    RESET,
    ERROR
}

@Serializable
enum class Direction {
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT
}

@Serializable
enum class CaptureMode(val label: String) {
    ALL_APPS("All Apps"),
    INCLUDE_ONLY("Only Selected Apps"),
    EXCLUDE("Exclude Selected Apps")
}

@Serializable
data class AppInfo(
    val packageName: String,
    val appName: String,
    val uid: Int
)

@Serializable
data class HttpExchange(
    val method: String = "",
    val path: String = "/",
    val url: String = "",
    val httpVersion: String = "HTTP/1.1",
    val requestHeaders: Map<String, String> = emptyMap(),
    val requestBodyText: String = "",
    val requestBodySize: Int = 0,
    val statusCode: Int? = null,
    val statusMessage: String = "",
    val responseHeaders: Map<String, String> = emptyMap(),
    val responseBodyText: String = "",
    val responseBodySize: Int = 0,
    val contentType: String = "",
    val streamId: Int? = null
)

@Serializable
data class WebSocketFrame(
    val id: Long,
    val timestampMs: Long,
    val direction: Direction,
    val fin: Boolean,
    val opcode: Int,
    val opcodeName: String,
    val masked: Boolean,
    val payloadLength: Int,
    val payloadText: String,
    val payloadHex: String
)

@Serializable
data class DnsQuestion(
    val name: String,
    val type: String,
    val qClass: Int
)

@Serializable
data class DnsAnswer(
    val name: String,
    val type: String,
    val ttl: Long,
    val data: String
)

@Serializable
data class DnsRecordInfo(
    val transactionId: Int,
    val isResponse: Boolean,
    val opcode: String,
    val rcode: String,
    val questions: List<DnsQuestion> = emptyList(),
    val answers: List<DnsAnswer> = emptyList()
)

@Serializable
data class MqttPacketInfo(
    val timestampMs: Long,
    val direction: Direction,
    val packetType: String,
    val topic: String? = null,
    val qos: Int? = null,
    val retain: Boolean = false,
    val clientId: String? = null,
    val username: String? = null,
    val hasPassword: Boolean = false,
    val payloadPreview: String = "",
    val returnCode: Int? = null
)

data class PayloadChunk(
    val timestampMs: Long,
    val direction: Direction,
    val bytes: ByteArray
)

data class RawPacketRecord(
    val timestampMicros: Long,
    val ipPacket: ByteArray
)

data class CapturedFlow(
    val id: Long,
    val startedAtMs: Long,
    val updatedAtMs: Long,
    val durationMs: Long = 0L,
    val protocol: ProtocolType,
    val transport: String, // "TCP" or "UDP"
    val inspectionStatus: InspectionStatus,
    val inspectionNote: String = "",
    val flowStatus: FlowStatus = FlowStatus.ACTIVE,
    val appName: String = "System / Unknown",
    val packageName: String = "",
    val uid: Int = -1,
    val sourceIp: String,
    val sourcePort: Int,
    val destIp: String,
    val destPort: Int,
    val host: String = "",
    val sni: String? = null,
    val alpn: String? = null,
    val tlsVersion: String? = null,
    val bytesSent: Long = 0L,
    val bytesReceived: Long = 0L,
    val packetsSent: Int = 0,
    val packetsReceived: Int = 0,
    val tcpFlagsSeen: Set<String> = emptySet(),
    val httpExchanges: List<HttpExchange> = emptyList(),
    val webSocketFrames: List<WebSocketFrame> = emptyList(),
    val dnsInfo: DnsRecordInfo? = null,
    val mqttPackets: List<MqttPacketInfo> = emptyList(),
    val chunks: List<PayloadChunk> = emptyList()
) {
    val displayHost: String
        get() = host.ifBlank { sni ?: destIp }

    val primarySummary: String
        get() = when {
            httpExchanges.isNotEmpty() -> {
                val ex = httpExchanges.last()
                val code = ex.statusCode?.let { "$it " } ?: ""
                "${ex.method} ${ex.path} $code".trim()
            }
            dnsInfo != null -> {
                val q = dnsInfo.questions.firstOrNull()
                if (q != null) "${q.type} ${q.name} (${dnsInfo.rcode})" else "DNS #${dnsInfo.transactionId}"
            }
            mqttPackets.isNotEmpty() -> {
                val m = mqttPackets.last()
                buildString {
                    append(m.packetType)
                    if (!m.topic.isNullOrBlank()) append(" ${m.topic}")
                }
            }
            webSocketFrames.isNotEmpty() -> {
                val last = webSocketFrames.last()
                "WS ${last.opcodeName} (${webSocketFrames.size} frames)"
            }
            inspectionStatus.isOpaque -> inspectionStatus.label
            else -> "$transport :$destPort"
        }

    val primaryStatusCode: Int?
        get() = httpExchanges.lastOrNull()?.statusCode
}

@Serializable
data class CaptureStats(
    val totalFlows: Int = 0,
    val activeFlows: Int = 0,
    val totalBytesSent: Long = 0L,
    val totalBytesReceived: Long = 0L,
    val totalPackets: Int = 0,
    val protocolCounts: Map<String, Int> = emptyMap(),
    val protocolBytes: Map<String, Long> = emptyMap(),
    val statusCounts: Map<String, Int> = emptyMap(),
    val topHosts: List<HostStat> = emptyList(),
    val topApps: List<AppStat> = emptyList(),
    val decryptedCount: Int = 0,
    val encryptedOrOpaqueCount: Int = 0
)

@Serializable
data class HostStat(
    val host: String,
    val flows: Int,
    val bytes: Long
)

@Serializable
data class AppStat(
    val appName: String,
    val packageName: String,
    val flows: Int,
    val bytes: Long
)

@Serializable
data class FlowFilter(
    val query: String = "",
    val protocols: Set<ProtocolType> = emptySet(),
    val packageName: String? = null,
    val statusBucket: String? = null, // "2xx", "3xx", "4xx", "5xx", "OPAQUE", "ERRORS"
    val onlyDecrypted: Boolean = false
)

data class InspectorSettings(
    val captureMode: CaptureMode = CaptureMode.INCLUDE_ONLY,
    val selectedPackages: Set<String> = emptySet(),
    val captureNoAppTraffic: Boolean = false,
    val darkTheme: Boolean = false,
    val tlsMitmEnabled: Boolean = true,
    val redactCredentials: Boolean = true,
    val webServerPort: Int = 8888,
    val webPasscodePlainPreview: String = "",
    val webPasscodeHash: String = "",
    val webPasscodeSalt: String = ""
)
