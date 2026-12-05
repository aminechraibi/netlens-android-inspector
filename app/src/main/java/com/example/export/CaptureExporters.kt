package com.example.export

import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.RawPacketRecord
import com.example.security.CredentialRedactor
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object CaptureExporters {

    private val prettyJson = Json {
        prettyPrint = true
        encodeDefaults = true
    }

    /**
     * Exports standard libpcap v2.4 binary file (LINKTYPE_RAW = 101 for raw IPv4 packets),
     * compatible with Wireshark and PCAPdroid.
     */
    fun exportPcap(packets: List<RawPacketRecord>): ByteArray {
        val out = ByteArrayOutputStream()
        // Global Header (24 bytes, little-endian)
        val gh = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        gh.putInt(0xA1B2C3D4.toInt()) // magic_number
        gh.putShort(2)                // version_major
        gh.putShort(4)                // version_minor
        gh.putInt(0)                  // thiszone
        gh.putInt(0)                  // sigfigs
        gh.putInt(65535)              // snaplen
        gh.putInt(101)                // network: LINKTYPE_RAW (Raw IP)
        out.write(gh.array())

        val ph = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        for (pkt in packets) {
            val sec = (pkt.timestampMicros / 1_000_000L).toInt()
            val usec = (pkt.timestampMicros % 1_000_000L).toInt()
            val len = minOf(pkt.ipPacket.size, 65535)
            ph.clear()
            ph.putInt(sec)
            ph.putInt(usec)
            ph.putInt(len)
            ph.putInt(pkt.ipPacket.size)
            out.write(ph.array())
            out.write(pkt.ipPacket, 0, len)
        }
        return out.toByteArray()
    }

    /**
     * Exports HAR 1.2 JSON format for HTTP/1.1, HTTP/2, HTTPS, WS, and WSS flows with credential redaction.
     */
    fun exportHar(flows: List<CapturedFlow>, redact: Boolean = true): String {
        val isoFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }

        val entriesArray = buildJsonArray {
            for (flow in flows) {
                if (flow.httpExchanges.isEmpty()) continue
                for (ex in flow.httpExchanges) {
                    val reqHeaders = CredentialRedactor.redactHeaders(ex.requestHeaders, redact)
                    val respHeaders = CredentialRedactor.redactHeaders(ex.responseHeaders, redact)
                    val url = CredentialRedactor.redactUrl(ex.url.ifBlank { "${flow.displayHost}${ex.path}" }, redact)
                    val reqBody = CredentialRedactor.redactBody(ex.requestBodyText, redact)
                    val respBody = CredentialRedactor.redactBody(ex.responseBodyText, redact)

                    add(
                        buildJsonObject {
                            put("startedDateTime", isoFormat.format(Date(flow.startedAtMs)))
                            put("time", flow.durationMs)
                            put("serverIPAddress", flow.destIp)
                            put("_appName", flow.appName)
                            put("_packageName", flow.packageName)
                            put("_protocol", flow.protocol.label)
                            put("_inspectionStatus", flow.inspectionStatus.label)
                            put("request", buildJsonObject {
                                put("method", ex.method)
                                put("url", url)
                                put("httpVersion", ex.httpVersion)
                                put("cookies", JsonArray(emptyList()))
                                put("headers", mapToHarHeaders(reqHeaders))
                                put("queryString", JsonArray(emptyList()))
                                put("headersSize", -1)
                                put("bodySize", ex.requestBodySize)
                                if (reqBody.isNotEmpty()) {
                                    put("postData", buildJsonObject {
                                        put("mimeType", reqHeaders.entries.firstOrNull { it.key.equals("content-type", true) }?.value ?: "text/plain")
                                        put("text", reqBody)
                                    })
                                }
                            })
                            put("response", buildJsonObject {
                                put("status", ex.statusCode ?: 0)
                                put("statusText", ex.statusMessage)
                                put("httpVersion", ex.httpVersion)
                                put("cookies", JsonArray(emptyList()))
                                put("headers", mapToHarHeaders(respHeaders))
                                put("content", buildJsonObject {
                                    put("size", ex.responseBodySize)
                                    put("mimeType", ex.contentType.ifBlank { "application/octet-stream" })
                                    put("text", respBody)
                                })
                                put("redirectURL", "")
                                put("headersSize", -1)
                                put("bodySize", ex.responseBodySize)
                            })
                            put("cache", JsonObject(emptyMap()))
                            put("timings", buildJsonObject {
                                put("send", 0)
                                put("wait", flow.durationMs)
                                put("receive", 0)
                            })
                            if (flow.webSocketFrames.isNotEmpty()) {
                                put("_webSocketMessages", buildJsonArray {
                                    for (frame in flow.webSocketFrames) {
                                        add(buildJsonObject {
                                            put("type", if (frame.direction.name == "CLIENT_TO_SERVER") "send" else "receive")
                                            put("time", frame.timestampMs / 1000.0)
                                            put("opcode", frame.opcode)
                                            put("data", CredentialRedactor.redactBody(frame.payloadText, redact))
                                        })
                                    }
                                })
                            }
                        }
                    )
                }
            }
        }

        val root = buildJsonObject {
            put("log", buildJsonObject {
                put("version", "1.2")
                put("creator", buildJsonObject {
                    put("name", "NetLens")
                    put("version", "1.0")
                })
                put("entries", entriesArray)
            })
        }
        return prettyJson.encodeToString(root)
    }

    private fun mapToHarHeaders(headers: Map<String, String>): JsonArray {
        return buildJsonArray {
            headers.forEach { (k, v) ->
                add(buildJsonObject {
                    put("name", k)
                    put("value", v)
                })
            }
        }
    }

    @Serializable
    data class ExportedJsonEnvelope(
        val exportedAtMs: Long,
        val credentialsRedacted: Boolean,
        val stats: CaptureStats,
        val flows: List<ExportedFlowDto>
    )

    @Serializable
    data class ExportedFlowDto(
        val id: Long,
        val startedAtMs: Long,
        val durationMs: Long,
        val protocol: String,
        val transport: String,
        val inspectionStatus: String,
        val inspectionNote: String,
        val flowStatus: String,
        val appName: String,
        val packageName: String,
        val sourceIp: String,
        val sourcePort: Int,
        val destIp: String,
        val destPort: Int,
        val host: String,
        val sni: String?,
        val alpn: String?,
        val tlsVersion: String?,
        val bytesSent: Long,
        val bytesReceived: Long,
        val packetsSent: Int,
        val packetsReceived: Int,
        val summary: String,
        val httpExchanges: List<com.example.model.HttpExchange>,
        val webSocketFrames: List<com.example.model.WebSocketFrame>,
        val dnsInfo: com.example.model.DnsRecordInfo?,
        val mqttPackets: List<com.example.model.MqttPacketInfo>
    )

    fun toSanitizedDto(flow: CapturedFlow, redact: Boolean): ExportedFlowDto {
        val cleanExchanges = flow.httpExchanges.map { ex ->
            ex.copy(
                url = CredentialRedactor.redactUrl(ex.url, redact),
                requestHeaders = CredentialRedactor.redactHeaders(ex.requestHeaders, redact),
                requestBodyText = CredentialRedactor.redactBody(ex.requestBodyText, redact),
                responseHeaders = CredentialRedactor.redactHeaders(ex.responseHeaders, redact),
                responseBodyText = CredentialRedactor.redactBody(ex.responseBodyText, redact)
            )
        }
        val cleanWs = flow.webSocketFrames.map { f ->
            f.copy(payloadText = CredentialRedactor.redactBody(f.payloadText, redact))
        }
        val cleanMqtt = flow.mqttPackets.map { m ->
            m.copy(payloadPreview = CredentialRedactor.redactBody(m.payloadPreview, redact))
        }
        return ExportedFlowDto(
            id = flow.id,
            startedAtMs = flow.startedAtMs,
            durationMs = flow.durationMs,
            protocol = flow.protocol.label,
            transport = flow.transport,
            inspectionStatus = flow.inspectionStatus.label,
            inspectionNote = flow.inspectionNote,
            flowStatus = flow.flowStatus.name,
            appName = flow.appName,
            packageName = flow.packageName,
            sourceIp = flow.sourceIp,
            sourcePort = flow.sourcePort,
            destIp = flow.destIp,
            destPort = flow.destPort,
            host = flow.displayHost,
            sni = flow.sni,
            alpn = flow.alpn,
            tlsVersion = flow.tlsVersion,
            bytesSent = flow.bytesSent,
            bytesReceived = flow.bytesReceived,
            packetsSent = flow.packetsSent,
            packetsReceived = flow.packetsReceived,
            summary = CredentialRedactor.redactUrl(flow.primarySummary, redact),
            httpExchanges = cleanExchanges,
            webSocketFrames = cleanWs,
            dnsInfo = flow.dnsInfo,
            mqttPackets = cleanMqtt
        )
    }

    fun exportJson(flows: List<CapturedFlow>, stats: CaptureStats, redact: Boolean = true): String {
        val envelope = ExportedJsonEnvelope(
            exportedAtMs = System.currentTimeMillis(),
            credentialsRedacted = redact,
            stats = stats,
            flows = flows.map { toSanitizedDto(it, redact) }
        )
        return prettyJson.encodeToString(envelope)
    }

    fun tryPrettyPrintJson(raw: String): String? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null
        return runCatching {
            val element = prettyJson.parseToJsonElement(trimmed)
            prettyJson.encodeToString(element)
        }.getOrNull()
    }
}
