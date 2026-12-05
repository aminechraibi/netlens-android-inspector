package com.example.protocol

import com.example.model.Direction
import com.example.model.MqttPacketInfo

object MqttParser {

    fun looksLikeMqtt(data: ByteArray, port: Int): Boolean {
        if (port == 1883 || port == 8883) {
            if (data.size >= 2) {
                val type = (data[0].toInt() ushr 4) and 0x0F
                if (type in 1..14) return true
            }
        }
        // Check CONNECT protocol name "MQTT" or "MQIsdp"
        if (data.size >= 10 && ((data[0].toInt() ushr 4) and 0x0F) == 1) {
            val str = String(data, 0, minOf(data.size, 20), Charsets.US_ASCII)
            if (str.contains("MQTT") || str.contains("MQIsdp")) return true
        }
        return false
    }

    fun parsePackets(
        data: ByteArray,
        direction: Direction,
        timestampMs: Long = System.currentTimeMillis()
    ): List<MqttPacketInfo> {
        val result = mutableListOf<MqttPacketInfo>()
        var pos = 0
        while (pos + 2 <= data.size) {
            val headerByte = data[pos].toInt() and 0xFF
            val type = (headerByte ushr 4) and 0x0F
            if (type !in 1..14) break

            val (remLen, lenBytes) = decodeRemainingLength(data, pos + 1) ?: break
            val packetStart = pos + 1 + lenBytes
            val packetEnd = packetStart + remLen
            if (packetEnd > data.size) break

            val info = decodeSinglePacket(
                type = type,
                flags = headerByte and 0x0F,
                payload = data.copyOfRange(packetStart, packetEnd),
                direction = direction,
                timestampMs = timestampMs
            )
            if (info != null) result.add(info)
            pos = packetEnd
        }
        return result
    }

    private fun decodeRemainingLength(data: ByteArray, start: Int): Pair<Int, Int>? {
        var multiplier = 1
        var value = 0
        var idx = start
        var count = 0
        while (idx < data.size && count < 4) {
            val encoded = data[idx].toInt() and 0xFF
            value += (encoded and 127) * multiplier
            multiplier *= 128
            idx++
            count++
            if ((encoded and 128) == 0) return value to count
        }
        return null
    }

    private fun decodeSinglePacket(
        type: Int,
        flags: Int,
        payload: ByteArray,
        direction: Direction,
        timestampMs: Long
    ): MqttPacketInfo? {
        val typeName = when (type) {
            1 -> "CONNECT"
            2 -> "CONNACK"
            3 -> "PUBLISH"
            4 -> "PUBACK"
            5 -> "PUBREC"
            6 -> "PUBREL"
            7 -> "PUBCOMP"
            8 -> "SUBSCRIBE"
            9 -> "SUBACK"
            10 -> "UNSUBSCRIBE"
            11 -> "UNSUBACK"
            12 -> "PINGREQ"
            13 -> "PINGRESP"
            14 -> "DISCONNECT"
            else -> "TYPE_$type"
        }

        return when (type) {
            1 -> { // CONNECT
                var p = 0
                val proto = readUtf8(payload, p) ?: return MqttPacketInfo(timestampMs, direction, typeName)
                p = proto.second
                if (p + 4 > payload.size) return MqttPacketInfo(timestampMs, direction, typeName)
                val protoLevel = payload[p].toInt() and 0xFF
                val connectFlags = payload[p + 1].toInt() and 0xFF
                p += 4 // level(1) + flags(1) + keepAlive(2)
                if (protoLevel == 5 && p < payload.size) {
                    val propLen = decodeRemainingLength(payload, p)
                    if (propLen != null) p += propLen.second + propLen.first
                }
                val clientIdPair = readUtf8(payload, p)
                p = clientIdPair?.second ?: p
                if ((connectFlags and 0x04) != 0) { // will flag
                    readUtf8(payload, p)?.let { p = it.second }
                    readUtf8(payload, p)?.let { p = it.second }
                }
                val username = if ((connectFlags and 0x80) != 0) {
                    readUtf8(payload, p)?.also { p = it.second }?.first
                } else null
                val hasPassword = (connectFlags and 0x40) != 0
                MqttPacketInfo(
                    timestampMs = timestampMs,
                    direction = direction,
                    packetType = typeName,
                    clientId = clientIdPair?.first,
                    username = username,
                    hasPassword = hasPassword,
                    payloadPreview = buildString {
                        append("clientId=${clientIdPair?.first ?: "?"}")
                        if (username != null) append(", user=$username")
                        if (hasPassword) append(", password=[REDACTED]")
                    }
                )
            }
            2 -> { // CONNACK
                val rc = if (payload.size >= 2) payload[1].toInt() and 0xFF else null
                MqttPacketInfo(
                    timestampMs = timestampMs,
                    direction = direction,
                    packetType = typeName,
                    returnCode = rc,
                    payloadPreview = "returnCode=${rc ?: "?"}"
                )
            }
            3 -> { // PUBLISH
                val qos = (flags ushr 1) and 0x03
                val retain = (flags and 0x01) != 0
                val topicPair = readUtf8(payload, 0) ?: return MqttPacketInfo(timestampMs, direction, typeName)
                var p = topicPair.second
                if (qos > 0 && p + 2 <= payload.size) p += 2 // packet identifier
                val bodyBytes = if (p < payload.size) payload.copyOfRange(p, payload.size) else ByteArray(0)
                val bodyText = String(bodyBytes, Charsets.UTF_8)
                    .take(1024)
                    .replace(Regex("[\u0000-\u0008\u000B\u000C\u000E-\u001F]"), ".")
                MqttPacketInfo(
                    timestampMs = timestampMs,
                    direction = direction,
                    packetType = typeName,
                    topic = topicPair.first,
                    qos = qos,
                    retain = retain,
                    payloadPreview = bodyText
                )
            }
            8 -> { // SUBSCRIBE
                var p = 2 // packet id
                val topics = mutableListOf<String>()
                while (p + 2 < payload.size) {
                    val t = readUtf8(payload, p) ?: break
                    p = t.second
                    val qos = if (p < payload.size) {
                        (payload[p].toInt() and 0x03).also { p++ }
                    } else 0
                    topics.add("${t.first} (QoS $qos)")
                }
                MqttPacketInfo(
                    timestampMs = timestampMs,
                    direction = direction,
                    packetType = typeName,
                    topic = topics.joinToString(", "),
                    payloadPreview = topics.joinToString(", ")
                )
            }
            else -> MqttPacketInfo(
                timestampMs = timestampMs,
                direction = direction,
                packetType = typeName,
                payloadPreview = "${payload.size} bytes"
            )
        }
    }

    private fun readUtf8(data: ByteArray, offset: Int): Pair<String, Int>? {
        if (offset + 2 > data.size) return null
        val len = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
        val end = offset + 2 + len
        if (end > data.size) return null
        return String(data, offset + 2, len, Charsets.UTF_8) to end
    }
}
