package com.example.protocol

import com.example.model.Direction
import com.example.model.WebSocketFrame
import java.util.concurrent.atomic.AtomicLong

object WebSocketParser {

    private val frameIdGen = AtomicLong(1L)

    fun parseFrames(
        data: ByteArray,
        direction: Direction,
        timestampMs: Long = System.currentTimeMillis()
    ): Pair<List<WebSocketFrame>, Int> {
        val frames = mutableListOf<WebSocketFrame>()
        var pos = 0

        while (pos + 2 <= data.size) {
            val b0 = data[pos].toInt() and 0xFF
            val b1 = data[pos + 1].toInt() and 0xFF
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var payloadLen = (b1 and 0x7F).toLong()
            var headerOffset = pos + 2

            if (payloadLen == 126L) {
                if (headerOffset + 2 > data.size) break
                payloadLen = (((data[headerOffset].toInt() and 0xFF) shl 8) or
                    (data[headerOffset + 1].toInt() and 0xFF)).toLong()
                headerOffset += 2
            } else if (payloadLen == 127L) {
                if (headerOffset + 8 > data.size) break
                var ext = 0L
                for (i in 0 until 8) {
                    ext = (ext shl 8) or (data[headerOffset + i].toInt() and 0xFF).toLong()
                }
                payloadLen = ext
                headerOffset += 8
            }

            if (payloadLen < 0 || payloadLen > 4 * 1024 * 1024) break
            val maskKeyOffset = headerOffset
            if (masked) {
                if (headerOffset + 4 > data.size) break
                headerOffset += 4
            }

            val intLen = payloadLen.toInt()
            if (headerOffset + intLen > data.size) break

            val payload = ByteArray(intLen)
            if (masked) {
                for (i in 0 until intLen) {
                    payload[i] = (data[headerOffset + i].toInt() xor data[maskKeyOffset + (i % 4)].toInt()).toByte()
                }
            } else {
                System.arraycopy(data, headerOffset, payload, 0, intLen)
            }

            val opcodeName = when (opcode) {
                0x0 -> "CONTINUATION"
                0x1 -> "TEXT"
                0x2 -> "BINARY"
                0x8 -> "CLOSE"
                0x9 -> "PING"
                0xA -> "PONG"
                else -> "OP_$opcode"
            }

            val text = when (opcode) {
                0x1, 0x9, 0xA -> String(payload, Charsets.UTF_8)
                0x8 -> {
                    if (payload.size >= 2) {
                        val closeCode = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
                        val reason = if (payload.size > 2) String(payload, 2, payload.size - 2, Charsets.UTF_8) else ""
                        "Close($closeCode) $reason".trim()
                    } else "Close"
                }
                else -> "(binary ${payload.size} bytes)"
            }

            frames.add(
                WebSocketFrame(
                    id = frameIdGen.getAndIncrement(),
                    timestampMs = timestampMs,
                    direction = direction,
                    fin = fin,
                    opcode = opcode,
                    opcodeName = opcodeName,
                    masked = masked,
                    payloadLength = intLen,
                    payloadText = text,
                    payloadHex = PacketCodec.formatHexDump(payload, 512)
                )
            )
            pos = headerOffset + intLen
        }

        return frames to pos
    }
}
