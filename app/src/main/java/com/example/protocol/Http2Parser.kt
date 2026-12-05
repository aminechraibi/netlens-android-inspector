package com.example.protocol

import com.example.model.HttpExchange
import java.io.ByteArrayOutputStream

/**
 * RFC 7540 HTTP/2 frame & RFC 7541 HPACK header decoder (static table + dynamic table + Huffman).
 */
object Http2Parser {

    private val CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII)

    fun hasHttp2Preface(data: ByteArray): Boolean {
        if (data.size < CLIENT_PREFACE.size) return false
        for (i in CLIENT_PREFACE.indices) {
            if (data[i] != CLIENT_PREFACE[i]) return false
        }
        return true
    }

    fun parseConversation(
        clientBytes: ByteArray,
        serverBytes: ByteArray,
        scheme: String,
        fallbackHost: String
    ): List<HttpExchange> {
        val reqStreams = linkedMapOf<Int, StreamAccumulator>()
        val respStreams = linkedMapOf<Int, StreamAccumulator>()

        val clientOffset = if (hasHttp2Preface(clientBytes)) CLIENT_PREFACE.size else 0
        parseFrames(clientBytes, clientOffset, reqStreams)
        parseFrames(serverBytes, 0, respStreams)

        val streamIds = (reqStreams.keys + respStreams.keys).distinct().sorted()
        return streamIds.mapNotNull { sid ->
            if (sid == 0) return@mapNotNull null
            val req = reqStreams[sid]
            val resp = respStreams[sid]
            val reqHeaders = req?.headers ?: emptyMap()
            val respHeaders = resp?.headers ?: emptyMap()

            val method = reqHeaders[":method"] ?: "H2"
            val path = reqHeaders[":path"] ?: "/"
            val authority = reqHeaders[":authority"] ?: reqHeaders["host"] ?: fallbackHost
            val protoScheme = reqHeaders[":scheme"] ?: scheme

            val reqRaw = req?.data?.toByteArray() ?: ByteArray(0)
            val respRaw = resp?.data?.toByteArray() ?: ByteArray(0)
            val respEncoding = respHeaders["content-encoding"] ?: ""
            val respDecoded = Http1Parser.decompressIfNeeded(respRaw, respEncoding)

            HttpExchange(
                method = method,
                path = path,
                url = "$protoScheme://$authority$path",
                httpVersion = "HTTP/2",
                requestHeaders = reqHeaders,
                requestBodyText = Http1Parser.decodeBodyAsText(reqRaw),
                requestBodySize = reqRaw.size,
                statusCode = respHeaders[":status"]?.toIntOrNull(),
                statusMessage = "",
                responseHeaders = respHeaders,
                responseBodyText = Http1Parser.decodeBodyAsText(respDecoded),
                responseBodySize = respDecoded.size,
                contentType = respHeaders["content-type"] ?: "",
                streamId = sid
            )
        }
    }

    private class StreamAccumulator {
        val headers = linkedMapOf<String, String>()
        val data = ByteArrayOutputStream()
    }

    private fun parseFrames(
        bytes: ByteArray,
        startOffset: Int,
        streams: MutableMap<Int, StreamAccumulator>
    ) {
        val hpack = HpackDecoder()
        var pos = startOffset
        while (pos + 9 <= bytes.size) {
            val length = ((bytes[pos].toInt() and 0xFF) shl 16) or
                ((bytes[pos + 1].toInt() and 0xFF) shl 8) or
                (bytes[pos + 2].toInt() and 0xFF)
            val type = bytes[pos + 3].toInt() and 0xFF
            val flags = bytes[pos + 4].toInt() and 0xFF
            val streamId = ((bytes[pos + 5].toInt() and 0x7F) shl 24) or
                ((bytes[pos + 6].toInt() and 0xFF) shl 16) or
                ((bytes[pos + 7].toInt() and 0xFF) shl 8) or
                (bytes[pos + 8].toInt() and 0xFF)
            pos += 9
            if (length < 0 || pos + length > bytes.size) break
            val payload = bytes.copyOfRange(pos, pos + length)
            pos += length

            if (streamId == 0) continue
            val acc = streams.getOrPut(streamId) { StreamAccumulator() }

            when (type) {
                0x0 -> { // DATA
                    var dataStart = 0
                    var dataEnd = payload.size
                    if ((flags and 0x08) != 0 && payload.isNotEmpty()) { // PADDED
                        val padLen = payload[0].toInt() and 0xFF
                        dataStart = 1
                        dataEnd = maxOf(1, payload.size - padLen)
                    }
                    if (dataEnd > dataStart) {
                        acc.data.write(payload, dataStart, dataEnd - dataStart)
                    }
                }
                0x1 -> { // HEADERS
                    var p = 0
                    var end = payload.size
                    if ((flags and 0x08) != 0 && payload.isNotEmpty()) { // PADDED
                        val padLen = payload[0].toInt() and 0xFF
                        p += 1
                        end = maxOf(p, payload.size - padLen)
                    }
                    if ((flags and 0x20) != 0) { // PRIORITY
                        p += 5
                    }
                    if (p < end) {
                        val headerBlock = payload.copyOfRange(p, end)
                        val decoded = hpack.decode(headerBlock)
                        for ((k, v) in decoded) {
                            acc.headers[k] = if (acc.headers.containsKey(k)) "${acc.headers[k]}, $v" else v
                        }
                    }
                }
                0x9 -> { // CONTINUATION
                    val decoded = hpack.decode(payload)
                    for ((k, v) in decoded) {
                        acc.headers[k] = if (acc.headers.containsKey(k)) "${acc.headers[k]}, $v" else v
                    }
                }
            }
        }
    }

    private class HpackDecoder {
        private val dynamicTable = ArrayDeque<Pair<String, String>>()

        fun decode(block: ByteArray): List<Pair<String, String>> {
            val out = mutableListOf<Pair<String, String>>()
            var pos = 0
            while (pos < block.size) {
                val b = block[pos].toInt() and 0xFF
                when {
                    (b and 0x80) != 0 -> { // Indexed Header Field (1xxxxxxx)
                        val (idx, next) = readInt(block, pos, 7)
                        pos = next
                        resolveIndex(idx)?.let { out.add(it) }
                    }
                    (b and 0x40) != 0 -> { // Literal with Incremental Indexing (01xxxxxx)
                        val (idx, afterIdx) = readInt(block, pos, 6)
                        pos = afterIdx
                        val name = if (idx == 0) {
                            val (s, next) = readString(block, pos)
                            pos = next
                            s
                        } else {
                            resolveIndex(idx)?.first ?: ""
                        }
                        val (value, afterVal) = readString(block, pos)
                        pos = afterVal
                        val entry = name to value
                        dynamicTable.addFirst(entry)
                        if (dynamicTable.size > 128) dynamicTable.removeLast()
                        out.add(entry)
                    }
                    (b and 0x20) != 0 -> { // Dynamic Table Size Update (001xxxxx)
                        val (_, next) = readInt(block, pos, 5)
                        pos = next
                    }
                    else -> { // Literal Without Indexing / Never Indexed (0000xxxx / 0001xxxx)
                        val (idx, afterIdx) = readInt(block, pos, 4)
                        pos = afterIdx
                        val name = if (idx == 0) {
                            val (s, next) = readString(block, pos)
                            pos = next
                            s
                        } else {
                            resolveIndex(idx)?.first ?: ""
                        }
                        val (value, afterVal) = readString(block, pos)
                        pos = afterVal
                        out.add(name to value)
                    }
                }
            }
            return out
        }

        private fun resolveIndex(index: Int): Pair<String, String>? {
            if (index <= 0) return null
            if (index <= STATIC_TABLE.size) return STATIC_TABLE[index - 1]
            val dynIdx = index - STATIC_TABLE.size - 1
            return dynamicTable.elementAtOrNull(dynIdx)
        }

        private fun readInt(buf: ByteArray, start: Int, prefixBits: Int): Pair<Int, Int> {
            val mask = (1 shl prefixBits) - 1
            var value = buf[start].toInt() and mask
            var pos = start + 1
            if (value < mask) return value to pos
            var m = 0
            while (pos < buf.size) {
                val b = buf[pos].toInt() and 0xFF
                pos++
                value += (b and 0x7F) shl m
                if ((b and 0x80) == 0) break
                m += 7
            }
            return value to pos
        }

        private fun readString(buf: ByteArray, start: Int): Pair<String, Int> {
            if (start >= buf.size) return "" to start
            val huffman = (buf[start].toInt() and 0x80) != 0
            val (len, dataStart) = readInt(buf, start, 7)
            val end = minOf(buf.size, dataStart + len)
            val raw = buf.copyOfRange(dataStart, end)
            val str = if (huffman) HpackHuffman.decode(raw) else String(raw, Charsets.UTF_8)
            return str to end
        }
    }

    private val STATIC_TABLE = listOf(
        ":authority" to "",
        ":method" to "GET",
        ":method" to "POST",
        ":path" to "/",
        ":path" to "/index.html",
        ":scheme" to "http",
        ":scheme" to "https",
        ":status" to "200",
        ":status" to "204",
        ":status" to "206",
        ":status" to "304",
        ":status" to "400",
        ":status" to "404",
        ":status" to "500",
        "accept-charset" to "",
        "accept-encoding" to "gzip, deflate",
        "accept-language" to "",
        "accept-ranges" to "",
        "accept" to "",
        "access-control-allow-origin" to "",
        "age" to "",
        "allow" to "",
        "authorization" to "",
        "cache-control" to "",
        "content-disposition" to "",
        "content-encoding" to "",
        "content-language" to "",
        "content-length" to "",
        "content-location" to "",
        "content-range" to "",
        "content-type" to "",
        "cookie" to "",
        "date" to "",
        "etag" to "",
        "expect" to "",
        "expires" to "",
        "from" to "",
        "host" to "",
        "if-match" to "",
        "if-modified-since" to "",
        "if-none-match" to "",
        "if-range" to "",
        "if-unmodified-since" to "",
        "last-modified" to "",
        "link" to "",
        "location" to "",
        "max-forwards" to "",
        "proxy-authenticate" to "",
        "proxy-authorization" to "",
        "range" to "",
        "referer" to "",
        "refresh" to "",
        "retry-after" to "",
        "server" to "",
        "set-cookie" to "",
        "strict-transport-security" to "",
        "transfer-encoding" to "",
        "user-agent" to "",
        "vary" to "",
        "via" to "",
        "www-authenticate" to ""
    )
}

/**
 * RFC 7541 Appendix B Huffman decoder using a prefix tree built at initialization.
 */
private object HpackHuffman {
    private class Node {
        var child0: Node? = null
        var child1: Node? = null
        var symbol: Int = -1
    }

    private val CODES = intArrayOf(
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
        0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
        0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
        0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
        0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
        0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
        0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
        0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
        0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
        0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
        0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
        0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
        0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
        0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
        0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
        0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
        0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
        0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
        0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
        0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
        0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
        0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
        0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
        0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
        0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
        0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
        0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
        0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
        0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffec
    )

    private val LENGTHS = intArrayOf(
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26
    )

    private val root: Node = Node().apply {
        for (sym in CODES.indices) {
            val code = CODES[sym]
            val len = LENGTHS[sym]
            var curr = this
            for (bitIdx in len - 1 downTo 0) {
                val bit = (code ushr bitIdx) and 1
                curr = if (bit == 0) {
                    curr.child0 ?: Node().also { curr.child0 = it }
                } else {
                    curr.child1 ?: Node().also { curr.child1 = it }
                }
            }
            curr.symbol = sym
        }
    }

    fun decode(bytes: ByteArray): String {
        val out = ByteArrayOutputStream()
        var curr = root
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            for (bitIdx in 7 downTo 0) {
                val bit = (v ushr bitIdx) and 1
                curr = (if (bit == 0) curr.child0 else curr.child1) ?: return String(bytes, Charsets.UTF_8)
                if (curr.symbol >= 0) {
                    if (curr.symbol < 256) out.write(curr.symbol)
                    curr = root
                }
            }
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }
}
