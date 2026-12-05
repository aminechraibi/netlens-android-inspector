package com.example.protocol

import com.example.model.HttpExchange
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream

object Http1Parser {

    private val httpMethods = setOf(
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"
    )

    fun looksLikeHttpRequest(data: ByteArray): Boolean {
        if (data.size < 12) return false
        val preview = String(data, 0, minOf(data.size, 16), Charsets.US_ASCII)
        val space = preview.indexOf(' ')
        if (space <= 0) return false
        return preview.substring(0, space) in httpMethods
    }

    fun parseConversation(
        clientBytes: ByteArray,
        serverBytes: ByteArray,
        scheme: String,
        fallbackHost: String
    ): Pair<List<HttpExchange>, Int> {
        val requests = parseMessages(clientBytes, isRequest = true)
        val responses = parseMessages(serverBytes, isRequest = false)
        val count = maxOf(requests.size, responses.size)
        val exchanges = mutableListOf<HttpExchange>()
        var lastConsumedClientOffset = 0

        for (i in 0 until count) {
            val req = requests.getOrNull(i)
            val resp = responses.getOrNull(i)
            if (req != null) {
                lastConsumedClientOffset = req.endOffset
            }
            val host = req?.headers?.entries?.firstOrNull { it.key.equals("host", true) }?.value
                ?: fallbackHost
            val path = req?.path ?: "/"
            val fullUrl = if (path.startsWith("http://") || path.startsWith("https://")) {
                path
            } else {
                "$scheme://$host$path"
            }
            val respContentType = resp?.headers?.entries?.firstOrNull { it.key.equals("content-type", true) }?.value ?: ""
            exchanges.add(
                HttpExchange(
                    method = req?.method ?: "UNKNOWN",
                    path = path,
                    url = fullUrl,
                    httpVersion = req?.version ?: resp?.version ?: "HTTP/1.1",
                    requestHeaders = req?.headers ?: emptyMap(),
                    requestBodyText = req?.bodyText ?: "",
                    requestBodySize = req?.bodySize ?: 0,
                    statusCode = resp?.statusCode,
                    statusMessage = resp?.statusMessage ?: "",
                    responseHeaders = resp?.headers ?: emptyMap(),
                    responseBodyText = resp?.bodyText ?: "",
                    responseBodySize = resp?.bodySize ?: 0,
                    contentType = respContentType
                )
            )
        }
        return exchanges to lastConsumedClientOffset
    }

    private data class ParsedHttpMessage(
        val method: String = "",
        val path: String = "",
        val version: String = "HTTP/1.1",
        val statusCode: Int? = null,
        val statusMessage: String = "",
        val headers: Map<String, String>,
        val bodyText: String,
        val bodySize: Int,
        val endOffset: Int
    )

    private fun parseMessages(data: ByteArray, isRequest: Boolean): List<ParsedHttpMessage> {
        val list = mutableListOf<ParsedHttpMessage>()
        var pos = 0

        while (pos < data.size) {
            val headerEnd = findHeaderEnd(data, pos)
            if (headerEnd < 0) break

            val headerBytes = data.copyOfRange(pos, headerEnd)
            val headerBlock = String(headerBytes, Charsets.ISO_8859_1)
            val lines = headerBlock.split("\r\n")
            if (lines.isEmpty()) break

            val startLine = lines[0].trim()
            val parts = startLine.split(" ", limit = 3)
            if (parts.size < 2) break

            val headers = linkedMapOf<String, String>()
            for (idx in 1 until lines.size) {
                val line = lines[idx]
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val key = line.substring(0, colon).trim()
                    val value = line.substring(colon + 1).trim()
                    headers[key] = if (headers.containsKey(key)) "${headers[key]}, $value" else value
                }
            }

            val bodyStart = headerEnd + 4
            val transferEncoding = headers.entries.firstOrNull { it.key.equals("transfer-encoding", true) }?.value ?: ""
            val contentLength = headers.entries.firstOrNull { it.key.equals("content-length", true) }?.value?.toIntOrNull()

            val (rawBody, nextPos) = when {
                transferEncoding.contains("chunked", ignoreCase = true) -> decodeChunked(data, bodyStart)
                contentLength != null && contentLength >= 0 -> {
                    val end = minOf(data.size, bodyStart + contentLength)
                    data.copyOfRange(bodyStart, end) to end
                }
                else -> {
                    if (isRequest) ByteArray(0) to bodyStart
                    else {
                        val nextHeaderStart = findNextHttpStart(data, bodyStart)
                        val end = if (nextHeaderStart >= 0) nextHeaderStart else data.size
                        data.copyOfRange(bodyStart, end) to end
                    }
                }
            }

            val contentEncoding = headers.entries.firstOrNull { it.key.equals("content-encoding", true) }?.value ?: ""
            val decodedBody = decompressIfNeeded(rawBody, contentEncoding)
            val bodyText = decodeBodyAsText(decodedBody)

            if (isRequest) {
                list.add(
                    ParsedHttpMessage(
                        method = parts[0],
                        path = parts[1],
                        version = parts.getOrElse(2) { "HTTP/1.1" },
                        headers = headers,
                        bodyText = bodyText,
                        bodySize = decodedBody.size,
                        endOffset = nextPos
                    )
                )
            } else {
                list.add(
                    ParsedHttpMessage(
                        version = parts[0],
                        statusCode = parts[1].toIntOrNull(),
                        statusMessage = parts.getOrElse(2) { "" },
                        headers = headers,
                        bodyText = bodyText,
                        bodySize = decodedBody.size,
                        endOffset = nextPos
                    )
                )
            }

            if (nextPos <= pos) break
            pos = nextPos
            if (headers.entries.any { it.key.equals("upgrade", true) && it.value.equals("websocket", true) }) {
                break
            }
        }
        return list
    }

    private fun findHeaderEnd(data: ByteArray, start: Int): Int {
        for (i in start..data.size - 4) {
            if (data[i] == '\r'.code.toByte() &&
                data[i + 1] == '\n'.code.toByte() &&
                data[i + 2] == '\r'.code.toByte() &&
                data[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun findNextHttpStart(data: ByteArray, start: Int): Int {
        val marker = "HTTP/1.".toByteArray(Charsets.US_ASCII)
        for (i in start..data.size - marker.size) {
            var match = true
            for (j in marker.indices) {
                if (data[i + j] != marker[j]) {
                    match = false
                    break
                }
            }
            if (match) return i
        }
        return -1
    }

    private fun decodeChunked(data: ByteArray, start: Int): Pair<ByteArray, Int> {
        val out = ByteArrayOutputStream()
        var pos = start
        while (pos < data.size) {
            val lineEnd = findCrlf(data, pos)
            if (lineEnd < 0) break
            val sizeStr = String(data, pos, lineEnd - pos, Charsets.US_ASCII).substringBefore(';').trim()
            val chunkSize = sizeStr.toIntOrNull(16) ?: break
            pos = lineEnd + 2
            if (chunkSize == 0) {
                if (pos + 2 <= data.size) pos += 2
                break
            }
            val end = minOf(data.size, pos + chunkSize)
            out.write(data, pos, end - pos)
            pos = end
            if (pos + 2 <= data.size && data[pos] == '\r'.code.toByte() && data[pos + 1] == '\n'.code.toByte()) {
                pos += 2
            }
        }
        return out.toByteArray() to pos
    }

    private fun findCrlf(data: ByteArray, start: Int): Int {
        for (i in start..data.size - 2) {
            if (data[i] == '\r'.code.toByte() && data[i + 1] == '\n'.code.toByte()) return i
        }
        return -1
    }

    fun decompressIfNeeded(bytes: ByteArray, contentEncoding: String): ByteArray {
        if (bytes.isEmpty()) return bytes
        return runCatching {
            when {
                contentEncoding.contains("gzip", ignoreCase = true) -> {
                    GZIPInputStream(ByteArrayInputStream(bytes)).readBytes()
                }
                contentEncoding.contains("deflate", ignoreCase = true) -> {
                    InflaterInputStream(ByteArrayInputStream(bytes)).readBytes()
                }
                else -> bytes
            }
        }.getOrDefault(bytes)
    }

    fun decodeBodyAsText(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val sampleLimit = minOf(bytes.size, 512)
        var nonPrintable = 0
        for (i in 0 until sampleLimit) {
            val b = bytes[i].toInt() and 0xFF
            if (b < 0x09 || (b in 0x0E..0x1F && b != 0x1B)) nonPrintable++
        }
        return if (nonPrintable > sampleLimit / 5) {
            "[Binary payload: ${bytes.size} bytes — open Hex tab to inspect]"
        } else {
            String(bytes, 0, minOf(bytes.size, 65536), Charsets.UTF_8)
        }
    }
}
