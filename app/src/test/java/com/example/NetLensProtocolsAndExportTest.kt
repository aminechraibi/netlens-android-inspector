package com.example

import com.example.data.SettingsRepository
import com.example.export.CaptureExporters
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.FlowFilter
import com.example.model.HttpExchange
import com.example.model.InspectionStatus
import com.example.model.ProtocolType
import com.example.model.RawPacketRecord
import com.example.protocol.DnsParser
import com.example.protocol.Http1Parser
import com.example.protocol.Http2Parser
import com.example.protocol.MqttParser
import com.example.protocol.PacketCodec
import com.example.protocol.WebSocketParser
import com.example.security.CredentialRedactor
import com.example.web.EmbeddedWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class NetLensProtocolsAndExportTest {

    @Test
    fun `credential redactor masks headers query params and json fields`() {
        val headers = mapOf(
            "Authorization" to "Bearer secret_jwt_token_123",
            "Cookie" to "session=abc123",
            "Content-Type" to "application/json"
        )
        val cleanHeaders = CredentialRedactor.redactHeaders(headers, true)
        assertEquals("Bearer [REDACTED]", cleanHeaders["Authorization"])
        assertEquals("[REDACTED]", cleanHeaders["Cookie"])
        assertEquals("application/json", cleanHeaders["Content-Type"])

        val cleanUrl = CredentialRedactor.redactUrl("https://api.example.com/v1/user?api_key=xyz999&page=2", true)
        assertEquals("https://api.example.com/v1/user?api_key=[REDACTED]&page=2", cleanUrl)

        val cleanBody = CredentialRedactor.redactBody("""{"user":"alice","password":"hunter2","ok":true}""", true)
        assertTrue(cleanBody.contains(""""password":"[REDACTED]""""))
        assertFalse(cleanBody.contains("hunter2"))
    }

    @Test
    fun `http1 parser decodes request and response`() {
        val req = ("GET /items?token=abc HTTP/1.1\r\nHost: api.example.com\r\n\r\n").toByteArray()
        val resp = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}").toByteArray()
        val (exchanges, _) = Http1Parser.parseConversation(req, resp, "https", "api.example.com")
        assertEquals(1, exchanges.size)
        assertEquals("GET", exchanges[0].method)
        assertEquals(200, exchanges[0].statusCode)
        assertEquals("{\"status\":\"ok\"}", exchanges[0].responseBodyText)
    }

    @Test
    fun `http2 parser decodes preface and hpack indexed headers`() {
        val out = ByteArrayOutputStream()
        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
        // HEADERS frame (stream 1), indexed :method GET (0x82), :path / (0x84), :scheme https (0x87)
        val hpackPayload = byteArrayOf(0x82.toByte(), 0x84.toByte(), 0x87.toByte())
        out.write(byteArrayOf(0, 0, hpackPayload.size.toByte(), 0x01, 0x05, 0, 0, 0, 1))
        out.write(hpackPayload)

        val respOut = ByteArrayOutputStream()
        // HEADERS frame (stream 1), indexed :status 200 (0x88)
        val respHpack = byteArrayOf(0x88.toByte())
        respOut.write(byteArrayOf(0, 0, respHpack.size.toByte(), 0x01, 0x04, 0, 0, 0, 1))
        respOut.write(respHpack)

        val exchanges = Http2Parser.parseConversation(out.toByteArray(), respOut.toByteArray(), "https", "example.com")
        assertEquals(1, exchanges.size)
        assertEquals("GET", exchanges[0].method)
        assertEquals("/", exchanges[0].path)
        assertEquals(200, exchanges[0].statusCode)
    }

    @Test
    fun `websocket parser unmasks client text frame`() {
        val mask = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val rawText = "hi".toByteArray()
        val frame = byteArrayOf(
            0x81.toByte(),
            0x82.toByte(),
            mask[0], mask[1], mask[2], mask[3],
            (rawText[0].toInt() xor mask[0].toInt()).toByte(),
            (rawText[1].toInt() xor mask[1].toInt()).toByte()
        )
        val (frames, consumed) = WebSocketParser.parseFrames(frame, Direction.CLIENT_TO_SERVER)
        assertEquals(frame.size, consumed)
        assertEquals(1, frames.size)
        assertEquals("TEXT", frames[0].opcodeName)
        assertEquals("hi", frames[0].payloadText)
    }

    @Test
    fun `dns parser decodes query and A record answer`() {
        val dns = byteArrayOf(
            0x12, 0x34,
            0x81.toByte(), 0x80.toByte(),
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x01, 'a'.code.toByte(), 0x02, 'c'.code.toByte(), 'o'.code.toByte(), 0x00,
            0x00, 0x01, 0x00, 0x01,
            0xC0.toByte(), 0x0C,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04, 1, 2, 3, 4
        )
        val parsed = DnsParser.parse(dns)
        assertNotNull(parsed)
        assertEquals("a.co", parsed!!.questions[0].name)
        assertEquals("1.2.3.4", parsed.answers[0].data)
    }

    @Test
    fun `mqtt parser decodes publish packet`() {
        val topic = "sensors/temp".toByteArray()
        val payload = "23.5".toByteArray()
        val remLen = 2 + topic.size + payload.size
        val pkt = ByteArrayOutputStream().apply {
            write(0x30)
            write(remLen)
            write(0x00)
            write(topic.size)
            write(topic)
            write(payload)
        }.toByteArray()

        val decoded = MqttParser.parsePackets(pkt, Direction.CLIENT_TO_SERVER)
        assertEquals(1, decoded.size)
        assertEquals("PUBLISH", decoded[0].packetType)
        assertEquals("sensors/temp", decoded[0].topic)
        assertEquals("23.5", decoded[0].payloadPreview)
    }

    @Test
    fun `pcap har json exporters and packet codec roundtrip`() {
        val sampleUdp = PacketCodec.buildUdpIp4Packet(
            srcIp = byteArrayOf(10, 0, 0, 2),
            srcPort = 55555,
            dstIp = byteArrayOf(8, 8, 8, 8),
            dstPort = 53,
            payload = byteArrayOf(1, 2, 3, 4)
        )
        val parsedIp = PacketCodec.parseIp4(sampleUdp, sampleUdp.size)
        assertNotNull(parsedIp)
        assertEquals(PacketCodec.PROTO_UDP, parsedIp!!.protocol)
        val parsedUdp = PacketCodec.parseUdp(sampleUdp, parsedIp.payloadOffset, parsedIp.payloadLength)
        assertEquals(53, parsedUdp!!.dstPort)

        val pcap = CaptureExporters.exportPcap(listOf(RawPacketRecord(1_000_000L, sampleUdp)))
        val magic = ByteBuffer.wrap(pcap, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        assertEquals(0xA1B2C3D4.toInt(), magic)

        val flow = CapturedFlow(
            id = 1L,
            startedAtMs = 1700000000000L,
            updatedAtMs = 1700000000100L,
            durationMs = 100L,
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            sourceIp = "10.215.173.1",
            sourcePort = 44000,
            destIp = "93.184.216.34",
            destPort = 443,
            host = "example.com",
            httpExchanges = listOf(
                HttpExchange(
                    method = "GET",
                    path = "/data?token=secret123",
                    url = "https://example.com/data?token=secret123",
                    requestHeaders = mapOf("Authorization" to "Bearer topsecret"),
                    statusCode = 200,
                    statusMessage = "OK",
                    responseBodyText = "{\"apiKey\":\"abc\"}"
                )
            )
        )

        val har = CaptureExporters.exportHar(listOf(flow), redact = true)
        assertTrue(har.contains("\"version\": \"1.2\""))
        assertFalse(har.contains("topsecret"))
        assertFalse(har.contains("secret123"))

        val jsonOut = CaptureExporters.exportJson(listOf(flow), CaptureStats(totalFlows = 1), redact = true)
        assertTrue(jsonOut.contains("example.com"))
        assertFalse(jsonOut.contains("topsecret"))

        val filtered = EmbeddedWebServer.filterFlows(listOf(flow), FlowFilter(query = "example.com", protocols = setOf(ProtocolType.HTTPS)))
        assertEquals(1, filtered.size)
    }

    @Test
    fun `passcode hashing and constant time comparison work correctly`() {
        val hash1 = SettingsRepository.hashPasscode("mySecret12", "salt123")
        val hash2 = SettingsRepository.hashPasscode("mySecret12", "salt123")
        val hash3 = SettingsRepository.hashPasscode("wrongCode", "salt123")
        assertTrue(SettingsRepository.constantTimeEquals(hash1, hash2))
        assertFalse(SettingsRepository.constantTimeEquals(hash1, hash3))
    }
}
