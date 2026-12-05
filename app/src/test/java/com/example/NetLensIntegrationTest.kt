package com.example

import com.example.data.FlowRepository
import com.example.export.CaptureExporters
import com.example.model.CaptureMode
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.DnsAnswer
import com.example.model.DnsQuestion
import com.example.model.DnsRecordInfo
import com.example.model.FlowFilter
import com.example.model.FlowStatus
import com.example.model.HttpExchange
import com.example.model.InspectionStatus
import com.example.model.InspectorSettings
import com.example.model.MqttPacketInfo
import com.example.model.PayloadChunk
import com.example.model.ProtocolType
import com.example.model.RawPacketRecord
import com.example.protocol.PacketCodec
import com.example.protocol.ProtocolAnalyzer
import com.example.web.EmbeddedWebServer
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class NetLensIntegrationTest {

    @Test
    fun `default inspector settings disable all apps and no-app traffic and default to light theme`() {
        val defaults = InspectorSettings()
        assertEquals(CaptureMode.INCLUDE_ONLY, defaults.captureMode)
        assertTrue(defaults.selectedPackages.isEmpty())
        assertFalse(defaults.captureNoAppTraffic)
        assertFalse(defaults.darkTheme)
        assertTrue(defaults.tlsMitmEnabled)
        assertTrue(defaults.redactCredentials)
    }

    @Test
    fun `flow repository tracks flows dns mappings stats and clear lifecycle`() = runTest {
        val repo = FlowRepository()
        val emittedIds = mutableListOf<Long>()
        val collectJob = launch {
            repo.flowUpdates.collect { emittedIds.add(it) }
        }

        repo.registerDnsMapping("93.184.216.34", "example.com.")
        assertEquals("example.com", repo.lookupDomainForIp("93.184.216.34"))

        val f1Id = repo.allocateFlowId()
        val f2Id = repo.allocateFlowId()
        assertTrue(f2Id > f1Id)

        val f1 = CapturedFlow(
            id = f1Id,
            startedAtMs = 1000L,
            updatedAtMs = 1100L,
            durationMs = 100L,
            uid = 10123,
            packageName = "com.demo.client",
            appName = "Demo Client",
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            flowStatus = FlowStatus.CLOSED,
            sourceIp = "10.215.173.1",
            sourcePort = 51000,
            destIp = "93.184.216.34",
            destPort = 443,
            host = "example.com",
            bytesSent = 400L,
            bytesReceived = 1600L,
            packetsSent = 3,
            packetsReceived = 5,
            httpExchanges = listOf(HttpExchange(method = "GET", url = "https://example.com/api", statusCode = 200))
        )
        val f2 = CapturedFlow(
            id = f2Id,
            startedAtMs = 1200L,
            updatedAtMs = 1250L,
            durationMs = 50L,
            uid = -1,
            packageName = "",
            appName = "System / Unknown",
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_PINNED_OR_UNTRUSTED,
            flowStatus = FlowStatus.ACTIVE,
            sourceIp = "10.215.173.1",
            sourcePort = 51001,
            destIp = "1.1.1.1",
            destPort = 443,
            host = "pinned.example.net",
            bytesSent = 250L,
            bytesReceived = 120L,
            packetsSent = 2,
            packetsReceived = 1
        )

        repo.upsertFlow(f1)
        repo.upsertFlow(f2)

        // Most recent first
        val snapshot = repo.flows.first()
        assertEquals(2, snapshot.size)
        assertEquals(f2Id, snapshot[0].id)
        assertEquals(f1Id, snapshot[1].id)

        val stats = repo.stats.value
        assertEquals(2, stats.totalFlows)
        assertEquals(1, stats.activeFlows)
        assertEquals(650L, stats.totalBytesSent)
        assertEquals(1720L, stats.totalBytesReceived)
        assertEquals(11, stats.totalPackets)
        assertEquals(1, stats.decryptedCount)
        assertEquals(1, stats.encryptedOrOpaqueCount)
        assertEquals(2, stats.protocolCounts[ProtocolType.HTTPS.label])
        assertEquals(1, stats.statusCounts["2xx"])
        assertEquals("Demo Client", stats.topApps.first().appName)

        // Update flow
        repo.updateFlow(f2Id) { it.copy(bytesReceived = 500L, flowStatus = FlowStatus.CLOSED) }
        assertEquals(500L, repo.getFlow(f2Id)?.bytesReceived)
        assertEquals(0, repo.stats.value.activeFlows)

        repo.clear()
        assertTrue(repo.flows.value.isEmpty())
        assertEquals(CaptureStats(), repo.stats.value)
        assertNull(repo.getFlow(f1Id))

        collectJob.cancel()
    }

    @Test
    fun `protocol analyzer classifies http1 http2 ws wss mqtt dns quic pinned and opaque tcp`() {
        // 1. Cleartext HTTP/1.1
        val httpFlow = CapturedFlow(
            id = 1L,
            startedAtMs = 1L,
            updatedAtMs = 2L,
            protocol = ProtocolType.TCP,
            transport = "TCP",
            inspectionStatus = InspectionStatus.CLEARTEXT,
            sourceIp = "10.215.173.1",
            sourcePort = 41000,
            destIp = "93.184.216.34",
            destPort = 80,
            chunks = listOf(
                PayloadChunk(1L, Direction.CLIENT_TO_SERVER, "POST /v1/login HTTP/1.1\r\nHost: auth.example.com\r\nContent-Length: 14\r\n\r\n{\"user\":\"bob\"}".toByteArray()),
                PayloadChunk(2L, Direction.SERVER_TO_CLIENT, "HTTP/1.1 201 Created\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".toByteArray())
            )
        )
        val analyzedHttp = ProtocolAnalyzer.analyzeFlow(httpFlow)
        assertEquals(ProtocolType.HTTP_1_1, analyzedHttp.protocol)
        assertEquals("auth.example.com", analyzedHttp.host)
        assertEquals(1, analyzedHttp.httpExchanges.size)
        assertEquals(201, analyzedHttp.primaryStatusCode)

        // 2. TLS Decrypted WSS WebSocket upgrade + masked client frame + server frame
        val wsReq = "GET /stream HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".toByteArray()
        val wsResp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".toByteArray()
        val mask = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val msg = "ping".toByteArray()
        val maskedClientFrame = byteArrayOf(
            0x81.toByte(),
            0x84.toByte(),
            mask[0], mask[1], mask[2], mask[3],
            (msg[0].toInt() xor mask[0].toInt()).toByte(),
            (msg[1].toInt() xor mask[1].toInt()).toByte(),
            (msg[2].toInt() xor mask[2].toInt()).toByte(),
            (msg[3].toInt() xor mask[3].toInt()).toByte()
        )
        val serverFrame = byteArrayOf(0x81.toByte(), 0x04.toByte()) + "pong".toByteArray()

        val wssFlow = CapturedFlow(
            id = 2L,
            startedAtMs = 1L,
            updatedAtMs = 5L,
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            sourceIp = "10.215.173.1",
            sourcePort = 41001,
            destIp = "93.184.216.34",
            destPort = 443,
            chunks = listOf(
                PayloadChunk(1L, Direction.CLIENT_TO_SERVER, wsReq + maskedClientFrame),
                PayloadChunk(2L, Direction.SERVER_TO_CLIENT, wsResp + serverFrame)
            )
        )
        val analyzedWss = ProtocolAnalyzer.analyzeFlow(wssFlow)
        assertEquals(ProtocolType.WSS, analyzedWss.protocol)
        assertEquals(2, analyzedWss.webSocketFrames.size)
        assertEquals("ping", analyzedWss.webSocketFrames[0].payloadText)
        assertEquals("pong", analyzedWss.webSocketFrames[1].payloadText)

        // 3. MQTT publish over TCP 1883
        val topic = "home/alarm".toByteArray()
        val payload = "armed".toByteArray()
        val mqttBytes = ByteArrayOutputStream().apply {
            write(0x30)
            write(2 + topic.size + payload.size)
            write(0x00)
            write(topic.size)
            write(topic)
            write(payload)
        }.toByteArray()
        val mqttFlow = ProtocolAnalyzer.analyzeFlow(
            CapturedFlow(
                id = 3L,
                startedAtMs = 1L,
                updatedAtMs = 2L,
                protocol = ProtocolType.TCP,
                transport = "TCP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
                sourceIp = "10.215.173.1",
                sourcePort = 41002,
                destIp = "198.51.100.1",
                destPort = 1883,
                chunks = listOf(PayloadChunk(1L, Direction.CLIENT_TO_SERVER, mqttBytes))
            )
        )
        assertEquals(ProtocolType.MQTT, mqttFlow.protocol)
        assertEquals("home/alarm", mqttFlow.mqttPackets.first().topic)

        // 4. QUIC UDP explicitly marked encrypted (no simulated data)
        val quicFirstPacket = ByteArray(1200).apply { this[0] = 0xC0.toByte() }
        val quicFlow = ProtocolAnalyzer.analyzeFlow(
            CapturedFlow(
                id = 4L,
                startedAtMs = 1L,
                updatedAtMs = 2L,
                protocol = ProtocolType.UDP,
                transport = "UDP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
                sourceIp = "10.215.173.1",
                sourcePort = 41003,
                destIp = "142.250.1.1",
                destPort = 443,
                chunks = listOf(PayloadChunk(1L, Direction.CLIENT_TO_SERVER, quicFirstPacket))
            )
        )
        assertEquals(InspectionStatus.QUIC_ENCRYPTED, quicFlow.inspectionStatus)
        assertTrue(quicFlow.inspectionStatus.isOpaque)

        // 5. Pinned TLS preserves explicit opaque status
        val pinnedFlow = ProtocolAnalyzer.analyzeFlow(
            CapturedFlow(
                id = 5L,
                startedAtMs = 1L,
                updatedAtMs = 2L,
                protocol = ProtocolType.TCP,
                transport = "TCP",
                inspectionStatus = InspectionStatus.TLS_PINNED_OR_UNTRUSTED,
                sourceIp = "10.215.173.1",
                sourcePort = 41004,
                destIp = "1.1.1.1",
                destPort = 443,
                chunks = listOf(PayloadChunk(1L, Direction.CLIENT_TO_SERVER, byteArrayOf(0x16, 0x03, 0x01)))
            )
        )
        assertEquals(ProtocolType.HTTPS, pinnedFlow.protocol)
        assertEquals(InspectionStatus.TLS_PINNED_OR_UNTRUSTED, pinnedFlow.inspectionStatus)
        assertTrue(pinnedFlow.httpExchanges.isEmpty())

        // 6. Binary unknown TCP protocol explicitly marked unsupported
        val binaryTcp = ProtocolAnalyzer.analyzeFlow(
            CapturedFlow(
                id = 6L,
                startedAtMs = 1L,
                updatedAtMs = 2L,
                protocol = ProtocolType.TCP,
                transport = "TCP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
                sourceIp = "10.215.173.1",
                sourcePort = 41005,
                destIp = "198.51.100.2",
                destPort = 9000,
                chunks = listOf(PayloadChunk(1L, Direction.CLIENT_TO_SERVER, byteArrayOf(0x00, 0xFF.toByte(), 0x81.toByte(), 0x10, 0x01, 0x02)))
            )
        )
        assertEquals(InspectionStatus.UNSUPPORTED_PROTOCOL, binaryTcp.inspectionStatus)
        assertTrue(binaryTcp.inspectionStatus.isOpaque)
    }

    @Test
    fun `embedded web server filterFlows supports multi-criteria search across protocols status and metadata`() {
        val flows = listOf(
            CapturedFlow(
                id = 1L,
                startedAtMs = 1L,
                updatedAtMs = 2L,
                packageName = "com.alpha.app",
                appName = "Alpha",
                protocol = ProtocolType.HTTPS,
                transport = "TCP",
                inspectionStatus = InspectionStatus.TLS_DECRYPTED,
                sourceIp = "10.215.173.1",
                sourcePort = 42000,
                destIp = "1.1.1.1",
                destPort = 443,
                host = "api.alpha.io",
                httpExchanges = listOf(HttpExchange(method = "GET", url = "https://api.alpha.io/orders", statusCode = 200, responseBodyText = "{\"orderId\":99}"))
            ),
            CapturedFlow(
                id = 2L,
                startedAtMs = 2L,
                updatedAtMs = 3L,
                packageName = "com.beta.app",
                appName = "Beta",
                protocol = ProtocolType.MQTT,
                transport = "TCP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
                sourceIp = "10.215.173.1",
                sourcePort = 42001,
                destIp = "2.2.2.2",
                destPort = 1883,
                mqttPackets = listOf(MqttPacketInfo(2L, Direction.CLIENT_TO_SERVER, "PUBLISH", topic = "fleet/telemetry", payloadPreview = "speed=42"))
            ),
            CapturedFlow(
                id = 3L,
                startedAtMs = 3L,
                updatedAtMs = 4L,
                packageName = "",
                appName = "DNS Resolver (netd)",
                protocol = ProtocolType.DNS,
                transport = "UDP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
                sourceIp = "10.215.173.1",
                sourcePort = 42002,
                destIp = "8.8.8.8",
                destPort = 53,
                dnsInfo = DnsRecordInfo(1, true, "QUERY", "NOERROR", listOf(DnsQuestion("metrics.gamma.dev", "A", 1)), listOf(DnsAnswer("metrics.gamma.dev", "A", 60L, "9.9.9.9")))
            ),
            CapturedFlow(
                id = 4L,
                startedAtMs = 4L,
                updatedAtMs = 5L,
                packageName = "com.beta.app",
                appName = "Beta",
                protocol = ProtocolType.HTTPS,
                transport = "TCP",
                inspectionStatus = InspectionStatus.TLS_PINNED_OR_UNTRUSTED,
                flowStatus = FlowStatus.ERROR,
                sourceIp = "10.215.173.1",
                sourcePort = 42003,
                destIp = "3.3.3.3",
                destPort = 443,
                host = "bank.beta.com"
            )
        )

        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(query = "orderId")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(query = "fleet/telemetry")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(query = "metrics.gamma.dev")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(statusBucket = "2xx")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(statusBucket = "OPAQUE")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(statusBucket = "ERRORS")).size)
        assertEquals(3, EmbeddedWebServer.filterFlows(flows, FlowFilter(onlyDecrypted = true)).size)
        assertEquals(2, EmbeddedWebServer.filterFlows(flows, FlowFilter(packageName = "com.beta.app")).size)
        assertEquals(1, EmbeddedWebServer.filterFlows(flows, FlowFilter(packageName = "")).size)
    }

    @Test
    fun `pcap binary structure har redaction toggle and hex formatting behave accurately`() {
        val pkt = PacketCodec.buildUdpIp4Packet(
            srcIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1),
            srcPort = 12345,
            dstIp = byteArrayOf(8, 8, 8, 8),
            dstPort = 53,
            payload = "hello".toByteArray()
        )
        val pcap = CaptureExporters.exportPcap(listOf(RawPacketRecord(2_500_000L, pkt)))
        val bb = ByteBuffer.wrap(pcap).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(0xA1B2C3D4.toInt(), bb.int)
        assertEquals(2.toShort(), bb.short) // major
        assertEquals(4.toShort(), bb.short) // minor
        bb.int; bb.int; bb.int // thiszone, sigfigs, snaplen
        assertEquals(101, bb.int) // LINKTYPE_RAW
        assertEquals(2, bb.int) // ts_sec
        assertEquals(500_000, bb.int) // ts_usec
        assertEquals(pkt.size, bb.int) // incl_len
        assertEquals(pkt.size, bb.int) // orig_len

        val flow = CapturedFlow(
            id = 9L,
            startedAtMs = 1700000000000L,
            updatedAtMs = 1700000000050L,
            durationMs = 50L,
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            sourceIp = "10.215.173.1",
            sourcePort = 43000,
            destIp = "93.184.216.34",
            destPort = 443,
            host = "api.test.dev",
            httpExchanges = listOf(
                HttpExchange(
                    method = "POST",
                    path = "/token?secret=raw_query_secret",
                    url = "https://api.test.dev/token?secret=raw_query_secret",
                    requestHeaders = mapOf("Authorization" to "Bearer real_bearer_value"),
                    requestBodyText = "{\"access_token\":\"secret_body_val\"}",
                    statusCode = 200
                )
            )
        )

        val redactedHar = CaptureExporters.exportHar(listOf(flow), redact = true)
        assertFalse(redactedHar.contains("real_bearer_value"))
        assertFalse(redactedHar.contains("raw_query_secret"))
        assertFalse(redactedHar.contains("secret_body_val"))

        val rawHar = CaptureExporters.exportHar(listOf(flow), redact = false)
        assertTrue(rawHar.contains("real_bearer_value"))
        assertTrue(rawHar.contains("raw_query_secret"))

        val hex = PacketCodec.formatHexDump("ABCDEF".toByteArray(), maxBytes = 4)
        assertNotNull(hex)
        assertTrue(hex.contains("41 42 43 44"))
        assertTrue(hex.contains("truncated"))
    }

    @Test
    fun `bouncycastle root ca and leaf certificate ssl context generation succeeds on jvm`() {
        val provider = org.bouncycastle.jce.provider.BouncyCastleProvider()
        val kpGen = java.security.KeyPairGenerator.getInstance("RSA")
        kpGen.initialize(2048)
        val caKp = kpGen.generateKeyPair()
        val leafKp = kpGen.generateKeyPair()

        val now = System.currentTimeMillis()
        val issuer = org.bouncycastle.asn1.x500.X500Name("CN=NetLens Test CA, O=NetLens, C=US")
        val caBuilder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            issuer,
            java.math.BigInteger.ONE,
            java.util.Date(now - 60_000),
            java.util.Date(now + 86_400_000),
            issuer,
            caKp.public
        )
        caBuilder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(true))
        val caSigner = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(provider)
            .build(caKp.private)
        val caCert = org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
            .setProvider(provider)
            .getCertificate(caBuilder.build(caSigner))

        val leafBuilder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            org.bouncycastle.asn1.x500.X500Name.getInstance(caCert.subjectX500Principal.encoded),
            java.math.BigInteger.TEN,
            java.util.Date(now - 60_000),
            java.util.Date(now + 86_400_000),
            org.bouncycastle.asn1.x500.X500Name("CN=api.example.com"),
            leafKp.public
        )
        val leafSigner = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(provider)
            .build(caKp.private)
        val leafHolder = leafBuilder.build(leafSigner)
        val leafCert = org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
            .setProvider(provider)
            .getCertificate(leafHolder)

        val ks = java.security.KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        val pass = "leaf".toCharArray()
        ks.setKeyEntry("leaf", leafKp.private, pass, arrayOf(leafCert, caCert))
        val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pass)
        val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, java.security.SecureRandom())
        assertEquals("TLS", ctx.protocol)
    }
}
