package com.example.vpn

import android.net.VpnService
import android.system.OsConstants
import com.example.data.AppInventoryProvider
import com.example.data.FlowRepository
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.FlowStatus
import com.example.model.InspectionStatus
import com.example.model.PayloadChunk
import com.example.model.ProtocolType
import com.example.protocol.PacketCodec
import com.example.protocol.ProtocolAnalyzer
import com.example.protocol.TcpHeader
import com.example.security.CertificateAuthorityManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.random.Random

/**
 * Userspace TCP NAT session (inspired by zdtun) bridging TUN IPv4/TCP segments to protected Android sockets,
 * with optional local TLS MITM inspection (inspired by PCAPdroid-mitm).
 */
class TcpNatSession(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val flowRepository: FlowRepository,
    private val appInventoryProvider: AppInventoryProvider,
    private val caManager: CertificateAuthorityManager,
    private val tlsMitmEnabled: Boolean,
    private val shouldRecordFlow: (String, Int) -> Boolean = { _, _ -> true },
    val tuple: FourTuple,
    private val srcIpBytes: ByteArray,
    private val dstIpBytes: ByteArray,
    private val writeToTun: (ByteArray) -> Unit,
    private val onClosed: (FourTuple) -> Unit
) {

    private val seqLock = Any()
    private var serverSeq: Long = Random.nextLong(100_000L, 900_000_000L)
    private var clientNextExpectedSeq: Long = 0L

    private val startedAtMs = System.currentTimeMillis()
    @Volatile var lastActiveMs = startedAtMs
        private set

    private val closed = AtomicBoolean(false)
    private val pipelineStarted = AtomicBoolean(false)
    private val outboundQueue = LinkedBlockingQueue<ByteArray>(512)

    private var rawUpstreamSocket: Socket? = null
    private var clientSideBridgeSocket: Socket? = null
    private var mitmServerSideSocket: SSLSocket? = null
    private var upstreamSslSocket: SSLSocket? = null

    private val flowId: Long = flowRepository.allocateFlowId()
    private val recordFlow: Boolean

    init {
        val appInfo = appInventoryProvider.resolveAppForConnection(
            OsConstants.IPPROTO_TCP,
            tuple.srcIp,
            tuple.srcPort,
            tuple.dstIp,
            tuple.dstPort
        )
        recordFlow = shouldRecordFlow(appInfo.packageName, appInfo.uid)
        if (recordFlow) {
            val initialHost = flowRepository.lookupDomainForIp(tuple.dstIp) ?: ""
            flowRepository.upsertFlow(
                CapturedFlow(
                    id = flowId,
                    startedAtMs = startedAtMs,
                    updatedAtMs = startedAtMs,
                    protocol = if (tuple.dstPort == 443) ProtocolType.HTTPS else ProtocolType.TCP,
                    transport = "TCP",
                    inspectionStatus = if (tuple.dstPort == 443 && !tlsMitmEnabled) {
                        InspectionStatus.TLS_PASSTHROUGH
                    } else {
                        InspectionStatus.CLEARTEXT
                    },
                    flowStatus = FlowStatus.ACTIVE,
                    appName = appInfo.appName,
                    packageName = appInfo.packageName,
                    uid = appInfo.uid,
                    sourceIp = tuple.srcIp,
                    sourcePort = tuple.srcPort,
                    destIp = tuple.dstIp,
                    destPort = tuple.dstPort,
                    host = initialHost
                )
            )
        }
    }

    fun handleInboundFromTun(rawIpPacket: ByteArray, tcp: TcpHeader, payloadOffset: Int, payloadLength: Int) {
        if (closed.get()) return
        lastActiveMs = System.currentTimeMillis()

        if (recordFlow) {
            flowRepository.updateFlow(flowId) { cur ->
                cur.copy(
                    updatedAtMs = lastActiveMs,
                    durationMs = lastActiveMs - cur.startedAtMs,
                    packetsSent = cur.packetsSent + 1,
                    tcpFlagsSeen = cur.tcpFlagsSeen + tcp.flagLabels()
                )
            }
        }

        if (tcp.isRst) {
            closeSession(FlowStatus.RESET, sendRstToTun = false)
            return
        }

        if (tcp.isSyn && !tcp.isAck) {
            val synAck = synchronized(seqLock) {
                clientNextExpectedSeq = (tcp.seqNum + 1L) and 0xFFFFFFFFL
                val pkt = PacketCodec.buildTcpIp4Packet(
                    srcIp = dstIpBytes,
                    srcPort = tuple.dstPort,
                    dstIp = srcIpBytes,
                    dstPort = tuple.srcPort,
                    seqNum = serverSeq,
                    ackNum = clientNextExpectedSeq,
                    flags = TcpHeader.FLAG_SYN or TcpHeader.FLAG_ACK,
                    payload = ByteArray(0),
                    includeMssOption = true
                )
                serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
                pkt
            }
            flowRepository.addRawPacket(synAck, lastActiveMs * 1000L)
            writeToTun(synAck)
            return
        }

        if (payloadLength > 0 && payloadOffset + payloadLength <= rawIpPacket.size) {
            val payload = rawIpPacket.copyOfRange(payloadOffset, payloadOffset + payloadLength)
            var shouldEnqueue = false
            val ackPkt = synchronized(seqLock) {
                if (tcp.seqNum == clientNextExpectedSeq || clientNextExpectedSeq == 0L) {
                    clientNextExpectedSeq = (tcp.seqNum + payload.size.toLong()) and 0xFFFFFFFFL
                    shouldEnqueue = true
                }
                PacketCodec.buildTcpIp4Packet(
                    srcIp = dstIpBytes,
                    srcPort = tuple.dstPort,
                    dstIp = srcIpBytes,
                    dstPort = tuple.srcPort,
                    seqNum = serverSeq,
                    ackNum = clientNextExpectedSeq,
                    flags = TcpHeader.FLAG_ACK
                )
            }
            flowRepository.addRawPacket(ackPkt, lastActiveMs * 1000L)
            writeToTun(ackPkt)

            if (shouldEnqueue) {
                outboundQueue.offer(payload)
                if (pipelineStarted.compareAndSet(false, true)) {
                    startUpstreamPipeline()
                }
            }
        }

        if (tcp.isFin) {
            val finAck = synchronized(seqLock) {
                clientNextExpectedSeq = (tcp.seqNum + payloadLength.toLong() + 1L) and 0xFFFFFFFFL
                PacketCodec.buildTcpIp4Packet(
                    srcIp = dstIpBytes,
                    srcPort = tuple.dstPort,
                    dstIp = srcIpBytes,
                    dstPort = tuple.srcPort,
                    seqNum = serverSeq,
                    ackNum = clientNextExpectedSeq,
                    flags = TcpHeader.FLAG_FIN or TcpHeader.FLAG_ACK
                )
            }
            flowRepository.addRawPacket(finAck, lastActiveMs * 1000L)
            writeToTun(finAck)
            closeSession(FlowStatus.CLOSED, sendRstToTun = false)
        }
    }

    private fun startUpstreamPipeline() {
        scope.launch(Dispatchers.IO) {
            try {
                val firstChunk = outboundQueue.poll(10, TimeUnit.SECONDS) ?: run {
                    closeSession(FlowStatus.CLOSED, sendRstToTun = false)
                    return@launch
                }

                val tlsHello = PacketCodec.parseTlsClientHello(firstChunk)
                if (tlsHello != null) {
                    val sniHost = tlsHello.sni ?: flowRepository.lookupDomainForIp(tuple.dstIp) ?: tuple.dstIp
                    if (recordFlow) {
                        flowRepository.updateFlow(flowId) { cur ->
                            cur.copy(
                                protocol = ProtocolType.HTTPS,
                                sni = tlsHello.sni,
                                host = tlsHello.sni ?: cur.host,
                                tlsVersion = tlsHello.tlsVersion,
                                alpn = tlsHello.alpnProtocols.firstOrNull()
                            )
                        }
                    }
                    if (tlsMitmEnabled && caManager.isCaReady()) {
                        runTlsMitmPipeline(firstChunk, sniHost, tlsHello.alpnProtocols)
                    } else {
                        runPassthroughPipeline(firstChunk, isTlsOpaque = true)
                    }
                } else {
                    runPassthroughPipeline(firstChunk, isTlsOpaque = false)
                }
            } catch (_: Throwable) {
                closeSession(FlowStatus.ERROR, sendRstToTun = true)
            }
        }
    }

    private fun runPassthroughPipeline(firstChunk: ByteArray, isTlsOpaque: Boolean) {
        val sock = Socket()
        vpnService.protect(sock)
        sock.soTimeout = 45_000
        sock.connect(InetSocketAddress(InetAddress.getByAddress(dstIpBytes), tuple.dstPort), 10_000)
        rawUpstreamSocket = sock

        if (isTlsOpaque && recordFlow) {
            flowRepository.updateFlow(flowId) { cur ->
                cur.copy(
                    inspectionStatus = InspectionStatus.TLS_PASSTHROUGH,
                    inspectionNote = "Encrypted TLS passthrough (local TLS inspection disabled). SNI/ALPN metadata captured."
                )
            }
        }

        val out = sock.getOutputStream()
        val inp = sock.getInputStream()

        recordPayload(Direction.CLIENT_TO_SERVER, firstChunk, recordChunks = !isTlsOpaque)
        out.write(firstChunk)
        out.flush()

        val writerJob = scope.launch(Dispatchers.IO) {
            try {
                while (!closed.get()) {
                    val next = outboundQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
                    recordPayload(Direction.CLIENT_TO_SERVER, next, recordChunks = !isTlsOpaque)
                    out.write(next)
                    out.flush()
                }
            } catch (_: Throwable) {
            }
        }

        pumpInputToTun(inp, recordChunks = !isTlsOpaque)
        writerJob.cancel()
        closeSession(FlowStatus.CLOSED, sendRstToTun = false)
    }

    private fun runTlsMitmPipeline(
        firstClientHello: ByteArray,
        sniHost: String,
        alpnProtocols: List<String>
    ) {
        // Connect loopback bridge so JSSE SSLSocket can speak TLS cleanly over our TUN TCP stream
        val loopbackServer = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val bridgeClient = Socket()
        val acceptFuture = scope.launch(Dispatchers.IO) {
            val accepted = loopbackServer.accept()
            runCatching { loopbackServer.close() }
            try {
                val sslCtx = caManager.getSslContextForHost(sniHost)
                val mitmSocket = sslCtx.socketFactory.createSocket(
                    accepted,
                    accepted.inetAddress.hostAddress,
                    accepted.port,
                    true
                ) as SSLSocket
                mitmSocket.useClientMode = false
                if (alpnProtocols.isNotEmpty() && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                    val params = mitmSocket.sslParameters
                    params.applicationProtocols = alpnProtocols.toTypedArray()
                    mitmSocket.sslParameters = params
                }
                mitmServerSideSocket = mitmSocket

                // Connect protected upstream TLS socket
                val rawUp = Socket()
                vpnService.protect(rawUp)
                rawUp.connect(InetSocketAddress(InetAddress.getByAddress(dstIpBytes), tuple.dstPort), 10_000)
                rawUpstreamSocket = rawUp

                val upFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val upSsl = upFactory.createSocket(rawUp, sniHost, tuple.dstPort, true) as SSLSocket
                upSsl.useClientMode = true
                val upParams = upSsl.sslParameters
                if (!sniHost.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))) {
                    upParams.serverNames = listOf(SNIHostName(sniHost))
                }
                if (alpnProtocols.isNotEmpty() && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                    upParams.applicationProtocols = alpnProtocols.toTypedArray()
                }
                upSsl.sslParameters = upParams
                upstreamSslSocket = upSsl

                try {
                    mitmSocket.startHandshake()
                } catch (e: SSLHandshakeException) {
                    flowRepository.updateFlow(flowId) { cur ->
                        cur.copy(
                            inspectionStatus = InspectionStatus.TLS_PINNED_OR_UNTRUSTED,
                            inspectionNote = "Client rejected local inspection CA (certificate pinning or user CA not trusted by app): ${e.message ?: "handshake failed"}",
                            flowStatus = FlowStatus.ERROR
                        )
                    }
                    closeSession(FlowStatus.ERROR, sendRstToTun = true)
                    return@launch
                }

                upSsl.startHandshake()

                val negotiatedAlpn = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                    runCatching { upSsl.applicationProtocol }.getOrNull()?.takeIf { it.isNotBlank() }
                } else null

                flowRepository.updateFlow(flowId) { cur ->
                    cur.copy(
                        inspectionStatus = InspectionStatus.TLS_DECRYPTED,
                        alpn = negotiatedAlpn ?: cur.alpn,
                        tlsVersion = upSsl.session.protocol ?: cur.tlsVersion,
                        inspectionNote = "Local TLS inspection active ($sniHost)"
                    )
                }

                // Bidirectional plaintext relay
                val c2sJob = scope.launch(Dispatchers.IO) {
                    val buf = ByteArray(16384)
                    try {
                        val cIn = mitmSocket.inputStream
                        val uOut = upSsl.outputStream
                        while (!closed.get()) {
                            val n = cIn.read(buf)
                            if (n <= 0) break
                            val slice = buf.copyOf(n)
                            recordPayload(Direction.CLIENT_TO_SERVER, slice, recordChunks = true)
                            uOut.write(slice)
                            uOut.flush()
                        }
                    } catch (_: Throwable) {
                    } finally {
                        closeSession(FlowStatus.CLOSED, sendRstToTun = false)
                    }
                }

                val s2cBuf = ByteArray(16384)
                try {
                    val uIn = upSsl.inputStream
                    val cOut = mitmSocket.outputStream
                    while (!closed.get()) {
                        val n = uIn.read(s2cBuf)
                        if (n <= 0) break
                        val slice = s2cBuf.copyOf(n)
                        recordPayload(Direction.SERVER_TO_CLIENT, slice, recordChunks = true)
                        cOut.write(slice)
                        cOut.flush()
                    }
                } catch (_: Throwable) {
                } finally {
                    c2sJob.cancel()
                    closeSession(FlowStatus.CLOSED, sendRstToTun = false)
                }
            } catch (t: Throwable) {
                flowRepository.updateFlow(flowId) { cur ->
                    if (cur.inspectionStatus == InspectionStatus.TLS_PINNED_OR_UNTRUSTED) cur
                    else cur.copy(
                        inspectionStatus = InspectionStatus.TLS_PINNED_OR_UNTRUSTED,
                        inspectionNote = "TLS inspection failed: ${t.message ?: t.javaClass.simpleName}",
                        flowStatus = FlowStatus.ERROR
                    )
                }
                closeSession(FlowStatus.ERROR, sendRstToTun = true)
            }
        }

        bridgeClient.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), loopbackServer.localPort), 3000)
        clientSideBridgeSocket = bridgeClient
        val bridgeOut = bridgeClient.getOutputStream()
        val bridgeIn = bridgeClient.getInputStream()

        // Feed ClientHello + subsequent TUN chunks into bridgeClient -> mitmSocket
        bridgeOut.write(firstClientHello)
        bridgeOut.flush()

        val tunToBridgeJob = scope.launch(Dispatchers.IO) {
            try {
                while (!closed.get()) {
                    val next = outboundQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
                    bridgeOut.write(next)
                    bridgeOut.flush()
                }
            } catch (_: Throwable) {
            }
        }

        // Pump TLS ciphertext generated by mitmSocket back to TUN client
        pumpInputToTun(bridgeIn, recordChunks = false)
        tunToBridgeJob.cancel()
        acceptFuture.cancel()
    }

    private fun pumpInputToTun(inp: InputStream, recordChunks: Boolean) {
        val buf = ByteArray(16384)
        try {
            while (!closed.get()) {
                val read = inp.read(buf)
                if (read <= 0) break
                val data = buf.copyOf(read)
                if (recordChunks) {
                    recordPayload(Direction.SERVER_TO_CLIENT, data, recordChunks = true)
                }
                var offset = 0
                while (offset < data.size && !closed.get()) {
                    val segLen = minOf(1360, data.size - offset)
                    val slice = data.copyOfRange(offset, offset + segLen)
                    val pkt = synchronized(seqLock) {
                        val p = PacketCodec.buildTcpIp4Packet(
                            srcIp = dstIpBytes,
                            srcPort = tuple.dstPort,
                            dstIp = srcIpBytes,
                            dstPort = tuple.srcPort,
                            seqNum = serverSeq,
                            ackNum = clientNextExpectedSeq,
                            flags = TcpHeader.FLAG_PSH or TcpHeader.FLAG_ACK,
                            payload = slice
                        )
                        serverSeq = (serverSeq + segLen.toLong()) and 0xFFFFFFFFL
                        p
                    }
                    val now = System.currentTimeMillis()
                    flowRepository.addRawPacket(pkt, now * 1000L)
                    writeToTun(pkt)
                    flowRepository.updateFlow(flowId) { cur ->
                        cur.copy(
                            updatedAtMs = now,
                            durationMs = now - cur.startedAtMs,
                            bytesReceived = cur.bytesReceived + segLen,
                            packetsReceived = cur.packetsReceived + 1
                        )
                    }
                    offset += segLen
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun recordPayload(direction: Direction, bytes: ByteArray, recordChunks: Boolean) {
        if (!recordFlow) return
        val now = System.currentTimeMillis()
        flowRepository.updateFlow(flowId) { cur ->
            val newSent = if (direction == Direction.CLIENT_TO_SERVER) cur.bytesSent + bytes.size else cur.bytesSent
            val updatedChunks = if (recordChunks && cur.chunks.size < 256) {
                cur.chunks + PayloadChunk(now, direction, bytes)
            } else cur.chunks

            val next = cur.copy(
                updatedAtMs = now,
                durationMs = now - cur.startedAtMs,
                bytesSent = newSent,
                chunks = updatedChunks
            )
            if (recordChunks) ProtocolAnalyzer.analyzeFlow(next) else next
        }
    }

    fun closeSession(status: FlowStatus, sendRstToTun: Boolean) {
        if (!closed.compareAndSet(false, true)) return
        if (sendRstToTun) {
            runCatching {
                val rst = synchronized(seqLock) {
                    PacketCodec.buildTcpIp4Packet(
                        srcIp = dstIpBytes,
                        srcPort = tuple.dstPort,
                        dstIp = srcIpBytes,
                        dstPort = tuple.srcPort,
                        seqNum = serverSeq,
                        ackNum = clientNextExpectedSeq,
                        flags = TcpHeader.FLAG_RST or TcpHeader.FLAG_ACK
                    )
                }
                writeToTun(rst)
            }
        }
        runCatching { mitmServerSideSocket?.close() }
        runCatching { upstreamSslSocket?.close() }
        runCatching { rawUpstreamSocket?.close() }
        runCatching { clientSideBridgeSocket?.close() }
        if (recordFlow) {
            flowRepository.updateFlow(flowId) { cur ->
                if (cur.flowStatus == FlowStatus.ERROR) cur else cur.copy(flowStatus = status)
            }
        }
        onClosed(tuple)
    }
}
