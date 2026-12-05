package com.example.vpn

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.data.AppInventoryProvider
import com.example.data.FlowRepository
import com.example.model.FlowStatus
import com.example.protocol.PacketCodec
import com.example.security.CertificateAuthorityManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class TunPacketRouter(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val scope: CoroutineScope,
    private val flowRepository: FlowRepository,
    private val appInventoryProvider: AppInventoryProvider,
    private val caManager: CertificateAuthorityManager,
    private val tlsMitmEnabled: Boolean,
    private val shouldRecordFlow: (String, Int) -> Boolean = { _, _ -> true }
) {

    private val tunWriteQueue = LinkedBlockingQueue<ByteArray>(2048)
    private val tcpSessions = ConcurrentHashMap<FourTuple, TcpNatSession>()
    private val udpManager = UdpNatManager(
        vpnService = vpnService,
        scope = scope,
        flowRepository = flowRepository,
        appInventoryProvider = appInventoryProvider,
        shouldRecordFlow = shouldRecordFlow,
        writeToTun = { pkt -> tunWriteQueue.offer(pkt) }
    )

    private var readJob: Job? = null
    private var writeJob: Job? = null
    private var pruneJob: Job? = null

    fun start() {
        val fd = tunFd.fileDescriptor
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)

        writeJob = scope.launch(Dispatchers.IO) {
            try {
                while (isActive) {
                    val pkt = tunWriteQueue.poll(100, TimeUnit.MILLISECONDS) ?: continue
                    output.write(pkt)
                }
            } catch (_: Throwable) {
            }
        }

        readJob = scope.launch(Dispatchers.IO) {
            val buffer = ByteArray(32767)
            try {
                while (isActive) {
                    val len = input.read(buffer)
                    if (len <= 0) {
                        if (len < 0) break
                        continue
                    }
                    val rawPacket = buffer.copyOf(len)
                    val ip4 = PacketCodec.parseIp4(rawPacket, len) ?: continue
                    flowRepository.addRawPacket(rawPacket, System.currentTimeMillis() * 1000L)

                    when (ip4.protocol) {
                        PacketCodec.PROTO_TCP -> {
                            val tcp = PacketCodec.parseTcp(rawPacket, ip4.payloadOffset, ip4.payloadLength) ?: continue
                            val tuple = FourTuple(ip4.srcIpString, tcp.srcPort, ip4.dstIpString, tcp.dstPort)
                            val session = tcpSessions.getOrPut(tuple) {
                                TcpNatSession(
                                    vpnService = vpnService,
                                    scope = scope,
                                    flowRepository = flowRepository,
                                    appInventoryProvider = appInventoryProvider,
                                    caManager = caManager,
                                    tlsMitmEnabled = tlsMitmEnabled,
                                    shouldRecordFlow = shouldRecordFlow,
                                    tuple = tuple,
                                    srcIpBytes = ip4.srcIp,
                                    dstIpBytes = ip4.dstIp,
                                    writeToTun = { pkt -> tunWriteQueue.offer(pkt) },
                                    onClosed = { t -> tcpSessions.remove(t) }
                                )
                            }
                            session.handleInboundFromTun(
                                rawIpPacket = rawPacket,
                                tcp = tcp,
                                payloadOffset = ip4.payloadOffset + tcp.headerLength,
                                payloadLength = ip4.payloadLength - tcp.headerLength
                            )
                        }
                        PacketCodec.PROTO_UDP -> {
                            val udp = PacketCodec.parseUdp(rawPacket, ip4.payloadOffset, ip4.payloadLength) ?: continue
                            udpManager.handleOutboundPacket(
                                rawIpPacket = rawPacket,
                                srcIpBytes = ip4.srcIp,
                                dstIpBytes = ip4.dstIp,
                                srcIp = ip4.srcIpString,
                                dstIp = ip4.dstIpString,
                                udp = udp,
                                payloadOffset = ip4.payloadOffset + 8,
                                payloadLength = ip4.payloadLength - 8
                            )
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }

        pruneJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(15_000L)
                udpManager.pruneIdle()
                val cutoff = System.currentTimeMillis() - 120_000L
                tcpSessions.values.filter { it.lastActiveMs < cutoff }.forEach {
                    it.closeSession(FlowStatus.CLOSED, sendRstToTun = false)
                }
            }
        }
    }

    fun stop() {
        readJob?.cancel()
        writeJob?.cancel()
        pruneJob?.cancel()
        tcpSessions.values.toList().forEach { it.closeSession(FlowStatus.CLOSED, sendRstToTun = false) }
        tcpSessions.clear()
        udpManager.closeAll()
        tunWriteQueue.clear()
    }
}
