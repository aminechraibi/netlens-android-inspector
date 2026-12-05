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
import com.example.protocol.DnsParser
import com.example.protocol.PacketCodec
import com.example.protocol.ProtocolAnalyzer
import com.example.protocol.UdpHeader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.ConcurrentHashMap

data class FourTuple(
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int
)

class UdpNatManager(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val flowRepository: FlowRepository,
    private val appInventoryProvider: AppInventoryProvider,
    private val shouldRecordFlow: (String, Int) -> Boolean = { _, _ -> true },
    private val writeToTun: (ByteArray) -> Unit
) {

    private data class UdpSession(
        val flowId: Long,
        val recordFlow: Boolean,
        val tuple: FourTuple,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val channel: DatagramChannel,
        val readerJob: Job,
        @Volatile var lastActiveMs: Long
    )

    private val sessions = ConcurrentHashMap<FourTuple, UdpSession>()

    fun handleOutboundPacket(
        rawIpPacket: ByteArray,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcIp: String,
        dstIp: String,
        udp: UdpHeader,
        payloadOffset: Int,
        payloadLength: Int
    ) {
        val tuple = FourTuple(srcIp, udp.srcPort, dstIp, udp.dstPort)
        val payload = if (payloadLength > 0 && payloadOffset + payloadLength <= rawIpPacket.size) {
            rawIpPacket.copyOfRange(payloadOffset, payloadOffset + payloadLength)
        } else {
            ByteArray(0)
        }

        val now = System.currentTimeMillis()
        val session = sessions.getOrPut(tuple) {
            createSession(tuple, srcIpBytes, dstIpBytes, now)
        }
        session.lastActiveMs = now

        val dnsInfo = if (udp.dstPort == 53 || udp.srcPort == 53) DnsParser.parse(payload) else null
        val hostGuess = dnsInfo?.questions?.firstOrNull()?.name
            ?: flowRepository.lookupDomainForIp(dstIp)
            ?: ""

        if (session.recordFlow) {
            flowRepository.updateFlow(session.flowId) { cur ->
                val updatedChunks = if (cur.chunks.size < 128 && payload.isNotEmpty()) {
                    cur.chunks + PayloadChunk(now, Direction.CLIENT_TO_SERVER, payload)
                } else cur.chunks
                val next = cur.copy(
                    updatedAtMs = now,
                    durationMs = now - cur.startedAtMs,
                    host = cur.host.ifBlank { hostGuess },
                    bytesSent = cur.bytesSent + payload.size,
                    packetsSent = cur.packetsSent + 1,
                    dnsInfo = dnsInfo ?: cur.dnsInfo,
                    chunks = updatedChunks
                )
                ProtocolAnalyzer.analyzeFlow(next)
            }
        }

        scope.launch(Dispatchers.IO) {
            runCatching {
                val buf = ByteBuffer.wrap(payload)
                session.channel.send(buf, InetSocketAddress(InetAddress.getByAddress(dstIpBytes), udp.dstPort))
            }.onFailure {
                if (session.recordFlow) {
                    flowRepository.updateFlow(session.flowId) { it.copy(flowStatus = FlowStatus.ERROR) }
                }
            }
        }
    }

    private fun createSession(
        tuple: FourTuple,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        now: Long
    ): UdpSession {
        val channel = DatagramChannel.open()
        channel.configureBlocking(true)
        vpnService.protect(channel.socket())

        val appInfo = appInventoryProvider.resolveAppForConnection(
            OsConstants.IPPROTO_UDP,
            tuple.srcIp,
            tuple.srcPort,
            tuple.dstIp,
            tuple.dstPort
        )
        val recordFlow = shouldRecordFlow(appInfo.packageName, appInfo.uid)
        val flowId = flowRepository.allocateFlowId()
        if (recordFlow) {
            val initialHost = flowRepository.lookupDomainForIp(tuple.dstIp) ?: ""
            val initialFlow = CapturedFlow(
                id = flowId,
                startedAtMs = now,
                updatedAtMs = now,
                protocol = if (tuple.dstPort == 53) ProtocolType.DNS else ProtocolType.UDP,
                transport = "UDP",
                inspectionStatus = InspectionStatus.CLEARTEXT,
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
            flowRepository.upsertFlow(initialFlow)
        }

        val readerJob = scope.launch(Dispatchers.IO) {
            val rxBuf = ByteBuffer.allocate(65535)
            try {
                while (isActive && channel.isOpen) {
                    rxBuf.clear()
                    channel.receive(rxBuf) ?: break
                    rxBuf.flip()
                    val payload = ByteArray(rxBuf.remaining())
                    rxBuf.get(payload)
                    val rxNow = System.currentTimeMillis()
                    val replyPkt = PacketCodec.buildUdpIp4Packet(
                        srcIp = dstIpBytes,
                        srcPort = tuple.dstPort,
                        dstIp = srcIpBytes,
                        dstPort = tuple.srcPort,
                        payload = payload
                    )
                    if (recordFlow) {
                        flowRepository.addRawPacket(replyPkt, rxNow * 1000L)
                    }
                    writeToTun(replyPkt)

                    val dnsResp = if (tuple.dstPort == 53 || tuple.srcPort == 53) DnsParser.parse(payload) else null
                    if (dnsResp != null) {
                        val qName = dnsResp.questions.firstOrNull()?.name ?: ""
                        dnsResp.answers.forEach { ans ->
                            if (ans.type == "A" || ans.type == "AAAA") {
                                flowRepository.registerDnsMapping(ans.data, qName.ifBlank { ans.name })
                            }
                        }
                    }

                    if (recordFlow) {
                        flowRepository.updateFlow(flowId) { cur ->
                            val updatedChunks = if (cur.chunks.size < 128 && payload.isNotEmpty()) {
                                cur.chunks + PayloadChunk(rxNow, Direction.SERVER_TO_CLIENT, payload)
                            } else cur.chunks
                            val next = cur.copy(
                                updatedAtMs = rxNow,
                                durationMs = rxNow - cur.startedAtMs,
                                bytesReceived = cur.bytesReceived + payload.size,
                                packetsReceived = cur.packetsReceived + 1,
                                dnsInfo = dnsResp ?: cur.dnsInfo,
                                chunks = updatedChunks
                            )
                            ProtocolAnalyzer.analyzeFlow(next)
                        }
                    }
                }
            } catch (_: Throwable) {
                // Socket closed on teardown
            } finally {
                sessions.remove(tuple)
                runCatching { channel.close() }
                if (recordFlow) {
                    flowRepository.updateFlow(flowId) { it.copy(flowStatus = FlowStatus.CLOSED) }
                }
            }
        }

        return UdpSession(
            flowId = flowId,
            recordFlow = recordFlow,
            tuple = tuple,
            srcIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            channel = channel,
            readerJob = readerJob,
            lastActiveMs = now
        )
    }

    fun pruneIdle(timeoutMs: Long = 45_000L) {
        val cutoff = System.currentTimeMillis() - timeoutMs
        val iterator = sessions.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (entry.value.lastActiveMs < cutoff) {
                entry.value.readerJob.cancel()
                runCatching { entry.value.channel.close() }
                iterator.remove()
            }
        }
    }

    fun closeAll() {
        sessions.values.forEach { s ->
            s.readerJob.cancel()
            runCatching { s.channel.close() }
        }
        sessions.clear()
    }
}
