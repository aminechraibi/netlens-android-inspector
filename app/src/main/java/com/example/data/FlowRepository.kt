package com.example.data

import com.example.model.AppStat
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.FlowStatus
import com.example.model.HostStat
import com.example.model.RawPacketRecord
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class FlowRepository {

    private val nextId = AtomicLong(1L)
    private val lock = Any()
    private val flowMap = LinkedHashMap<Long, CapturedFlow>(512, 0.75f, false)
    private val rawPackets = ArrayDeque<RawPacketRecord>(2048)

    private val dnsIpToDomain = ConcurrentHashMap<String, String>()

    private val _flows = MutableStateFlow<List<CapturedFlow>>(emptyList())
    val flows: StateFlow<List<CapturedFlow>> = _flows.asStateFlow()

    private val _stats = MutableStateFlow(CaptureStats())
    val stats: StateFlow<CaptureStats> = _stats.asStateFlow()

    private val _vpnRunning = MutableStateFlow(false)
    val vpnRunning: StateFlow<Boolean> = _vpnRunning.asStateFlow()

    private val _vpnError = MutableStateFlow<String?>(null)
    val vpnError: StateFlow<String?> = _vpnError.asStateFlow()

    private val _webServerRunning = MutableStateFlow(false)
    val webServerRunning: StateFlow<Boolean> = _webServerRunning.asStateFlow()

    private val _webServerUrl = MutableStateFlow<String?>(null)
    val webServerUrl: StateFlow<String?> = _webServerUrl.asStateFlow()

    private val _flowUpdates = MutableSharedFlow<Long>(extraBufferCapacity = 256)
    val flowUpdates: SharedFlow<Long> = _flowUpdates.asSharedFlow()

    fun allocateFlowId(): Long = nextId.getAndIncrement()

    fun setVpnState(running: Boolean, error: String? = null) {
        _vpnRunning.value = running
        _vpnError.value = error
    }

    fun setWebServerState(running: Boolean, url: String? = null) {
        _webServerRunning.value = running
        _webServerUrl.value = url
    }

    fun registerDnsMapping(ip: String, domain: String) {
        if (ip.isNotBlank() && domain.isNotBlank()) {
            dnsIpToDomain[ip] = domain.trimEnd('.')
        }
    }

    fun lookupDomainForIp(ip: String): String? = dnsIpToDomain[ip]

    fun upsertFlow(flow: CapturedFlow) {
        synchronized(lock) {
            flowMap[flow.id] = flow
            while (flowMap.size > MAX_FLOWS) {
                val oldestKey = flowMap.keys.firstOrNull() ?: break
                flowMap.remove(oldestKey)
            }
            publishSnapshotLocked()
        }
        _flowUpdates.tryEmit(flow.id)
    }

    fun updateFlow(flowId: Long, transform: (CapturedFlow) -> CapturedFlow): CapturedFlow? {
        val updated = synchronized(lock) {
            val current = flowMap[flowId] ?: return null
            val next = transform(current)
            flowMap[flowId] = next
            publishSnapshotLocked()
            next
        }
        _flowUpdates.tryEmit(flowId)
        return updated
    }

    fun getFlow(flowId: Long): CapturedFlow? = synchronized(lock) { flowMap[flowId] }

    fun addRawPacket(ipPacket: ByteArray, timestampMicros: Long = System.currentTimeMillis() * 1000L) {
        synchronized(lock) {
            if (rawPackets.size >= MAX_RAW_PACKETS) {
                rawPackets.removeFirst()
            }
            rawPackets.addLast(RawPacketRecord(timestampMicros, ipPacket.copyOf()))
        }
    }

    fun snapshotRawPackets(): List<RawPacketRecord> = synchronized(lock) { rawPackets.toList() }

    fun clear() {
        synchronized(lock) {
            flowMap.clear()
            rawPackets.clear()
            publishSnapshotLocked()
        }
        _flowUpdates.tryEmit(-1L)
    }

    private fun publishSnapshotLocked() {
        val list = flowMap.values.toList().asReversed()
        _flows.value = list
        _stats.value = computeStats(list)
    }

    private fun computeStats(list: List<CapturedFlow>): CaptureStats {
        if (list.isEmpty()) return CaptureStats()
        var active = 0
        var bytesSent = 0L
        var bytesReceived = 0L
        var totalPackets = 0
        var decrypted = 0
        var opaque = 0

        val protoCounts = linkedMapOf<String, Int>()
        val protoBytes = linkedMapOf<String, Long>()
        val statusCounts = linkedMapOf<String, Int>()
        val hostMap = linkedMapOf<String, Pair<Int, Long>>()
        val appMap = linkedMapOf<String, Triple<String, Int, Long>>()

        for (flow in list) {
            if (flow.flowStatus == FlowStatus.ACTIVE) active++
            bytesSent += flow.bytesSent
            bytesReceived += flow.bytesReceived
            totalPackets += flow.packetsSent + flow.packetsReceived
            if (flow.inspectionStatus.isOpaque) opaque++ else decrypted++

            val pKey = flow.protocol.label
            protoCounts[pKey] = (protoCounts[pKey] ?: 0) + 1
            protoBytes[pKey] = (protoBytes[pKey] ?: 0L) + flow.bytesSent + flow.bytesReceived

            val code = flow.primaryStatusCode
            if (code != null) {
                val bucket = "${code / 100}xx"
                statusCounts[bucket] = (statusCounts[bucket] ?: 0) + 1
            }

            val hostKey = flow.displayHost
            val prevHost = hostMap[hostKey]
            val flowTotalBytes = flow.bytesSent + flow.bytesReceived
            hostMap[hostKey] = if (prevHost == null) {
                1 to flowTotalBytes
            } else {
                (prevHost.first + 1) to (prevHost.second + flowTotalBytes)
            }

            val pkgKey = flow.packageName.ifBlank { flow.appName }
            val prevApp = appMap[pkgKey]
            appMap[pkgKey] = if (prevApp == null) {
                Triple(flow.appName, 1, flowTotalBytes)
            } else {
                Triple(prevApp.first, prevApp.second + 1, prevApp.third + flowTotalBytes)
            }
        }

        val topHosts = hostMap.entries
            .sortedByDescending { it.value.second }
            .take(8)
            .map { HostStat(it.key, it.value.first, it.value.second) }

        val topApps = appMap.entries
            .sortedByDescending { it.value.third }
            .take(8)
            .map { AppStat(it.value.first, it.key, it.value.second, it.value.third) }

        return CaptureStats(
            totalFlows = list.size,
            activeFlows = active,
            totalBytesSent = bytesSent,
            totalBytesReceived = bytesReceived,
            totalPackets = totalPackets,
            protocolCounts = protoCounts,
            protocolBytes = protoBytes,
            statusCounts = statusCounts,
            topHosts = topHosts,
            topApps = topApps,
            decryptedCount = decrypted,
            encryptedOrOpaqueCount = opaque
        )
    }

    companion object {
        private const val MAX_FLOWS = 2500
        private const val MAX_RAW_PACKETS = 12000
    }
}
