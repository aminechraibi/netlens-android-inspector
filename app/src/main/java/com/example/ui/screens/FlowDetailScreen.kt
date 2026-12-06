package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.protocol.PacketCodec
import com.example.security.CredentialRedactor
import com.example.ui.components.FormattedPayloadBox
import com.example.ui.components.HexViewerBox
import com.example.ui.components.InspectionBadge
import com.example.ui.components.KeyValueRow
import com.example.ui.components.ProtocolPill
import com.example.ui.components.formatBytes
import com.example.ui.components.formatTime
import com.example.ui.components.inspectionColor
import com.example.ui.theme.JetBrainsMonoFontFamily
import java.io.ByteArrayOutputStream

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FlowDetailScreen(
    flow: CapturedFlow?,
    redactCredentials: Boolean,
    showBackButton: Boolean,
    onBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Overview", "Headers", "Body / JSON", "Hex", "Frames / Dissector")

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        if (showBackButton) {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = flow?.displayHost ?: "Flow Inspector",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (flow != null) {
                            Text(
                                text = "${flow.protocol.label} • ${flow.appName}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("detail_back_button")
                    ) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to traffic list")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface)
            )
        }

        if (flow == null) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = "Select a captured flow to inspect headers, JSON, hex dump, and frames.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(24.dp)
                )
            }
            return
        }

        // Explicit Inspection Status Banner (especially important for opaque/pinned/encrypted traffic)
        val statusColor = inspectionColor(flow.inspectionStatus)
        Surface(
            color = statusColor.copy(alpha = 0.12f),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (flow.inspectionStatus.isOpaque) Icons.Default.Warning else Icons.Default.Lock,
                    contentDescription = flow.inspectionStatus.label,
                    tint = statusColor,
                    modifier = Modifier.width(20.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ProtocolPill(flow.protocol)
                        InspectionBadge(flow.inspectionStatus)
                    }
                    if (flow.inspectionNote.isNotBlank()) {
                        Spacer(modifier = Modifier.height(3.dp))
                        Text(
                            text = flow.inspectionNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }
        }

        ScrollableTabRow(
            selectedTabIndex = selectedTab,
            containerColor = MaterialTheme.colorScheme.surface,
            edgePadding = 12.dp
        ) {
            tabs.forEachIndexed { idx, title ->
                Tab(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    text = { Text(title, fontSize = 13.sp) },
                    modifier = Modifier.testTag("detail_tab_$idx")
                )
            }
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 14.dp)
                .testTag("detail_content_scroll"),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (selectedTab) {
                0 -> OverviewTab(flow)
                1 -> HeadersTab(flow, redactCredentials)
                2 -> BodyJsonTab(flow, redactCredentials)
                3 -> HexTab(flow)
                4 -> DissectorTab(flow, redactCredentials)
            }
        }
    }
}

@Composable
private fun OverviewTab(flow: CapturedFlow) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text("Connection & Metadata", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            Spacer(modifier = Modifier.height(8.dp))
            KeyValueRow("Flow ID", "#${flow.id}")
            KeyValueRow("Application", "${flow.appName} ${if (flow.packageName.isNotBlank()) "(${flow.packageName})" else ""}")
            KeyValueRow("UID", flow.uid.toString())
            KeyValueRow("Source", "${flow.sourceIp}:${flow.sourcePort}")
            KeyValueRow("Destination", "${flow.destIp}:${flow.destPort}")
            KeyValueRow("Host / SNI", flow.displayHost)
            KeyValueRow("Protocol", "${flow.protocol.label} over ${flow.transport}")
            KeyValueRow("Inspection", flow.inspectionStatus.label)
            if (!flow.tlsVersion.isNullOrBlank() || !flow.alpn.isNullOrBlank()) {
                KeyValueRow("TLS / ALPN", "${flow.tlsVersion ?: "-"} / ${flow.alpn ?: "-"}")
            }
            KeyValueRow("Started", formatTime(flow.startedAtMs))
            KeyValueRow("Duration", "${flow.durationMs} ms")
            KeyValueRow("Bytes", "${formatBytes(flow.bytesSent)} sent / ${formatBytes(flow.bytesReceived)} received")
            KeyValueRow("Packets", "${flow.packetsSent} tx / ${flow.packetsReceived} rx")
            if (flow.tcpFlagsSeen.isNotEmpty()) {
                KeyValueRow("TCP Flags", flow.tcpFlagsSeen.joinToString(" "))
            }
        }
    }
}

@Composable
private fun HeadersTab(flow: CapturedFlow, redact: Boolean) {
    if (flow.httpExchanges.isEmpty()) {
        Text(
            text = if (flow.inspectionStatus.isOpaque) {
                "HTTP headers unavailable because payload is ${flow.inspectionStatus.label}."
            } else {
                "No HTTP headers decoded in this flow."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        return
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        flow.httpExchanges.forEachIndexed { idx, ex ->
            val reqHeaders = CredentialRedactor.redactHeaders(ex.requestHeaders, redact)
            val respHeaders = CredentialRedactor.redactHeaders(ex.responseHeaders, redact)
            val safeUrl = CredentialRedactor.redactUrl(ex.url, redact)

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(
                        text = "#${idx + 1} ${ex.method} $safeUrl",
                        fontFamily = JetBrainsMonoFontFamily,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "${ex.httpVersion} • Status: ${ex.statusCode ?: "Pending"} ${ex.statusMessage}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text("Request Headers", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                    reqHeaders.forEach { (k, v) -> KeyValueRow(k, v) }

                    if (respHeaders.isNotEmpty()) {
                        HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                        Text("Response Headers", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.secondary)
                        respHeaders.forEach { (k, v) -> KeyValueRow(k, v) }
                    }
                }
            }
        }
    }
}

@Composable
private fun BodyJsonTab(flow: CapturedFlow, redact: Boolean) {
    if (flow.httpExchanges.isEmpty()) {
        val rawText = remember(flow.chunks) {
            val out = ByteArrayOutputStream()
            flow.chunks.forEach { out.write(it.bytes) }
            val bytes = out.toByteArray()
            if (bytes.isEmpty() || flow.inspectionStatus.isOpaque) "" else String(bytes, Charsets.UTF_8)
        }
        if (rawText.isBlank()) {
            Text(
                text = if (flow.inspectionStatus.isOpaque) {
                    "Body cannot be decoded: ${flow.inspectionStatus.label}. View captured metadata or ciphertext in the Hex tab."
                } else {
                    "No decoded text/JSON body available. Check the Hex or Frames tab."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            FormattedPayloadBox(CredentialRedactor.redactBody(rawText, redact))
        }
        return
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        flow.httpExchanges.forEachIndexed { idx, ex ->
            val reqBody = CredentialRedactor.redactBody(ex.requestBodyText, redact)
            val respBody = CredentialRedactor.redactBody(ex.responseBodyText, redact)
            if (reqBody.isNotBlank()) {
                Text("Request Body #${idx + 1} (${ex.requestBodySize} B)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                FormattedPayloadBox(reqBody)
            }
            if (respBody.isNotBlank()) {
                Text("Response Body #${idx + 1} (${ex.responseBodySize} B)", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.secondary)
                FormattedPayloadBox(respBody)
            }
            if (reqBody.isBlank() && respBody.isBlank()) {
                Text("Exchange #${idx + 1} has empty request & response bodies.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun HexTab(flow: CapturedFlow) {
    var directionFilter by remember { mutableStateOf<Direction?>(null) }
    val hexText = remember(flow.chunks, directionFilter) {
        val out = ByteArrayOutputStream()
        flow.chunks
            .filter { directionFilter == null || it.direction == directionFilter }
            .forEach { out.write(it.bytes) }
        PacketCodec.formatHexDump(out.toByteArray(), maxBytes = 8192)
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = directionFilter == null,
                onClick = { directionFilter = null },
                label = { Text("Combined") }
            )
            FilterChip(
                selected = directionFilter == Direction.CLIENT_TO_SERVER,
                onClick = { directionFilter = Direction.CLIENT_TO_SERVER },
                label = { Text("Client → Server") }
            )
            FilterChip(
                selected = directionFilter == Direction.SERVER_TO_CLIENT,
                onClick = { directionFilter = Direction.SERVER_TO_CLIENT },
                label = { Text("Server → Client") }
            )
        }
        HexViewerBox(hexText)
    }
}

@Composable
private fun DissectorTab(flow: CapturedFlow, redact: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (flow.webSocketFrames.isNotEmpty()) {
            Text("WebSocket Frames (${flow.webSocketFrames.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            flow.webSocketFrames.forEach { frame ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(10.dp))
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${if (frame.direction == Direction.CLIENT_TO_SERVER) "↑ SEND" else "↓ RECV"} • ${frame.opcodeName}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp,
                                color = if (frame.direction == Direction.CLIENT_TO_SERVER) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                            )
                            Text(
                                text = "${frame.payloadLength} B • FIN=${frame.fin}",
                                fontFamily = JetBrainsMonoFontFamily,
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        FormattedPayloadBox(CredentialRedactor.redactBody(frame.payloadText, redact))
                    }
                }
            }
        }

        flow.dnsInfo?.let { dns ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text("DNS Dissector", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                    KeyValueRow("Transaction ID", "0x%04X".format(dns.transactionId))
                    KeyValueRow("Type / Opcode", "${if (dns.isResponse) "Response" else "Query"} (${dns.opcode})")
                    KeyValueRow("RCODE", dns.rcode)
                    dns.questions.forEachIndexed { i, q ->
                        KeyValueRow("Question #${i + 1}", "${q.type} ${q.name}")
                    }
                    dns.answers.forEachIndexed { i, a ->
                        KeyValueRow("Answer #${i + 1}", "${a.type} ${a.name} → ${a.data} (TTL ${a.ttl}s)")
                    }
                }
            }
        }

        if (flow.mqttPackets.isNotEmpty()) {
            Text("MQTT Packets (${flow.mqttPackets.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            flow.mqttPackets.forEach { pkt ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(10.dp))
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            text = "${if (pkt.direction == Direction.CLIENT_TO_SERVER) "↑" else "↓"} ${pkt.packetType}${pkt.topic?.let { " • $it" } ?: ""}",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.5.sp,
                            color = MaterialTheme.colorScheme.secondary
                        )
                        if (pkt.qos != null) {
                            Text("QoS ${pkt.qos} • Retain=${pkt.retain}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (pkt.payloadPreview.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            FormattedPayloadBox(CredentialRedactor.redactBody(pkt.payloadPreview, redact))
                        }
                    }
                }
            }
        }

        if (flow.webSocketFrames.isEmpty() && flow.dnsInfo == null && flow.mqttPackets.isEmpty()) {
            Text(
                text = "No WebSocket frames, DNS records, or MQTT packets in this flow.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
