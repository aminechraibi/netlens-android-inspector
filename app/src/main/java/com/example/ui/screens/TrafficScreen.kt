package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.FlowFilter
import com.example.model.FlowStatus
import com.example.model.ProtocolType
import com.example.ui.components.AppIconAvatar
import com.example.ui.components.InspectionBadge
import com.example.ui.components.ProtocolPill
import com.example.ui.components.formatBytes
import com.example.ui.components.formatTime
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.LocalIsDarkTheme

@Composable
fun TrafficScreen(
    flows: List<CapturedFlow>,
    stats: CaptureStats,
    filter: FlowFilter,
    selectedPackagesCount: Int,
    captureNoAppTraffic: Boolean,
    vpnRunning: Boolean,
    vpnError: String?,
    webServerRunning: Boolean,
    webServerUrl: String?,
    selectedFlowId: Long?,
    onToggleVpn: () -> Unit,
    onClearCaptures: () -> Unit,
    onQueryChange: (String) -> Unit,
    onToggleProtocol: (ProtocolType) -> Unit,
    onSelectStatusBucket: (String) -> Unit,
    onToggleDecryptedOnly: () -> Unit,
    onClearFilters: () -> Unit,
    onSelectFlow: (Long) -> Unit,
    onOpenApps: () -> Unit,
    onOpenSettings: () -> Unit,
    activeAppLabel: String? = null,
    onClearAppFilter: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    var showAdvancedFilters by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        CaptureControlHeader(
            vpnRunning = vpnRunning,
            vpnError = vpnError,
            stats = stats,
            selectedPackagesCount = selectedPackagesCount,
            captureNoAppTraffic = captureNoAppTraffic,
            webServerRunning = webServerRunning,
            webServerUrl = webServerUrl,
            onToggleVpn = onToggleVpn,
            onClearCaptures = onClearCaptures,
            onOpenApps = onOpenApps,
            onOpenSettings = onOpenSettings
        )

        // Search + Filter Toggle Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = filter.query,
                onValueChange = onQueryChange,
                modifier = Modifier
                    .weight(1f)
                    .testTag("search_traffic_input"),
                placeholder = {
                    Text(
                        text = "Filter host, path, app, MQTT, DNS...",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                leadingIcon = {
                    Icon(Icons.Default.Search, contentDescription = "Search traffic")
                },
                trailingIcon = {
                    if (filter.query.isNotEmpty()) {
                        IconButton(onClick = { onQueryChange("") }) {
                            Icon(Icons.Default.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = MaterialTheme.colorScheme.primary,
                    unfocusedBorderColor = MaterialTheme.colorScheme.outline
                )
            )
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (showAdvancedFilters || filter.protocols.isNotEmpty() || filter.statusBucket != null || filter.onlyDecrypted) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surface
                },
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .border(
                        1.dp,
                        MaterialTheme.colorScheme.outline,
                        RoundedCornerShape(12.dp)
                    )
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { showAdvancedFilters = !showAdvancedFilters }
                    .testTag("toggle_filters_button")
            ) {
                Box(
                    modifier = Modifier.padding(12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Default.FilterList,
                        contentDescription = "Toggle protocol and status filters",
                        tint = if (showAdvancedFilters) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        // Quick Protocol & Status Filter Chips
        AnimatedVisibility(visible = showAdvancedFilters || filter.protocols.isNotEmpty() || filter.statusBucket != null || filter.onlyDecrypted) {
            Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ProtocolType.entries.filter { it != ProtocolType.UNKNOWN }.forEach { proto ->
                        val selected = proto in filter.protocols
                        FilterChip(
                            selected = selected,
                            onClick = { onToggleProtocol(proto) },
                            label = { Text(proto.label, fontSize = 11.5.sp) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedLabelColor = MaterialTheme.colorScheme.primary
                            ),
                            modifier = Modifier.testTag("filter_proto_${proto.name}")
                        )
                    }
                }
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("2xx", "3xx", "4xx", "5xx", "OPAQUE", "ERRORS").forEach { bucket ->
                        val selected = filter.statusBucket == bucket
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectStatusBucket(bucket) },
                            label = {
                                Text(
                                    text = when (bucket) {
                                        "OPAQUE" -> "Encrypted / Unsupported"
                                        "ERRORS" -> "Errors / RST"
                                        else -> bucket
                                    },
                                    fontSize = 11.5.sp
                                )
                            },
                            modifier = Modifier.testTag("filter_status_$bucket")
                        )
                    }
                    FilterChip(
                        selected = filter.onlyDecrypted,
                        onClick = onToggleDecryptedOnly,
                        label = { Text("Readable Only", fontSize = 11.5.sp) },
                        leadingIcon = {
                            Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(14.dp))
                        }
                    )
                    if (filter.protocols.isNotEmpty() || filter.statusBucket != null || filter.onlyDecrypted || filter.packageName != null) {
                        FilterChip(
                            selected = false,
                            onClick = onClearFilters,
                            label = { Text("Reset", fontSize = 11.5.sp, color = MaterialTheme.colorScheme.error) }
                        )
                    }
                }
            }
        }

        if (filter.packageName != null) {
            val resolvedLabel = activeAppLabel ?: if (filter.packageName.isEmpty()) "System / No-App" else filter.packageName
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 2.dp)
                    .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                    .testTag("active_app_filter_banner")
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        AppIconAvatar(
                            packageName = filter.packageName,
                            appName = resolvedLabel,
                            size = 24.dp
                        )
                        Text(
                            text = "App: $resolvedLabel • ${flows.size} ${if (flows.size == 1) "request" else "requests"}",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = onClearAppFilter,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("clear_app_filter_button")
                    ) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = "Clear app filter",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }

        if (flows.isEmpty()) {
            EmptyTrafficState(
                vpnRunning = vpnRunning,
                hasFilters = filter.query.isNotEmpty() ||
                    filter.protocols.isNotEmpty() ||
                    filter.statusBucket != null ||
                    filter.packageName != null ||
                    filter.onlyDecrypted,
                selectedPackagesCount = selectedPackagesCount,
                captureNoAppTraffic = captureNoAppTraffic,
                onToggleVpn = onToggleVpn,
                onClearFilters = onClearFilters,
                onOpenApps = onOpenApps,
                onOpenSettings = onOpenSettings,
                modifier = Modifier.weight(1f)
            )
        } else {
            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .testTag("traffic_flow_list"),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(flows, key = { it.id }) { flow ->
                    FlowListCard(
                        flow = flow,
                        isSelected = flow.id == selectedFlowId,
                        onClick = { onSelectFlow(flow.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun CaptureControlHeader(
    vpnRunning: Boolean,
    vpnError: String?,
    stats: CaptureStats,
    selectedPackagesCount: Int,
    captureNoAppTraffic: Boolean,
    webServerRunning: Boolean,
    webServerUrl: String?,
    onToggleVpn: () -> Unit,
    onClearCaptures: () -> Unit,
    onOpenApps: () -> Unit,
    onOpenSettings: () -> Unit
) {
    val isDark = LocalIsDarkTheme.current
    val headerBrush = if (isDark) {
        Brush.horizontalGradient(listOf(Color(0xFF101C33), Color(0xFF0D1729)))
    } else {
        Brush.horizontalGradient(listOf(Color(0xFFFFFFFF), Color(0xFFF0F6FD)))
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 1.dp
    ) {
        Column(
            modifier = Modifier
                .background(headerBrush)
                .padding(horizontal = 16.dp, vertical = 14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(
                                    if (vpnRunning) MaterialTheme.colorScheme.secondary
                                    else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                                )
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (vpnRunning) "NetLens Live Capture" else "NetLens Inspector",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${stats.totalFlows} flows • ${formatBytes(stats.totalBytesSent + stats.totalBytesReceived)} total",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = onClearCaptures,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("clear_captures_button")
                    ) {
                        Icon(
                            Icons.Default.CleaningServices,
                            contentDescription = "Clear captured flows",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Button(
                        onClick = onToggleVpn,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (vpnRunning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                            contentColor = if (vpnRunning) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
                        ),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("vpn_toggle_button")
                    ) {
                        Icon(
                            imageVector = if (vpnRunning) Icons.Default.Stop else Icons.Default.PlayArrow,
                            contentDescription = if (vpnRunning) "Stop capture" else "Start capture",
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (vpnRunning) "Stop" else "Capture",
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val scopeLabel = buildString {
                    append("Apps: $selectedPackagesCount enabled")
                    if (captureNoAppTraffic) append(" + No-App")
                }
                val scopeColor = if (selectedPackagesCount == 0 && !captureNoAppTraffic) {
                    MaterialTheme.colorScheme.tertiary
                } else {
                    MaterialTheme.colorScheme.primary
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = scopeColor.copy(alpha = 0.12f),
                    modifier = Modifier
                        .border(1.dp, scopeColor.copy(alpha = 0.35f), RoundedCornerShape(8.dp))
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { onOpenApps() }
                        .testTag("capture_scope_chip")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Default.Apps,
                            contentDescription = "Configure app capture switches",
                            tint = scopeColor,
                            modifier = Modifier.size(15.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = scopeLabel,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.5.sp,
                            color = scopeColor
                        )
                    }
                }
            }

            if (webServerRunning && !webServerUrl.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.secondary.copy(alpha = 0.12f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenSettings() }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Default.Language,
                            contentDescription = "Web dashboard active",
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "LAN Dashboard: $webServerUrl",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.secondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            if (!vpnError.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = vpnError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
private fun FlowListCard(
    flow: CapturedFlow,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    val borderColor = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(if (isSelected) 1.5.dp else 1.dp, borderColor, RoundedCornerShape(14.dp))
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .testTag("flow_card_${flow.id}"),
        colors = CardDefaults.cardColors(
            containerColor = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.28f)
            else MaterialTheme.colorScheme.surface
        )
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    ProtocolPill(protocol = flow.protocol)
                    AppIconAvatar(
                        packageName = flow.packageName,
                        appName = flow.appName,
                        size = 20.dp
                    )
                    Text(
                        text = flow.appName,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Text(
                    text = formatTime(flow.startedAtMs),
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 10.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = "${flow.displayHost}:${flow.destPort}",
                fontFamily = JetBrainsMonoFontFamily,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.5.sp,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(modifier = Modifier.height(3.dp))

            Text(
                text = flow.primarySummary,
                style = MaterialTheme.typography.bodyMedium,
                color = when {
                    flow.flowStatus == FlowStatus.ERROR || flow.flowStatus == FlowStatus.RESET -> MaterialTheme.colorScheme.error
                    (flow.primaryStatusCode ?: 0) >= 400 -> MaterialTheme.colorScheme.tertiary
                    else -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.88f)
                },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                InspectionBadge(status = flow.inspectionStatus)
                Text(
                    text = "↑ ${formatBytes(flow.bytesSent)}  ↓ ${formatBytes(flow.bytesReceived)}  •  ${flow.durationMs}ms",
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun EmptyTrafficState(
    vpnRunning: Boolean,
    hasFilters: Boolean,
    selectedPackagesCount: Int,
    captureNoAppTraffic: Boolean,
    onToggleVpn: () -> Unit,
    onClearFilters: () -> Unit,
    onOpenApps: () -> Unit,
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = painterResource(id = R.drawable.img_inspector_hero),
            contentDescription = "Network packet inspection wave illustration",
            contentScale = ContentScale.Crop,
            modifier = Modifier
                .fillMaxWidth()
                .height(132.dp)
                .clip(RoundedCornerShape(16.dp))
                .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(16.dp))
        )
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = when {
                hasFilters -> "No Flows Match Your Filter"
                vpnRunning -> "Listening on Local VPN Tunnel..."
                else -> "Ready for Local Packet Inspection"
            },
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onBackground
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = when {
                hasFilters -> "Try clearing protocol or search filters to view captured device traffic."
                vpnRunning -> "Open an enabled app to inspect HTTP/1.1, HTTP/2, HTTPS, WS/WSS, DNS, MQTT, TCP, and UDP in real time."
                selectedPackagesCount == 0 && !captureNoAppTraffic -> "Enable one or more apps (or No-App system traffic) in the Apps tab, then tap Capture."
                else -> "Start local VpnService capture without root. Install the NetLens Root CA in Settings for local HTTPS & WSS inspection."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(18.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            if (hasFilters) {
                Button(onClick = onClearFilters) {
                    Text("Clear Filters")
                }
            } else if (!vpnRunning && selectedPackagesCount == 0 && !captureNoAppTraffic) {
                Button(
                    onClick = onOpenApps,
                    modifier = Modifier.testTag("empty_select_apps_button")
                ) {
                    Icon(Icons.Default.Apps, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Select Apps")
                }
                OutlinedButton(onClick = onOpenSettings) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("CA Setup")
                }
            } else if (!vpnRunning) {
                Button(
                    onClick = onToggleVpn,
                    modifier = Modifier.testTag("empty_start_capture_button")
                ) {
                    Icon(Icons.Default.PlayArrow, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Start Capture")
                }
                OutlinedButton(onClick = onOpenSettings) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("CA Setup")
                }
            } else {
                OutlinedButton(onClick = onOpenSettings) {
                    Icon(Icons.Default.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("CA Setup")
                }
            }
        }
    }
}
