package com.example.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.model.CaptureStats
import com.example.ui.ExportFormat
import com.example.ui.components.formatBytes
import com.example.ui.theme.AmberAccent
import com.example.ui.theme.AmberTertiaryLight
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.CyanPrimaryLight
import com.example.ui.theme.EmeraldAccent
import com.example.ui.theme.EmeraldSecondaryLight
import com.example.ui.theme.IndigoAccent
import com.example.ui.theme.IndigoPrimaryLight
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.RoseAccent
import com.example.ui.theme.RoseErrorLight

@Composable
private fun chartColors(): List<Color> {
    val dark = LocalIsDarkTheme.current
    return if (dark) {
        listOf(
            CyanAccent,
            EmeraldAccent,
            AmberAccent,
            IndigoAccent,
            RoseAccent,
            Color(0xFF4DD0E1),
            Color(0xFFBA68C8)
        )
    } else {
        listOf(
            CyanPrimaryLight,
            EmeraldSecondaryLight,
            AmberTertiaryLight,
            IndigoPrimaryLight,
            RoseErrorLight,
            Color(0xFF0E7490),
            Color(0xFF7B1FA2)
        )
    }
}

@Composable
fun StatsScreen(
    stats: CaptureStats,
    hasSavedExport: Boolean,
    savedExportLabel: String?,
    onExport: (ExportFormat) -> Unit,
    onOpenSavedExport: () -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = chartColors()
    val trackColor = MaterialTheme.colorScheme.surfaceVariant
    val indigoColor = if (LocalIsDarkTheme.current) IndigoAccent else IndigoPrimaryLight

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .testTag("stats_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text(
                text = "Traffic Analytics & Export",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
        }

        // KPI Row
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                KpiCard("Flows", stats.totalFlows.toString(), MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                KpiCard("Sent", formatBytes(stats.totalBytesSent), indigoColor, Modifier.weight(1f))
                KpiCard("Received", formatBytes(stats.totalBytesReceived), MaterialTheme.colorScheme.secondary, Modifier.weight(1f))
            }
        }

        // Export Hub
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                    .testTag("stats_export_card")
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text("Export Capture Logs", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Save captured traffic for Wireshark, browser DevTools, or automated reports.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ExportFormat.entries.forEach { fmt ->
                            OutlinedButton(
                                onClick = { onExport(fmt) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.primary),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("export_${fmt.name.lowercase()}_button")
                            ) {
                                Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(fmt.name, fontFamily = JetBrainsMonoFontFamily, fontSize = 12.sp, maxLines = 1, softWrap = false)
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onOpenSavedExport,
                        enabled = hasSavedExport,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("open_saved_export_button")
                    ) {
                        Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (hasSavedExport && !savedExportLabel.isNullOrBlank()) {
                                "Open Saved ($savedExportLabel)"
                            } else {
                                "Open Saved"
                            }
                        )
                    }
                }
            }
        }

        // Protocol Distribution Chart
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text("Protocol Distribution", style = MaterialTheme.typography.titleMedium)
                    Spacer(modifier = Modifier.height(10.dp))
                    if (stats.protocolCounts.isEmpty()) {
                        Text(
                            text = "No protocol metrics captured yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        val entries = stats.protocolCounts.entries.toList()
                        val maxCount = entries.maxOfOrNull { it.value }?.coerceAtLeast(1) ?: 1

                        Canvas(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height((entries.size * 28).coerceAtLeast(40).dp)
                        ) {
                            val rowH = size.height / entries.size
                            entries.forEachIndexed { idx, entry ->
                                val barRatio = entry.value.toFloat() / maxCount.toFloat()
                                val barColor = palette[idx % palette.size]
                                val y = idx * rowH + rowH * 0.25f
                                val h = rowH * 0.5f
                                drawRoundRect(
                                    color = trackColor,
                                    topLeft = Offset(0f, y),
                                    size = Size(size.width, h)
                                )
                                drawRoundRect(
                                    color = barColor,
                                    topLeft = Offset(0f, y),
                                    size = Size(size.width * barRatio.coerceAtLeast(0.03f), h)
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        entries.forEachIndexed { idx, (proto, count) ->
                            val bytes = stats.protocolBytes[proto] ?: 0L
                            val color = palette[idx % palette.size]
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 3.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(modifier = Modifier.size(10.dp).clip(CircleShape).background(color))
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(proto, fontFamily = JetBrainsMonoFontFamily, fontSize = 12.sp)
                                }
                                Text(
                                    text = "$count flows (${formatBytes(bytes)})",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // TLS Visibility Donut Chart
        item {
            val secondaryColor = MaterialTheme.colorScheme.secondary
            val tertiaryColor = MaterialTheme.colorScheme.tertiary
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    val total = (stats.decryptedCount + stats.encryptedOrOpaqueCount).coerceAtLeast(1)
                    val readableSweep = (stats.decryptedCount.toFloat() / total.toFloat()) * 360f
                    Canvas(modifier = Modifier.size(84.dp)) {
                        val stroke = Stroke(width = 18f, cap = StrokeCap.Round)
                        drawArc(
                            color = tertiaryColor.copy(alpha = 0.30f),
                            startAngle = 0f,
                            sweepAngle = 360f,
                            useCenter = false,
                            style = stroke
                        )
                        if (stats.decryptedCount > 0) {
                            drawArc(
                                color = secondaryColor,
                                startAngle = -90f,
                                sweepAngle = readableSweep,
                                useCenter = false,
                                style = stroke
                            )
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Inspection Visibility", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Readable / Decrypted: ${stats.decryptedCount}",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 12.sp,
                            color = secondaryColor
                        )
                        Text(
                            text = "Encrypted / Pinned / Opaque: ${stats.encryptedOrOpaqueCount}",
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 12.sp,
                            color = tertiaryColor
                        )
                    }
                }
            }
        }

        // Top Apps
        if (stats.topApps.isNotEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("Top Applications", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(8.dp))
                        stats.topApps.forEach { app ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = app.appName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = "${app.flows} • ${formatBytes(app.bytes)}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
            }
        }

        // Top Hosts
        if (stats.topHosts.isNotEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(14.dp))
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("Top Destinations", style = MaterialTheme.typography.titleMedium)
                        Spacer(modifier = Modifier.height(8.dp))
                        stats.topHosts.forEach { host ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = host.host,
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = "${host.flows} • ${formatBytes(host.bytes)}",
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.secondary
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KpiCard(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier.border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(12.dp)),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                fontFamily = JetBrainsMonoFontFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 17.sp,
                color = accent,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
