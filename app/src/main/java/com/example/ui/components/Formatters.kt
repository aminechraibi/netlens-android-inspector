package com.example.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.export.CaptureExporters
import com.example.model.InspectionStatus
import com.example.model.ProtocolType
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB")
    var value = bytes.toDouble()
    var idx = 0
    while (value >= 1024.0 && idx < units.lastIndex) {
        value /= 1024.0
        idx++
    }
    return if (idx == 0) "$bytes B" else String.format(Locale.US, "%.1f %s", value, units[idx])
}

fun formatTime(timestampMs: Long): String {
    val sdf = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    return sdf.format(Date(timestampMs))
}

@Composable
fun protocolColor(protocol: ProtocolType): Color {
    val dark = LocalIsDarkTheme.current
    return when (protocol) {
        ProtocolType.HTTP_1_1, ProtocolType.HTTP_2 -> if (dark) CyanAccent else CyanPrimaryLight
        ProtocolType.HTTPS -> if (dark) EmeraldAccent else EmeraldSecondaryLight
        ProtocolType.WS, ProtocolType.WSS -> if (dark) IndigoAccent else IndigoPrimaryLight
        ProtocolType.DNS -> if (dark) AmberAccent else AmberTertiaryLight
        ProtocolType.MQTT -> if (dark) Color(0xFF4DD0E1) else Color(0xFF0E7490)
        ProtocolType.TCP, ProtocolType.UDP -> if (dark) Color(0xFF90A4AE) else Color(0xFF475569)
        ProtocolType.UNKNOWN -> if (dark) RoseAccent else RoseErrorLight
    }
}

@Composable
fun inspectionColor(status: InspectionStatus): Color {
    val dark = LocalIsDarkTheme.current
    return when (status) {
        InspectionStatus.TLS_DECRYPTED -> if (dark) EmeraldAccent else EmeraldSecondaryLight
        InspectionStatus.CLEARTEXT -> if (dark) CyanAccent else CyanPrimaryLight
        InspectionStatus.TLS_PASSTHROUGH -> if (dark) AmberAccent else AmberTertiaryLight
        InspectionStatus.TLS_PINNED_OR_UNTRUSTED -> if (dark) RoseAccent else RoseErrorLight
        InspectionStatus.QUIC_ENCRYPTED -> if (dark) AmberAccent else AmberTertiaryLight
        InspectionStatus.UNSUPPORTED_PROTOCOL -> if (dark) RoseAccent else RoseErrorLight
    }
}

@Composable
fun ProtocolPill(protocol: ProtocolType, modifier: Modifier = Modifier) {
    val color = protocolColor(protocol)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp)
    ) {
        Text(
            text = protocol.label,
            color = color,
            fontFamily = JetBrainsMonoFontFamily,
            fontWeight = FontWeight.SemiBold,
            fontSize = 11.sp
        )
    }
}

@Composable
fun InspectionBadge(status: InspectionStatus, modifier: Modifier = Modifier) {
    val color = inspectionColor(status)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.12f))
            .padding(horizontal = 6.dp, vertical = 2.dp)
    ) {
        Text(
            text = status.label,
            color = color,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

@Composable
fun FormattedPayloadBox(rawText: String, modifier: Modifier = Modifier) {
    val dark = LocalIsDarkTheme.current
    val prettyJson = remember(rawText) { CaptureExporters.tryPrettyPrintJson(rawText) }
    val displayText = prettyJson ?: rawText
    val annotated = remember(displayText, prettyJson != null, dark) {
        if (prettyJson != null) highlightJson(displayText, dark) else AnnotatedString(displayText)
    }

    val containerBg = if (dark) Color(0xFF070C16) else Color(0xFFF1F5F9)
    val textColor = if (dark) Color(0xFFD5E3FA) else Color(0xFF0F172A)

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f), RoundedCornerShape(10.dp)),
        shape = RoundedCornerShape(10.dp),
        color = containerBg,
        tonalElevation = 0.dp
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            if (prettyJson != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "JSON (Formatted)",
                        color = MaterialTheme.colorScheme.secondary,
                        fontSize = 11.sp,
                        fontFamily = JetBrainsMonoFontFamily,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "${displayText.lines().size} lines",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.sp,
                        fontFamily = JetBrainsMonoFontFamily
                    )
                }
            }
            SelectionContainer {
                Text(
                    text = annotated,
                    fontFamily = JetBrainsMonoFontFamily,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = textColor,
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                )
            }
        }
    }
}

@Composable
fun HexViewerBox(hexDump: String, modifier: Modifier = Modifier) {
    val dark = LocalIsDarkTheme.current
    val containerBg = if (dark) Color(0xFF070C16) else Color(0xFFF1F5F9)
    val textColor = if (dark) Color(0xFFB5CCE8) else Color(0xFF1E293B)

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f), RoundedCornerShape(10.dp)),
        shape = RoundedCornerShape(10.dp),
        color = containerBg
    ) {
        SelectionContainer {
            Text(
                text = hexDump.ifBlank { "(no bytes captured)" },
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 11.5.sp,
                lineHeight = 17.sp,
                color = textColor,
                modifier = Modifier
                    .padding(12.dp)
                    .horizontalScroll(rememberScrollState())
            )
        }
    }
}

@Composable
fun KeyValueRow(label: String, value: String, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        horizontalArrangement = Arrangement.Start
    ) {
        Text(
            text = label,
            fontFamily = JetBrainsMonoFontFamily,
            fontSize = 11.5.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(128.dp)
        )
        Spacer(modifier = Modifier.width(8.dp))
        SelectionContainer {
            Text(
                text = value,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

private fun highlightJson(jsonText: String, dark: Boolean): AnnotatedString {
    val keyRegex = Regex(""""([^"\\]|\\.)*"\s*:""")
    val stringValRegex = Regex(""":\s*"([^"\\]|\\.)*"""")
    val numBoolNullRegex = Regex(""":\s*(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)\b""")

    val keyColor = if (dark) CyanAccent else CyanPrimaryLight
    val strColor = if (dark) EmeraldAccent else EmeraldSecondaryLight
    val numColor = if (dark) AmberAccent else AmberTertiaryLight

    return buildAnnotatedString {
        append(jsonText)
        keyRegex.findAll(jsonText).forEach { m ->
            addStyle(SpanStyle(color = keyColor), m.range.first, m.range.last)
        }
        stringValRegex.findAll(jsonText).forEach { m ->
            val colon = m.value.indexOf(':')
            if (colon >= 0) {
                addStyle(SpanStyle(color = strColor), m.range.first + colon + 1, m.range.last + 1)
            }
        }
        numBoolNullRegex.findAll(jsonText).forEach { m ->
            val colon = m.value.indexOf(':')
            if (colon >= 0) {
                addStyle(SpanStyle(color = numColor), m.range.first + colon + 1, m.range.last + 1)
            }
        }
    }
}
