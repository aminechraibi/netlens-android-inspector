package com.example.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.AppInventoryProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.abs

private val avatarPalette = listOf(
    Color(0xFF0284C7),
    Color(0xFF059669),
    Color(0xFF7C3AED),
    Color(0xFFD97706),
    Color(0xFFE11D48),
    Color(0xFF0D9488)
)

@Composable
fun AppIconAvatar(
    packageName: String,
    appName: String,
    size: Dp = 40.dp,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val sizePx = with(LocalDensity.current) { size.roundToPx().coerceIn(32, 128) }
    val bitmap by produceState<Bitmap?>(initialValue = null, packageName, sizePx) {
        value = if (packageName.isBlank()) {
            null
        } else {
            withContext(Dispatchers.IO) {
                AppInventoryProvider.loadAppIconBitmap(context, packageName, sizePx)
            }
        }
    }

    val corner = if (size >= 32.dp) 10.dp else 5.dp
    val shape = RoundedCornerShape(corner)
    val accent = avatarPalette[abs(packageName.ifBlank { appName }.hashCode()) % avatarPalette.size]

    Box(
        modifier = modifier
            .size(size)
            .clip(shape)
            .background(
                if (bitmap != null) Color.Transparent else accent.copy(alpha = 0.14f)
            )
            .border(
                width = 1.dp,
                color = if (bitmap != null) MaterialTheme.colorScheme.outline.copy(alpha = 0.25f) else accent.copy(alpha = 0.4f),
                shape = shape
            )
            .semantics {
                contentDescription = "$appName icon"
            },
        contentAlignment = Alignment.Center
    ) {
        val loaded = bitmap
        if (loaded != null) {
            Image(
                bitmap = loaded.asImageBitmap(),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(1.dp)
                    .clip(shape)
            )
        } else if (packageName.isBlank()) {
            Icon(
                imageVector = Icons.Default.Dns,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(size * 0.56f)
            )
        } else {
            val initial = appName.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "A"
            Text(
                text = initial,
                color = accent,
                fontWeight = FontWeight.Bold,
                fontSize = (size.value * 0.42f).coerceIn(10f, 18f).sp
            )
        }
    }
}
