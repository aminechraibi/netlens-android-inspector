package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

val LocalIsDarkTheme = compositionLocalOf { false }

private val NetLensDarkColors = darkColorScheme(
    primary = CyanAccent,
    onPrimary = ObsidianBg,
    primaryContainer = CyanContainer,
    onPrimaryContainer = CyanAccent,
    secondary = EmeraldAccent,
    onSecondary = ObsidianBg,
    secondaryContainer = EmeraldContainer,
    onSecondaryContainer = EmeraldAccent,
    tertiary = AmberAccent,
    onTertiary = ObsidianBg,
    tertiaryContainer = AmberContainer,
    onTertiaryContainer = AmberAccent,
    error = RoseAccent,
    onError = ObsidianBg,
    errorContainer = RoseContainer,
    onErrorContainer = RoseAccent,
    background = ObsidianBg,
    onBackground = TextPrimaryDark,
    surface = SlateSurface,
    onSurface = TextPrimaryDark,
    surfaceVariant = SlateSurfaceVariant,
    onSurfaceVariant = TextSecondaryDark,
    outline = SlateBorder
)

private val NetLensLightColors = lightColorScheme(
    primary = CyanPrimaryLight,
    onPrimary = LightSurface,
    primaryContainer = ColorTokens.LightCyanContainer,
    onPrimaryContainer = CyanPrimaryLight,
    secondary = EmeraldSecondaryLight,
    onSecondary = LightSurface,
    secondaryContainer = ColorTokens.LightEmeraldContainer,
    onSecondaryContainer = EmeraldSecondaryLight,
    tertiary = AmberTertiaryLight,
    onTertiary = LightSurface,
    error = RoseErrorLight,
    onError = LightSurface,
    background = LightBg,
    onBackground = TextPrimaryLight,
    surface = LightSurface,
    onSurface = TextPrimaryLight,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = TextSecondaryLight,
    outline = LightBorder
)

private object ColorTokens {
    val LightCyanContainer = Color(0xFFD6F5FA)
    val LightEmeraldContainer = Color(0xFFD9F7E8)
}

private val NetLensShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp)
)

@Composable
fun NetLensTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit
) {
    val colors = if (darkTheme) NetLensDarkColors else NetLensLightColors
    CompositionLocalProvider(LocalIsDarkTheme provides darkTheme) {
        MaterialTheme(
            colorScheme = colors,
            typography = NetLensTypography,
            shapes = NetLensShapes,
            content = content
        )
    }
}
