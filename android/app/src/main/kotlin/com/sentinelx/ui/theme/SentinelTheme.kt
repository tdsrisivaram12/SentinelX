package com.sentinelx.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Calm, minimal palette (Section 7): soft slate/teal tones, no scary red walls outside threat popup
private val LightColors = lightColorScheme(
    primary = Color(0xFF1A6B5A),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD6F2EA),
    onPrimaryContainer = Color(0xFF062019),
    secondary = Color(0xFF47635B),
    background = Color(0xFFF7FAF9),
    surface = Color(0xFFFFFFFF),
    error = Color(0xFFB3261E)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF83D6C1),
    onPrimary = Color(0xFF00382C),
    primaryContainer = Color(0xFF005141),
    onPrimaryContainer = Color(0xFF9FF2DC),
    secondary = Color(0xFFB0CCC3),
    background = Color(0xFF101513),
    surface = Color(0xFF181E1C),
    error = Color(0xFFF2B8B5)
)

@Composable
fun SentinelTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
