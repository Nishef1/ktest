package com.nishef.ktest.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight

val LocalNoirColors: ProvidableCompositionLocal<NoirColors> =
    compositionLocalOf { DesignTokens.dark }

@Composable
fun NoirTheme(
    theme: AppTheme = AppTheme.System,
    content: @Composable () -> Unit
) {
    val dark = theme.isDark(isSystemInDarkTheme())
    val colors = DesignTokens.colors(dark)
    val colorScheme = if (!dark) {
        lightColorScheme(
            primary = colors.accent, onPrimary = colors.onAccent,
            primaryContainer = colors.sheet, onPrimaryContainer = colors.textPrimary,
            secondary = colors.accent, onSecondary = colors.canvas,
            secondaryContainer = colors.accent.copy(alpha = 0.22f), onSecondaryContainer = colors.accent,
            tertiary = colors.connected, onTertiary = colors.canvas,
            background = colors.canvas, onBackground = colors.textPrimary,
            surface = colors.sheet, onSurface = colors.textPrimary,
            surfaceVariant = colors.surface, onSurfaceVariant = colors.textSecondary,
            surfaceContainerLowest = colors.canvas, surfaceContainerLow = colors.sheet,
            surfaceContainer = colors.sheet, surfaceContainerHigh = colors.sheet,
            surfaceContainerHighest = colors.sheet,
            outline = colors.border, outlineVariant = colors.border,
            error = colors.error, onError = colors.canvas,
            scrim = DesignTokens.scrim
        )
    } else {
        darkColorScheme(
            primary = colors.accent, onPrimary = colors.onAccent,
            primaryContainer = colors.sheet, onPrimaryContainer = colors.textPrimary,
            secondary = colors.accent, onSecondary = colors.canvas,
            secondaryContainer = colors.accent.copy(alpha = 0.22f), onSecondaryContainer = colors.accent,
            tertiary = colors.connected, onTertiary = colors.canvas,
            background = colors.canvas, onBackground = colors.textPrimary,
            surface = colors.sheet, onSurface = colors.textPrimary,
            surfaceVariant = colors.surface, onSurfaceVariant = colors.textSecondary,
            surfaceContainerLowest = colors.canvas, surfaceContainerLow = colors.sheet,
            surfaceContainer = colors.sheet, surfaceContainerHigh = colors.sheet,
            surfaceContainerHighest = colors.sheet,
            outline = colors.border, outlineVariant = colors.border,
            error = colors.error, onError = colors.canvas,
            scrim = DesignTokens.scrim
        )
    }
    CompositionLocalProvider(LocalNoirColors provides colors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography(
                titleLarge = TextStyle(
                    fontSize = DesignTokens.textTitle,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = DesignTokens.trackingTitle
                ),
                titleMedium = TextStyle(
                    fontSize = DesignTokens.textSheetTitle,
                    fontWeight = FontWeight.SemiBold
                ),
                bodyLarge = TextStyle(
                    fontSize = DesignTokens.textButton,
                    lineHeight = DesignTokens.lineNatural
                ),
                bodyMedium = TextStyle(
                    fontSize = DesignTokens.textBody,
                    lineHeight = DesignTokens.lineNatural
                ),
                bodySmall = TextStyle(
                    fontSize = DesignTokens.textSmall,
                    lineHeight = DesignTokens.lineNatural,
                    color = colors.textSecondary
                ),
                labelLarge = TextStyle(
                    fontSize = DesignTokens.textBody,
                    fontWeight = FontWeight.Medium
                ),
                labelMedium = TextStyle(
                    fontSize = DesignTokens.textBodySmall,
                    fontWeight = FontWeight.Medium
                ),
                labelSmall = TextStyle(
                    fontSize = DesignTokens.textCaption,
                    fontWeight = FontWeight.Medium
                )
            ),
            shapes = Shapes(
                extraSmall = RoundedCornerShape(DesignTokens.radius8),
                small = RoundedCornerShape(DesignTokens.radius10),
                medium = RoundedCornerShape(DesignTokens.radius14),
                large = RoundedCornerShape(DesignTokens.radius16),
                extraLarge = RoundedCornerShape(DesignTokens.radius24)
            ),
            content = content
        )
    }
}
