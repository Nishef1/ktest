package com.nishef.ktest.ui.theme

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

/**
 * Semantic colors for the active [AppTheme]. Defaults to Noir so composables
 * rendered outside [NoirTheme] (previews, isolated tests) still get the
 * default palette instead of crashing.
 */
val LocalNoirColors: ProvidableCompositionLocal<NoirColors> =
    compositionLocalOf { DesignTokens.noir }

/** Active [AppTheme] so shared components can opt into translucent glass chrome. */
val LocalAppTheme: ProvidableCompositionLocal<AppTheme> =
    compositionLocalOf { AppTheme.Glass }

/**
 * App theme entry point. Provides [LocalNoirColors] for UiKit/screens and a
 * Material3 color scheme, typography and shapes mapped from [DesignTokens],
 * so stock Material components match the token palette in every theme.
 */
@Composable
fun NoirTheme(
    theme: AppTheme = AppTheme.Glass,
    content: @Composable () -> Unit
) {
    val colors = DesignTokens.colorsFor(theme)
    val colorScheme = if (theme == AppTheme.Light) {
        lightColorScheme(
            primary = colors.accent, onPrimary = colors.canvas,
            primaryContainer = colors.surface, onPrimaryContainer = colors.textPrimary,
            secondary = colors.accent, onSecondary = colors.canvas,
            secondaryContainer = colors.surface, onSecondaryContainer = colors.textPrimary,
            tertiary = colors.connected, onTertiary = colors.canvas,
            background = colors.canvas, onBackground = colors.textPrimary,
            surface = colors.card, onSurface = colors.textPrimary,
            surfaceVariant = colors.surface, onSurfaceVariant = colors.textSecondary,
            surfaceContainerLowest = colors.canvas, surfaceContainerLow = colors.card,
            surfaceContainer = colors.card, surfaceContainerHigh = colors.surface,
            surfaceContainerHighest = colors.surface,
            outline = colors.border, outlineVariant = colors.border,
            error = colors.error, onError = colors.canvas,
            scrim = DesignTokens.scrim
        )
    } else {
        darkColorScheme(
            primary = colors.accent, onPrimary = colors.canvas,
            primaryContainer = colors.surface, onPrimaryContainer = colors.textPrimary,
            secondary = colors.accent, onSecondary = colors.canvas,
            secondaryContainer = colors.surface, onSecondaryContainer = colors.textPrimary,
            tertiary = colors.connected, onTertiary = colors.canvas,
            background = colors.canvas, onBackground = colors.textPrimary,
            surface = colors.card, onSurface = colors.textPrimary,
            surfaceVariant = colors.surface, onSurfaceVariant = colors.textSecondary,
            surfaceContainerLowest = colors.canvas, surfaceContainerLow = colors.card,
            surfaceContainer = colors.card, surfaceContainerHigh = colors.surface,
            surfaceContainerHighest = colors.surface,
            outline = colors.border, outlineVariant = colors.border,
            error = colors.error, onError = colors.canvas,
            scrim = DesignTokens.scrim
        )
    }
    CompositionLocalProvider(LocalNoirColors provides colors, LocalAppTheme provides theme) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography(
                titleLarge = TextStyle(
                    fontSize = DesignTokens.textTitle,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = DesignTokens.trackingTitle
                ),
                titleMedium = TextStyle(
                    fontSize = DesignTokens.textSheetTitle,
                    fontWeight = FontWeight.SemiBold
                ),
                bodyLarge = TextStyle(
                    fontSize = DesignTokens.textButton,
                    lineHeight = DesignTokens.lineBody
                ),
                bodyMedium = TextStyle(
                    fontSize = DesignTokens.textBody,
                    lineHeight = DesignTokens.lineBody
                ),
                bodySmall = TextStyle(
                    fontSize = DesignTokens.textSmall,
                    lineHeight = DesignTokens.lineSmall,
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
                large = RoundedCornerShape(DesignTokens.radius18),
                extraLarge = RoundedCornerShape(DesignTokens.radius24)
            ),
            content = content
        )
    }
}
