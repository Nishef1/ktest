package com.nishef.ktest.ui.theme

import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * User-selectable app themes. [Glass] is the default iOS-inspired translucent
 * liquid-glass appearance with specular rim highlights, frosted cards and a
 * floating pill tab bar. [Noir], [Dark] and [Light] remain selectable.
 */
enum class AppTheme {
    Glass, Noir, Dark, Light;

    /** Stable value persisted in preferences; never rename these. */
    val prefValue: String
        get() = when (this) {
            Glass -> "glass"
            Noir -> "noir"
            Dark -> "dark"
            Light -> "light"
        }

    companion object {
        /** Parses a persisted [prefValue]; null/blank/unknown values fall back to [Glass]. */
        fun fromPref(value: String?): AppTheme = when (value?.trim()?.lowercase()) {
            "noir" -> Noir
            "dark" -> Dark
            "light" -> Light
            else -> Glass
        }
    }
}

/**
 * Semantic color roles shared by every theme. Screens and UiKit read these
 * roles (via [LocalNoirColors]) instead of hardcoding palette colors, so a
 * theme switch only swaps the token set.
 */
data class NoirColors(
    val canvas: Color,
    val card: Color,
    val surface: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val accent: Color,
    val connected: Color,
    val probing: Color,
    val error: Color
)

/**
 * Single source of truth for color, spacing, radius and text-size tokens.
 * UiKit and screens reference these instead of literal dp/sp/color values.
 */
object DesignTokens {

    /** Default theme: near-black blue-tinted canvas, frost accent. */
    val noir = NoirColors(
        canvas = Color(0xFF090B0E),
        card = Color(0xFF11141A),
        surface = Color(0xFF171B23),
        border = Color(0xFF232936),
        textPrimary = Color(0xFFF2F4F8),
        textSecondary = Color(0xFF8E98A8),
        accent = Color(0xFF88C0D0),
        connected = Color(0xFF34D399),
        probing = Color(0xFFFBBF24),
        error = Color(0xFFF87171)
    )

    /** Neutral dark variant: same roles and status colors, no blue tint. */
    val dark = NoirColors(
        canvas = Color(0xFF0F1013),
        card = Color(0xFF17191D),
        surface = Color(0xFF1F2227),
        border = Color(0xFF2C3038),
        textPrimary = Color(0xFFEDEEF0),
        textSecondary = Color(0xFF9AA0A8),
        accent = Color(0xFF88C0D0),
        connected = Color(0xFF34D399),
        probing = Color(0xFFFBBF24),
        error = Color(0xFFF87171)
    )

    /** macOS / iOS Liquid-Glass palette: neutral obsidian base, truly translucent smoked panes, bright specular rims. */
    val glass = NoirColors(
        canvas = Color(0xFF000000),
        card = Color(0x662C2C30),
        surface = Color(0x7A242428),
        border = Color(0x28FFFFFF),
        textPrimary = Color(0xFFFFFFFF),
        textSecondary = Color(0xA6EBEBF5),
        accent = Color(0xFF0091FF),
        connected = Color(0xFF30D158),
        probing = Color(0xFFFFD600),
        error = Color(0xFFFF4245)
    )

    /** True diagonal specular rim light: bright top-left, transparent waist, crisp bottom-right reflection. */
    val glassRimBrush = Brush.linearGradient(
        0.0f to Color(0x94FFFFFF),
        0.28f to Color(0x16FFFFFF),
        0.50f to Color.Transparent,
        0.66f to Color.Transparent,
        1.0f to Color(0x46FFFFFF)
    )

    /** Subtle interior crystal refraction sheen across translucent glass panes. */
    val glassCardSheen = Brush.linearGradient(
        0.0f to Color(0x1EFFFFFF),
        0.42f to Color(0x06FFFFFF),
        1.0f to Color.Transparent
    )

    /** Inner top-edge crystal lip highlight color. */
    val glassInnerHighlight = Color(0x3BFFFFFF)

    /** Ambient liquid-glass lagoon orbs rendered behind frosted panes. */
    val glassAmbientTop = Color(0xFF0A4DA6)
    val glassAmbientMid = Color(0xFF0E7490)
    val glassAmbientBottom = Color(0xFF06253A)

    /** Light variant; accent/status colors are darkened for contrast on light surfaces. */
    val light = NoirColors(
        canvas = Color(0xFFF4F6F8),
        card = Color(0xFFFFFFFF),
        surface = Color(0xFFE9EDF1),
        border = Color(0xFFD3DAE1),
        textPrimary = Color(0xFF14181E),
        textSecondary = Color(0xFF55606D),
        accent = Color(0xFF2E6E84),
        connected = Color(0xFF0B7A55),
        probing = Color(0xFF9A6200),
        error = Color(0xFFB3261E)
    )

    fun colorsFor(theme: AppTheme): NoirColors = when (theme) {
        AppTheme.Noir -> noir
        AppTheme.Glass -> glass
        AppTheme.Dark -> dark
        AppTheme.Light -> light
    }

    /** Scrim behind modal sheets; dark in every theme. */
    val scrim = Color.Black.copy(alpha = 0.6f)

    // Spacing scale (value-named so call sites stay exact).
    val space2 = 2.dp
    val space4 = 4.dp
    val space6 = 6.dp
    val space8 = 8.dp
    val space10 = 10.dp
    val space12 = 12.dp
    val space14 = 14.dp
    val space16 = 16.dp
    val space18 = 18.dp
    val space20 = 20.dp
    val space24 = 24.dp
    val space32 = 32.dp

    // Corner radii.
    val radius8 = 8.dp
    val radius10 = 10.dp
    val radius14 = 14.dp
    val radius16 = 16.dp
    val radius18 = 18.dp
    val radius24 = 24.dp

    // Component sizes.
    val hairline = 1.dp
    val touchTarget = 48.dp
    val buttonHeight = 50.dp
    val iconTileSize = 40.dp
    val iconSm = 16.dp
    val iconMd = 18.dp

    // Text sizes.
    val textCaption = 11.sp
    val textSmall = 12.sp
    val textBodySmall = 13.sp
    val textBody = 14.sp
    val textButton = 15.sp
    val textSheetTitle = 22.sp
    val textTitle = 28.sp

    // Line heights paired with the text sizes above.
    val lineSmall = 17.sp
    val lineMedium = 18.sp
    val lineBodySmall = 19.sp
    val lineBody = 20.sp

    // Letter spacing.
    val trackingTitle = (-0.5).sp
    val trackingPill = 0.1.sp
    val trackingLabel = 0.2.sp

    /** Monospace face for technical values (addresses, keys, protocol names). */
    val monoFontFamily = FontFamily.Monospace
}
