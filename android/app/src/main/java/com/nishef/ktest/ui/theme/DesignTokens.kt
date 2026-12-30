package com.nishef.ktest.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

enum class AppTheme {
    System, Dark, Light;

    val prefValue: String
        get() = when (this) {
            System -> "system"
            Dark -> "dark"
            Light -> "light"
        }

    fun isDark(systemDark: Boolean): Boolean = when (this) {
        System -> systemDark
        Dark -> true
        Light -> false
    }

    companion object {
        fun fromPref(value: String?): AppTheme = when (value?.trim()?.lowercase()) {
            "dark", "noir" -> Dark
            "light" -> Light
            else -> System
        }
    }
}

data class NoirColors(
    val canvas: Color,
    val card: Color,
    val surface: Color,
    val border: Color,
    val cardBorder: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val accent: Color,
    val connected: Color,
    val probing: Color,
    val error: Color
)

object DesignTokens {

    val dark = NoirColors(
        canvas = Color(0xFF0E1013),
        card = Color(0xFF171A1F),
        surface = Color(0xFF20242B),
        border = Color(0xFF2A2F38),
        cardBorder = Color.Transparent,
        textPrimary = Color(0xFFF3F4F6),
        textSecondary = Color(0xFF9BA3AE),
        accent = Color(0xFF7AA2FF),
        connected = Color(0xFF3ECF8E),
        probing = Color(0xFFF2B84B),
        error = Color(0xFFFF6B6B)
    )

    val light = NoirColors(
        canvas = Color(0xFFF5F6F8),
        card = Color(0xFFFFFFFF),
        surface = Color(0xFFECEEF2),
        border = Color(0xFFDDE1E7),
        cardBorder = Color(0xFFDDE1E7),
        textPrimary = Color(0xFF12151A),
        textSecondary = Color(0xFF545C69),
        accent = Color(0xFF2457D6),
        connected = Color(0xFF0F7A52),
        probing = Color(0xFF8A5A00),
        error = Color(0xFFB3261E)
    )

    fun colors(dark: Boolean): NoirColors = if (dark) this.dark else light

    val scrim = Color.Black.copy(alpha = 0.6f)

    val space2 = 2.dp
    val space4 = 4.dp
    val space6 = 6.dp
    val space8 = 8.dp
    val space10 = 10.dp
    val space12 = 12.dp
    val space14 = 14.dp
    val space16 = 16.dp

    val radius8 = 8.dp
    val radius10 = 10.dp
    val radius12 = 12.dp
    val radius14 = 14.dp
    val radius16 = 16.dp
    val radius24 = 24.dp

    val hairline = 1.dp
    val touchTarget = 48.dp
    val buttonHeight = 50.dp
    val iconTileSize = 40.dp
    val iconSm = 16.dp
    val iconMd = 18.dp

    val textCaption = 11.sp
    val textSmall = 12.sp
    val textBodySmall = 13.sp
    val textBody = 14.sp
    val textButton = 15.sp
    val textSheetTitle = 22.sp
    val textTitle = 26.sp

    val lineSmall = 17.sp
    val lineMedium = 18.sp
    val lineBodySmall = 19.sp
    val lineBody = 20.sp

    val trackingTitle = (-0.4).sp

    val monoFontFamily = FontFamily.Monospace
}
