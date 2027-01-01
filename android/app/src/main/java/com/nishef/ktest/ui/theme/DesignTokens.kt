package com.nishef.ktest.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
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
            "system" -> System
            else -> Dark
        }
    }
}

data class NoirColors(
    val canvas: Color,
    val card: Color,
    val sheet: Color,
    val surface: Color,
    val thumb: Color,
    val border: Color,
    val rimTop: Color,
    val rimBottom: Color,
    val barTint: Color,
    val barSolid: Color,
    val canvasTop: Color,
    val tabPill: Color,
    val sheen: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val accent: Color,
    val accentGlass: Color,
    val clearGlass: Color,
    val onAccent: Color,
    val toggle: Color,
    val connected: Color,
    val probing: Color,
    val pingMedium: Color,
    val pingSlow: Color,
    val error: Color
)

object DesignTokens {

    val dark = NoirColors(
        canvas = Color(0xFF000000),
        card = Color(0x14EBEBF5),
        sheet = Color(0xFF1C1D21),
        surface = Color(0x52787880),
        thumb = Color(0x3DFFFFFF),
        border = Color(0x24FFFFFF),
        rimTop = Color(0x80FFFFFF),
        rimBottom = Color(0x1FFFFFFF),
        barTint = Color(0x8C101014),
        barSolid = Color(0xF5141417),
        canvasTop = Color(0xFF17181D),
        tabPill = Color(0x26FFFFFF),
        sheen = Color(0x1FFFFFFF),
        textPrimary = Color(0xFFFFFFFF),
        textSecondary = Color(0xFF98989F),
        accent = Color(0xFF0A93FF),
        accentGlass = Color(0xFF0A84F5),
        clearGlass = Color(0x12FFFFFF),
        onAccent = Color(0xFFFFFFFF),
        toggle = Color(0xFF30D158),
        connected = Color(0xFF30D158),
        probing = Color(0xFFFF9F0A),
        pingMedium = Color(0xFFFFD60A),
        pingSlow = Color(0xFFFF9F0A),
        error = Color(0xFFFF453A)
    )

    val light = NoirColors(
        canvas = Color(0xFFE9EAEF),
        card = Color(0xD9FFFFFF),
        sheet = Color(0xFFFFFFFF),
        surface = Color(0x29767680),
        thumb = Color(0xB3FFFFFF),
        border = Color(0x2E3C3C43),
        rimTop = Color(0xFFFFFFFF),
        rimBottom = Color(0x1F000000),
        barTint = Color(0x99FFFFFF),
        barSolid = Color(0xF7FFFFFF),
        canvasTop = Color(0xFFF7F7FA),
        tabPill = Color(0x17000000),
        sheen = Color(0x73FFFFFF),
        textPrimary = Color(0xFF000000),
        textSecondary = Color(0xFF5C5C62),
        accent = Color(0xFF0066D6),
        accentGlass = Color(0xFF0066D6),
        clearGlass = Color(0xB3FFFFFF),
        onAccent = Color(0xFFFFFFFF),
        toggle = Color(0xFF34C759),
        connected = Color(0xFF1C7A37),
        probing = Color(0xFFA04800),
        pingMedium = Color(0xFF7A5C00),
        pingSlow = Color(0xFFB04A00),
        error = Color(0xFFC9001A)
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
    val radiusCard = 26.dp
    val radius24 = 24.dp

    val hairline = 1.dp
    val touchTarget = 48.dp
    val buttonHeight = 52.dp
    val iconTileSize = 40.dp
    val iconSm = 16.dp
    val iconMd = 18.dp

    val textCaption = 11.sp
    val textSmall = 12.sp
    val textBodySmall = 13.sp
    val textBody = 14.sp
    val textButton = 17.sp
    val textButtonSmall = 15.sp
    val textSheetTitle = 22.sp
    val textTitle = 34.sp

    val lineNatural = 1.3.em
    val lineSmall = 17.sp
    val lineMedium = 18.sp
    val lineBodySmall = 19.sp
    val lineBody = 20.sp
    val lineTitle = 41.sp

    val trackingTitle = (-1.2).sp

    val monoFontFamily = FontFamily.Monospace
}
