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
            else -> System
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
    val glowTop: Color,
    val glowSide: Color,
    val glowBottom: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val accent: Color,
    val accentGlass: Color,
    val clearGlass: Color,
    val onAccent: Color,
    val toggle: Color,
    val connected: Color,
    val probing: Color,
    val error: Color
)

object DesignTokens {

    val dark = NoirColors(
        canvas = Color(0xFF000000),
        card = Color(0x6B1C1C1F),
        sheet = Color(0xFF1C1C1E),
        surface = Color(0x3D787880),
        thumb = Color(0x3DFFFFFF),
        border = Color(0x59545458),
        rimTop = Color(0x3DFFFFFF),
        rimBottom = Color(0x0DFFFFFF),
        barTint = Color(0x3D1C1C1E),
        barSolid = Color(0xF51C1C1E),
        glowTop = Color(0x550A84FF),
        glowSide = Color(0x3DBF5AF2),
        glowBottom = Color(0x3330D5C8),
        textPrimary = Color(0xFFFFFFFF),
        textSecondary = Color(0xFFA1A1A8),
        accent = Color(0xFF3B9BFF),
        accentGlass = Color(0x992389FF),
        clearGlass = Color(0x14FFFFFF),
        onAccent = Color(0xFFFFFFFF),
        toggle = Color(0xFF30D158),
        connected = Color(0xFF30D158),
        probing = Color(0xFFFF9F0A),
        error = Color(0xFFFF453A)
    )

    val light = NoirColors(
        canvas = Color(0xFFF2F2F7),
        card = Color(0x8CFFFFFF),
        sheet = Color(0xFFFFFFFF),
        surface = Color(0x1F767680),
        thumb = Color(0xB3FFFFFF),
        border = Color(0x2E3C3C43),
        rimTop = Color(0xFFFFFFFF),
        rimBottom = Color(0x14000000),
        barTint = Color(0x4DFFFFFF),
        barSolid = Color(0xF7FFFFFF),
        glowTop = Color(0x40007AFF),
        glowSide = Color(0x30AF52DE),
        glowBottom = Color(0x3332ADE6),
        textPrimary = Color(0xFF000000),
        textSecondary = Color(0xFF5C5C62),
        accent = Color(0xFF0066D6),
        accentGlass = Color(0xD1006FE8),
        clearGlass = Color(0x59FFFFFF),
        onAccent = Color(0xFFFFFFFF),
        toggle = Color(0xFF34C759),
        connected = Color(0xFF1C7A37),
        probing = Color(0xFFA04800),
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
    val radiusCard = 24.dp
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
    val textTitle = 30.sp

    val lineNatural = 1.3.em
    val lineSmall = 17.sp
    val lineMedium = 18.sp
    val lineBodySmall = 19.sp
    val lineBody = 20.sp
    val lineTitle = 36.sp

    val trackingTitle = (-0.8).sp

    val monoFontFamily = FontFamily.Monospace
}
