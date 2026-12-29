package com.nishef.ktest

import androidx.compose.ui.graphics.Color
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class NoirThemeTest {

    @Test
    fun noirTokensMatchExactHexValues() {
        val noir = DesignTokens.noir
        assertEquals(Color(0xFF090B0E), noir.canvas)
        assertEquals(Color(0xFF11141A), noir.card)
        assertEquals(Color(0xFF171B23), noir.surface)
        assertEquals(Color(0xFF232936), noir.border)
        assertEquals(Color(0xFFF2F4F8), noir.textPrimary)
        assertEquals(Color(0xFF8E98A8), noir.textSecondary)
        assertEquals(Color(0xFF88C0D0), noir.accent)
        assertEquals(Color(0xFF34D399), noir.connected)
        assertEquals(Color(0xFFFBBF24), noir.probing)
        assertEquals(Color(0xFFF87171), noir.error)
    }

    @Test
    fun fromPrefDefaultsToGlassForMissingOrUnknownValues() {
        assertEquals(AppTheme.Glass, AppTheme.fromPref(null))
        assertEquals(AppTheme.Glass, AppTheme.fromPref(""))
        assertEquals(AppTheme.Glass, AppTheme.fromPref("   "))
        assertEquals(AppTheme.Glass, AppTheme.fromPref("sepia"))
        assertEquals(AppTheme.Glass, AppTheme.fromPref("system"))
    }

    @Test
    fun fromPrefParsesKnownValuesCaseInsensitively() {
        assertEquals(AppTheme.Noir, AppTheme.fromPref("noir"))
        assertEquals(AppTheme.Noir, AppTheme.fromPref("Noir"))
        assertEquals(AppTheme.Noir, AppTheme.fromPref("NOIR"))
        assertEquals(AppTheme.Dark, AppTheme.fromPref("dark"))
        assertEquals(AppTheme.Dark, AppTheme.fromPref("Dark"))
        assertEquals(AppTheme.Light, AppTheme.fromPref("light"))
        assertEquals(AppTheme.Light, AppTheme.fromPref("LIGHT"))
        assertEquals(AppTheme.Dark, AppTheme.fromPref(" dark "))
    }

    @Test
    fun prefValueRoundTripsThroughFromPref() {
        assertEquals("noir", AppTheme.Noir.prefValue)
        assertEquals("glass", AppTheme.Glass.prefValue)
        assertEquals("dark", AppTheme.Dark.prefValue)
        assertEquals("light", AppTheme.Light.prefValue)
        for (theme in AppTheme.entries) {
            assertEquals(theme, AppTheme.fromPref(theme.prefValue))
        }
    }

    @Test
    fun colorsForMapsEachThemeToItsTokenSet() {
        assertEquals(DesignTokens.noir, DesignTokens.colorsFor(AppTheme.Noir))
        assertEquals(DesignTokens.glass, DesignTokens.colorsFor(AppTheme.Glass))
        assertEquals(DesignTokens.dark, DesignTokens.colorsFor(AppTheme.Dark))
        assertEquals(DesignTokens.light, DesignTokens.colorsFor(AppTheme.Light))
        assertNotEquals(DesignTokens.noir, DesignTokens.glass)
        assertNotEquals(DesignTokens.noir, DesignTokens.dark)
        assertNotEquals(DesignTokens.noir, DesignTokens.light)
        assertNotEquals(DesignTokens.dark, DesignTokens.light)
    }
}
