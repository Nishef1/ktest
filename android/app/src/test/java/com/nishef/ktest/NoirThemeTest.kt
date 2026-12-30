package com.nishef.ktest

import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NoirThemeTest {

    @Test
    fun fromPrefKeepsOldChoicesAndFollowsSystemOtherwise() {
        assertEquals(AppTheme.Dark, AppTheme.fromPref("noir"))
        assertEquals(AppTheme.Dark, AppTheme.fromPref(" Dark "))
        assertEquals(AppTheme.Light, AppTheme.fromPref("LIGHT"))
        for (value in listOf(null, "", "glass", "sepia")) {
            assertEquals(AppTheme.System, AppTheme.fromPref(value))
        }
        for (theme in AppTheme.entries) {
            assertEquals(theme, AppTheme.fromPref(theme.prefValue))
        }
    }

    @Test
    fun onlySystemThemeFollowsTheDevice() {
        assertTrue(AppTheme.System.isDark(true))
        assertFalse(AppTheme.System.isDark(false))
        assertTrue(AppTheme.Dark.isDark(false))
        assertFalse(AppTheme.Light.isDark(true))
        assertEquals(DesignTokens.dark, DesignTokens.colors(true))
        assertEquals(DesignTokens.light, DesignTokens.colors(false))
        assertNotEquals(DesignTokens.dark, DesignTokens.light)
    }
}
