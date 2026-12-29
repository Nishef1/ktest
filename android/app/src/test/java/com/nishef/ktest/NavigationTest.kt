package com.nishef.ktest

import com.nishef.ktest.ui.theme.AppTheme
import org.junit.Assert.assertEquals
import org.junit.Test

class NavigationTest {
    @Test
    fun tabOrderAndLabelsAreConnectRoutesToolsSettings() {
        assertEquals(listOf("Connect", "Routes", "Tools", "Settings"), appTabLabels)
        assertEquals(0, TAB_CONNECT)
        assertEquals(1, TAB_ROUTES)
        assertEquals(2, TAB_TOOLS)
        assertEquals(3, TAB_SETTINGS)
        assertEquals(appTabLabels.size, TAB_SETTINGS + 1)
    }

    @Test
    fun routesSectionsCoverPlanTargetsAndSplitApps() {
        assertEquals(
            listOf("plan" to "Route plan", "targets" to "Targets", "split" to "Split apps"),
            routesSections)
    }

    @Test
    fun themePrefMappingDefaultsToGlassAndRoundTrips() {
        assertEquals(AppTheme.Glass, AppTheme.fromPref(null))
        assertEquals(AppTheme.Glass, AppTheme.fromPref(""))
        assertEquals(AppTheme.Glass, AppTheme.fromPref("unknown"))
        for (theme in AppTheme.values()) {
            assertEquals(theme, AppTheme.fromPref(theme.prefValue))
        }
    }

    @Test
    fun toolLogFilterIsCaseInsensitiveAndBlankKeepsAll() {
        val lines = listOf("dns error: timeout", "cdn scan: running", "DNS: saved")
        assertEquals(lines, filterToolLogLines(lines, ""))
        assertEquals(lines, filterToolLogLines(lines, "  "))
        assertEquals(listOf("dns error: timeout", "DNS: saved"), filterToolLogLines(lines, "dns"))
        assertEquals(emptyList<String>(), filterToolLogLines(lines, "ech"))
    }
}
