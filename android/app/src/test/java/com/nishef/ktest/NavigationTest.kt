package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Test

class NavigationTest {
    @Test
    fun tabOrderAndLabelsAreConnectProtocolsToolsSettings() {
        assertEquals(listOf("Connect", "Protocols", "Tools", "Settings"), appTabLabels)
        assertEquals(0, TAB_CONNECT)
        assertEquals(1, TAB_PROTOCOLS)
        assertEquals(2, TAB_TOOLS)
        assertEquals(3, TAB_SETTINGS)
        assertEquals(appTabLabels.size, TAB_SETTINGS + 1)
    }

    @Test
    fun settingsPagesHaveDistinctTitles() {
        assertEquals(SettingsPage.entries.size, SettingsPage.entries.map { it.title }.toSet().size)
    }
}
