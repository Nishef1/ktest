package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Test

class NavigationTest {
    @Test
    fun tabOrderAndLabels() {
        assertEquals(listOf("Home", "Servers", "Subscriptions", "Settings"), appTabLabels)
        assertEquals(0, TAB_CONNECT)
        assertEquals(1, TAB_SERVERS)
        assertEquals(2, TAB_SUBSCRIPTIONS)
        assertEquals(3, TAB_SETTINGS)
        assertEquals(appTabLabels.size, TAB_SETTINGS + 1)
    }

    @Test
    fun settingsPagesHaveDistinctTitles() {
        assertEquals(SettingsPage.entries.size, SettingsPage.entries.map { it.title }.toSet().size)
        assertEquals(SettingsPage.Core, SettingsPage.Dns.parent)
        assertEquals(SettingsPage.Tunnel, SettingsPage.Mtu.parent)
    }
}
