package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsNavigationTest {
    @Test
    fun aetherDetailsReturnToAetherExceptWhenOpenedFromSearchOrConnect() {
        assertEquals(1, settingsParent(12, fromSearch = false, fromConnect = false))
        assertEquals(-1, settingsParent(12, fromSearch = true, fromConnect = false))
        assertEquals(-1, settingsParent(10, fromSearch = false, fromConnect = true))
        assertEquals(-1, settingsParent(4, fromSearch = false, fromConnect = false))
        assertEquals(-1, settingsParent(1, fromSearch = false, fromConnect = false))
    }

    @Test
    fun quickEditsAreValidatedBeforeConnectionCanStart() {
        val events = mutableListOf<String>()
        assertFalse(startWithSavedAetherOptions({ events += "reject"; false }, { events += "connect" }))
        assertEquals(listOf("reject"), events)
        events.clear()
        assertTrue(startWithSavedAetherOptions({ events += "save"; true }, { events += "connect" }))
        assertEquals(listOf("save", "connect"), events)
    }

    @Test
    fun hiddenOrDisabledFieldsCannotBeSavedByConnect() {
        val saved = AetherQuickValues("auto", "auto")
        assertEquals(AetherQuickValues("www.chess.com", "auto"),
            pendingAetherQuickValues(saved, "masque-h2", "www.chess.com", "stun", true, false, true))
        assertEquals(AetherQuickValues("auto", "stun"),
            pendingAetherQuickValues(saved, "masque-h3", "www.chess.com", "stun", true, true, true))
        assertEquals(saved,
            pendingAetherQuickValues(saved, "masque-h3", "www.chess.com", "stun", false, false, true))
    }

    @Test
    fun hubGroupsOmitDuplicateRoutesRedirectsAndNeverRepeat() {
        assertEquals(
            listOf("Core & Protocol", "Network & DNS", "Identity & Backup", "Appearance & App"),
            settingsHubGroups.map { it.first })
        val grouped = settingsHubGroups.flatMap { it.second }
        assertEquals(listOf(0, 1, 2, 3, 5, 6, 8, 9), grouped.sorted())
        assertEquals(grouped.size, grouped.toSet().size)
    }

    @Test
    fun splitAndRouteTargetsRedirectToRoutesSections() {
        assertEquals(ROUTES_SECTION_SPLIT, routesSectionForCategory(4))
        assertEquals(ROUTES_SECTION_TARGETS, routesSectionForCategory(7))
        for (category in listOf(-1, 0, 1, 2, 3, 5, 6, 8, 9, 10, 18)) {
            assertEquals(null, routesSectionForCategory(category))
        }
    }

    @Test
    fun depthSemanticsUnchangedByHubRegrouping() {
        assertEquals(0, settingsDepth(-1))
        assertEquals(2, settingsDepth(2))
        assertEquals(2, settingsDepth(10))
        assertEquals(2, settingsDepth(18))
        assertEquals(1, settingsDepth(1))
        assertEquals(1, settingsDepth(4))
        assertEquals(1, settingsDepth(7))
    }
}
