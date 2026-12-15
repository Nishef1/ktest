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
}
