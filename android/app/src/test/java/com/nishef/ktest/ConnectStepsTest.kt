package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ConnectStepsTest {
    private val waiting = ConnectLook("Connecting…", false, false, false, false)

    private fun current(phase: String, detail: String = "", look: ConnectLook = waiting, vpn: Boolean = true) =
        connectSteps(LinkState.Connecting, look, vpn, phase, detail)!!.let { it.names[it.current] }

    @Test fun stepsFollowTheConnection() {
        assertEquals("Prepare", current("connecting", "Preparing connection"))
        assertEquals("Connect", current("connecting", "Testing 1/3 · MASQUE"))
        assertEquals("VPN", current("activating_vpn"))
        assertEquals("Check", current("connected", look = waiting.copy(verifying = true)))
        assertEquals("Check", current("verifying", vpn = false))
    }

    @Test fun stepsAreHiddenWhenNothingIsConnecting() {
        assertNull(connectSteps(LinkState.Idle, waiting, true, "", ""))
        assertNull(connectSteps(LinkState.Active, waiting.copy(connected = true), true, "connected", ""))
    }

    @Test fun homeStartsWithTheFlag() {
        assertEquals(HomeLook.Flag, HomeLook.of(null))
        assertEquals(HomeLook.Flag, HomeLook.of("unknown"))
        HomeLook.entries.forEach { assertEquals(it, HomeLook.of(it.id)) }
    }

    @Test fun dottedFlagsFillTheGrid() {
        listOf("DE", "NL", "US", "GB", "FR", "TR").forEach {
            assertEquals(FLAG_COLS * FLAG_ROWS, buildFlagMatrix(it, FLAG_COLS, FLAG_ROWS)!!.size)
        }
        assertNull(buildFlagMatrix("ZZ", FLAG_COLS, FLAG_ROWS))
    }
}
