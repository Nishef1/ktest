package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class NetworkIdentityTest {
    private fun wifi(gateway: String, momentary: String) =
        networkIdentity("wifi", "", listOf(gateway), listOf("192.168.1.1"), "lan", momentary)

    @Test
    fun theSameWifiKeepsItsNameAcrossReconnects() {
        assertEquals(wifi("192.168.1.1", "4:101"), wifi("192.168.1.1", "5:977"))
        assertNotEquals(wifi("192.168.1.1", "4:101"), wifi("192.168.8.1", "4:101"))
    }

    @Test
    fun mobileDataIsNamedByItsOperator() {
        assertEquals("cellular:43211",
            networkIdentity("cellular", "43211", emptyList(), emptyList(), "", "4:101"))
    }

    @Test
    fun anUnknownNetworkFallsBackToTheMomentaryName() {
        assertEquals("cellular:4:101",
            networkIdentity("cellular", "", emptyList(), emptyList(), "", "4:101"))
        assertEquals("wifi:4:101", networkIdentity("wifi", "", emptyList(), emptyList(), "", "4:101"))
        assertEquals("vpn:4:101",
            networkIdentity("vpn", "", listOf("10.0.0.1"), listOf("10.0.0.2"), "", "4:101"))
    }
}
