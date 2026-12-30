package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolsTest {
    private fun mode(id: String, available: Boolean = true) =
        ConnectionMode(id, id, "", available, "", "")

    @Test
    fun protocolsListEveryAvailableEntryOnce() {
        val items = protocolItems(
            listOf(mode("balanced"), mode("fast"), mode("aether"), mode("tor"), mode("lantern", false)),
            listOf("auto", "masque-h3", "psiphon")
        )
        assertEquals(listOf("balanced/auto", "fast/auto", "aether/auto", "aether/masque-h3", "tor/auto"),
            items.map { it.id })
        assertEquals(items.size, items.map { it.id }.toSet().size)
    }

    @Test
    fun rowsShowTheFastestMeasuredVariant() {
        val item = ProtocolItem("aether", "wireguard", "WireGuard", "", GROUP_WARP)
        fun result(method: String, rtt: Long, status: String) =
            PingResult("$method-$rtt", "aether", method, method, status, rtt, "")
        val results = listOf(result("wireguard", 90, "reachable"), result("wireguard", 40, "reachable"),
            result("masque-h2", 10, "reachable"))
        assertEquals(40L, bestPing(results, item)?.rttMs)
        assertNull(bestPing(emptyList(), item))
    }

    @Test
    fun editorFieldsMatchTheTransport() {
        assertTrue("opener" in protocolFieldKeys("masque-h3"))
        assertFalse("opener" in protocolFieldKeys("masque-h2"))
        assertTrue("fragment" in protocolFieldKeys("masque-h2"))
        assertTrue("gool_exit_loc" in protocolFieldKeys("gool-h2"))
        assertTrue(sharedMethod("auto"))
        assertFalse(sharedMethod("wireguard"))
    }
}
