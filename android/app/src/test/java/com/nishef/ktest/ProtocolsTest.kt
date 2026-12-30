package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
    fun rowsReportTheRealTestOutcome() {
        assertEquals("120 ms", TestResult(true, 120, "DE", "").badge)
        assertEquals("Works", TestResult(true, -1, "", "").badge)
        assertEquals("Failed", TestResult(false, -1, "", "").badge)
        assertEquals("Works · 120 ms · exit DE", TestResult(true, 120, "DE", "").summary)
        assertEquals("Failed", TestResult(false, -1, "", "timeout").summary)
    }

    @Test
    fun testsUseTheMethodThatConnectWouldUse() {
        fun item(mode: String, method: String) = ProtocolItem(mode, method, mode, "", GROUP_OTHER)
        assertEquals("masque-h3", testMethod(item("aether", "masque-h3"), "wireguard"))
        assertEquals("auto", testMethod(item("fast", "auto"), "anything"))
        assertEquals("DE", testMethod(item("lantern", "auto"), "DE"))
        assertEquals("auto", testMethod(item("tor", "auto"), null))
        assertEquals("", testMethod(item("sni-spoof", ""), "auto"))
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
