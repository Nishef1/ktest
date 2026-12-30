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
    fun partlyOpenAndUnansweredRoutesAreNamed() {
        val media = listOf(
            MediaPlatform("X", listOf(MediaItem("video", "open", ""), MediaItem("photo", "unknown", ""))),
            MediaPlatform("Telegram", listOf(MediaItem("chat", "open", ""), MediaItem("photo", "blocked", "")))
        )
        val result = TestResult(true, 90, "", "", media = media)
        assertEquals(listOf("Telegram"), result.closed)
        assertEquals("Works · 90 ms · not fully open: Telegram", result.summary)
        assertEquals("No answer", TestResult(false, -1, "", "", timedOut = true).badge)
        assertEquals("Skipped", TestResult(false, -1, "", "", skipped = true).badge)
    }

    @Test
    fun aBatchDoesNotRepeatWhatItAlreadyKnows() {
        fun item(mode: String, method: String) = ProtocolItem(mode, method, mode, "", GROUP_OTHER)
        val works = TestResult(true, 50, "", "")
        val fails = TestResult(false, -1, "", "")
        assertEquals(works, resultWithoutTesting(item("fast", "auto"), mapOf("balanced/auto" to works)))
        assertTrue(resultWithoutTesting(item("aether", "gool-h2"), mapOf("aether/masque-h2" to fails))!!.skipped)
        assertEquals(null, resultWithoutTesting(item("aether", "gool-h2"), mapOf("aether/masque-h2" to works)))
        assertEquals(null, resultWithoutTesting(item("aether", "gool-h2"),
            mapOf("aether/masque-h2" to fails.copy(skipped = true))))
        assertEquals(null, resultWithoutTesting(item("aether", "wiw"), emptyMap()))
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

    @Test
    fun optimizeShowsHowFarItIs() {
        assertEquals(0f, optimizeFraction("Setting 1 of up to 8 · MASQUE H2")!!, 0.001f)
        assertEquals(0.5f, optimizeFraction("Setting 5 of up to 8 · opening sites and measuring speed")!!, 0.001f)
        assertEquals(null, optimizeFraction("Preparing verified candidates"))
    }

    @Test
    fun optimizeSummarySaysWhenSpeedIsUnknown() {
        val outcome = OptimizeOutcome(found = true, route = "MASQUE H2", settings = "chrome", latencyMs = 90)
        assertEquals("MASQUE H2 · chrome · 90 ms · speed not measured", outcome.summary)
        assertEquals("MASQUE H2 · chrome · 90 ms · 300 KiB/s down, 40 KiB/s up",
            outcome.copy(downKiBs = 300, upKiBs = 40).summary)
    }
}
