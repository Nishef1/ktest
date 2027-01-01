package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ServersTest {
    private val groups = parseServerGroups("""[
        {"id":"manual","name":"My servers","servers":[{"id":"a","name":"One","country":"DE","detail":"VLESS","address":"1.2.3.4"}]},
        {"id":"g1","name":"Sub","url":"https://example.com/s","updated":1000,"skipped":2,
         "servers":[{"id":"b","name":"","detail":"Trojan","address":"example.com"},{"id":"a","name":"One","detail":"VLESS","address":"1.2.3.4"}]}
    ]""")
    private val items = listOf(
        ProtocolItem("balanced", "auto", "Balanced", "", GROUP_SMART),
        ProtocolItem("aether", "wireguard", "WireGuard", "", GROUP_WARP),
        ProtocolItem("mozilla", "auto", "Mozilla", "", GROUP_OTHER)
    )

    @Test fun groupsAreRead() {
        assertEquals(listOf("manual", "g1"), groups.map { it.id })
        assertEquals("2 servers · updated 2 h ago", groupSummary(groups[1], 1000L + 7300L))
        assertEquals("1 server", groupSummary(groups[0], 5L))
    }

    @Test fun everyRowKeyIsUniqueInEveryFilter() {
        for (filter in listOf("", FILTER_KTEST, FILTER_MOZILLA, "manual", "g1")) {
            val keys = serverRows(filter, items, listOf("DE", "US"), groups, emptyMap(), false).map { it.key }
            assertEquals(filter, keys.size, keys.toSet().size)
            assertTrue(filter, keys.isNotEmpty())
        }
    }

    @Test fun automaticBelongsToTheShownGroup() {
        assertEquals("auto:g1", serverRows("g1", items, emptyList(), groups, emptyMap(), false).first().method)
        assertEquals("auto", serverRows("", items, emptyList(), groups, emptyMap(), false).first().method)
        assertEquals("balanced", serverRows("", items, emptyList(), emptyList(), emptyMap(), false).first().mode)
    }

    @Test fun exactlyOneRowIsSelected() {
        val rows = serverRows("", items, listOf("DE"), groups, emptyMap(), false)
        for ((mode, method) in listOf("balanced" to "auto", "aether" to "wireguard", "mozilla" to "auto", "mozilla" to "DE",
            "mozilla" to "FR", SERVER_MODE to "a", SERVER_MODE to "auto")) {
            assertEquals("$mode $method", 1, rows.count { rowSelected(it, mode, method, listOf("DE")) })
        }
    }

    @Test fun pingOrderPutsFailuresLast() {
        val servers = listOf("x", "y", "z").map { CustomServer(it, it, "", "", "") }
        assertEquals(listOf("y", "z", "x"), sortedByPing(servers, mapOf("x" to -1L, "y" to 40L)).map { it.id })
    }

    @Test fun theBestPingOfEveryGroupComesFirst() {
        val own = listOf(ServerGroup("g1", "A", "", 0L, 0, listOf(CustomServer("x", "x", "", "", ""), CustomServer("y", "y", "", "", ""))),
            ServerGroup("g2", "B", "", 0L, 0, listOf(CustomServer("z", "z", "", "", ""))))
        val rows = serverRows("", emptyList(), emptyList(), own, mapOf("x" to 900L, "y" to -1L, "z" to 40L), true).filter { it.server != null }
        assertEquals(listOf("z", "x", "y"), rows.map { it.method })
        assertEquals(listOf("g2", "g1", "g1"), rows.map { it.group })
    }

    @Test fun pingColorsFollowTheRange() {
        assertEquals(listOf(PingRange.Failed, PingRange.Fast, PingRange.Medium, PingRange.Slow), listOf(-1L, 800L, 2000L, 2001L).map(::pingRange))
    }

    @Test fun nothingIsDeletedWhenTheWholeTestFailed() {
        assertEquals(listOf("x"), serversToDelete(listOf("x", "y"), mapOf("x" to -1L, "y" to 5L)))
        assertEquals(emptyList<String>(), serversToDelete(listOf("x", "y"), mapOf("x" to -1L, "y" to -1L)))
    }

    @Test fun pingsSurviveSaving() {
        assertEquals(mapOf("a" to 12L, "b" to -1L), parsePings("a:12,b:-1,broken,c:x"))
        assertEquals(emptyMap<String, Long>(), parsePings(""))
    }

    @Test fun coreOptionsSurviveSaving() {
        val changed = CoreOptions(sniffing = false, lan = true, lanPort = 12345, lanUser = "u", hosts = "a.com:1.1.1.1", mux = true, antiDpi = true)
        assertEquals(changed, CoreOptions.parse(changed.json()))
        assertEquals(CoreOptions(), CoreOptions.parse(null))
        assertEquals(CoreOptions(), CoreOptions.parse("broken"))
        assertFalse(changed.sharesLike(CoreOptions()))
        val protected = CoreOptions.withPassword(CoreOptions())
        assertTrue(protected.lanAuth && protected.lanUser.isNotBlank() && protected.lanPassword.length == 8)
        assertNotEquals(protected.lanPassword, CoreOptions.withPassword(CoreOptions()).lanPassword)
    }

    @Test fun sharedAddressIsNeverTheVpnOrMobileOne() {
        val found = listOf("tun0" to "10.0.0.2", "rmnet_data1" to "10.9.9.9", "ap0" to "192.168.43.1", "wlan0" to "192.168.1.5")
        assertEquals(listOf("192.168.1.5", "192.168.43.1"), rankSharedAddresses(found))
    }

    @Test fun chainChoicesNeverLeadBackOrBreakUdp() {
        val servers = listOf(
            CustomServer("a", "A", "", "VLESS", "", via = "b", protocol = "vless"), CustomServer("b", "B", "", "VLESS", "", protocol = "vless"),
            CustomServer("w", "W", "", "WireGuard", "", protocol = "wireguard"), CustomServer("s", "S", "", "SSH", "", protocol = "ssh"),
            CustomServer("i", "I", "", "IKEv2", "", protocol = IKEV2)
        )
        val forB = chainChoices("b", servers).map { it.via }
        assertFalse("a" in forB || "b" in forB || "i" in forB)
        assertTrue("w" in forB && "s" in forB && "mode:psiphon/auto" in forB)
        val forW = chainChoices("w", servers).map { it.via }
        assertFalse("s" in forW || "mode:tor/auto" in forW)
        assertTrue(chainChoices(MOZILLA_CHAIN, servers).none { it.via.startsWith("mode:") })
        assertEquals("VLESS · through B", serverDetail(servers[0], servers))
        assertEquals("Psiphon", chainTitle("mode:psiphon/auto", servers))
    }

    @Test fun mozillaPingsAreTestedApartAndSorted() {
        val batches = testBatches((1..17).map { "s$it" } + listOf("mozilla/DE", "mozilla/US"))
        assertEquals(listOf(16, 1, 2), batches.map { it.size })
        val rows = serverRows(FILTER_MOZILLA, items, listOf("DE", "US", "FR"), groups, mapOf("mozilla/US" to 30L, "mozilla/DE" to -1L), true)
        assertEquals(listOf("auto", "US", "FR", "DE"), rows.map { it.method })
    }

    @Test fun qrCodesReadBack() {
        val text = "ssh://user:pass@203.0.113.9:22#Böx"
        val code = qrPixels(text)!!
        val scale = 6
        val size = code.size * scale
        val large = IntArray(size * size) { code.pixels[(it / size / scale) * code.size + (it % size) / scale] }
        assertEquals(text, readQr(size, size, large))
        assertEquals(null, readQr(40, 40, IntArray(1600) { -1 }))
    }

    @Test fun speedIsReadable() {
        assertEquals(listOf("0.00", "3.21", "45.7", "320"), listOf(0.0, 3.214, 45.67, 320.4).map(::speedText))
        assertEquals(0f, speedShare(0.0))
        assertEquals(1f, speedShare(5000.0))
    }
}
