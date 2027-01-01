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

    @Test fun nothingIsDeletedWhenTheWholeTestFailed() {
        assertEquals(listOf("x"), serversToDelete(listOf("x", "y"), mapOf("x" to -1L, "y" to 5L)))
        assertEquals(emptyList<String>(), serversToDelete(listOf("x", "y"), mapOf("x" to -1L, "y" to -1L)))
    }

    @Test fun pingsSurviveSaving() {
        assertEquals(mapOf("a" to 12L, "b" to -1L), parsePings("a:12,b:-1,broken,c:x"))
        assertEquals(emptyMap<String, Long>(), parsePings(""))
    }

    @Test fun coreOptionsSurviveSaving() {
        val changed = CoreOptions(sniffing = false, lan = true, lanPort = 12345, lanUser = "u", hosts = "a.com:1.1.1.1", mux = true)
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
}
