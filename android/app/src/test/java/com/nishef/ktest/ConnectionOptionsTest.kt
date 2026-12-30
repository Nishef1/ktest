package com.nishef.ktest

import org.junit.Assert.*
import org.junit.Test

class ConnectionOptionsTest {
    @Test fun iranDirectDefaultsOnButRespectsExplicitChoice() {
        assertTrue(ConnectionOptions.from(emptyMap<String, Any>()).iranDirect)
        assertFalse(ConnectionOptions.from(mapOf("iran_direct" to false)).iranDirect)
    }

    @Test fun splitAppPolicyKeepsSelfOutsideAndRejectsEmptyInclude() {
        val self = "com.nishef.ktest"
        val app = "com.example.browser"
        assertEquals(setOf(self), vpnAppPolicy("all", setOf(app), self).packages)
        assertEquals(setOf(self, app), vpnAppPolicy("exclude", setOf(app), self).packages)
        assertEquals(VpnAppPolicy(true, setOf(app)), vpnAppPolicy("include", setOf(self, app), self))
        assertTrue(runCatching { vpnAppPolicy("include", setOf(self), self) }.isFailure)
        assertTrue(runCatching { vpnAppPolicy("invalid", setOf(app), self) }.isFailure)
    }


    @Test fun defaultsKeepAetherDirectAndNativeFastOptional() {
        val options = ConnectionOptions.from(emptyMap<String, Any>())
        assertEquals("auto", options.fingerprint)
        assertEquals("auto", options.sni)
        assertEquals("auto", options.fragmentation)
        assertEquals(ConnectionOptions.DEFAULT_DNS, options.dns)
        assertEquals("", ConnectionOptions.from(mapOf("dns_override" to "")).dns)
        assertEquals("", options.psiphonRegion)
        assertEquals(10808, options.socksPort)
        assertEquals(10809, options.httpPort)
        assertFalse(options.fronting)
        assertFalse(options.viaFast("aether"))
        assertTrue(options.viaFast("psiphon"))
        assertTrue(options.viaFast("tor"))
        assertFalse(options.viaFast("mozilla"))
        assertTrue(ConnectionOptions.from(mapOf("mozilla_via_fast" to true)).viaFast("mozilla"))
        assertFalse(options.viaFast("sni-spoof"))
    }

    @Test fun snapshotIsIndependentOfSubsequentPreferenceEdits() {
        val saved = mutableMapOf<String, Any>(
            "dns_override" to "9.9.9.9",
            "aether_fingerprint" to "chrome",
            "aether_via_fast" to true,
            "native_via_fast" to false,
            "psiphon_region" to "DE",
            "listener_socks_port" to 11080
        )
        val active = ConnectionOptions.from(saved)
        saved["dns_override"] = ""
        saved["psiphon_region"] = "US"
        saved["aether_via_fast"] = false
        val next = ConnectionOptions.from(saved)
        assertEquals("9.9.9.9", active.dns)
        assertEquals("DE", active.psiphonRegion)
        assertTrue(active.viaFast("aether"))
        assertFalse(active.viaFast("tor"))
        assertEquals(11080, active.socksPort)
        assertEquals("", next.dns)
        assertEquals("US", next.psiphonRegion)
        assertFalse(next.viaFast("aether"))
    }
    @Test fun modernTransportSettingsArePartOfSnapshot() {
        val opts = ConnectionOptions.from(mapOf(
            "aether_handshake_via" to "DE",
            "aether_nat64" to "GB",
            "aether_h3_opener" to "stun",
            "aether_gool_exit_loc" to "GB"
        ))
        assertEquals("DE", opts.handshakeVia)
        assertEquals("GB", opts.nat64)
        assertEquals("stun", opts.h3Opener)
        assertEquals("GB", opts.goolExitLoc)
        assertEquals("auto", ConnectionOptions.from(emptyMap<String, Any>()).goolExitLoc)
        assertEquals("off", ConnectionOptions.from(emptyMap<String, Any>()).handshakeVia)
    }
}
