package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AetherQuickTuningTest {
    @Test
    fun serverNameIsAvailableForAutoAndMasqueButNotWireGuard() {
        for (method in listOf("auto", "masque-h2", "masque-h3", "gool-h2", "mim-h3")) {
            assertTrue(method, aetherQuickControls(method).serverName)
        }
        for (method in listOf("", "wireguard", "wiw", "invalid-h3")) {
            assertFalse(method, aetherQuickControls(method).serverName)
        }
    }

    @Test
    fun openerIsOnlyAvailableForExplicitSupportedHttp3Methods() {
        for (method in listOf("masque-h3", "gool-h3", "mim-h3")) {
            assertTrue(method, aetherQuickControls(method).opener)
        }
        for (method in listOf("auto", "masque-h2", "gool-h2", "wireguard", "invalid-h3")) {
            assertFalse(method, aetherQuickControls(method).opener)
        }
    }

    @Test
    fun savingQuickFieldsNormalizesServerNamesAndKeepsUneditableValues() {
        val saved = AetherQuickValues("auto", "quic-v2")
        assertEquals(AetherQuickValues("www.chess.com,example.com", "quic-v2"),
            saved.withEdits("  WWW.CHESS.COM, example.com  ", null))
        assertEquals(AetherQuickValues("auto", "stun"), saved.withEdits(null, " STUN "))
        assertEquals(AetherQuickValues("auto", "quic-v2"), saved.withEdits("  ", null))
    }

    @Test
    fun defaultMultiSniUsesWhitelistedIpv4Names() {
        assertEquals("chatgpt.com,www.chess.com,cloudflareinsights.com", DefaultMasqueMultiSni)
        assertFalse(DefaultMasqueMultiSni.contains("www.cloudflare.com"))
    }

    @Test
    fun quickSaveDoesNotOverwriteAnUnrelatedAdvancedDraft() {
        assertEquals("new", refreshAetherQuickDraft("old", "old", "new"))
        assertEquals("draft", refreshAetherQuickDraft("draft", "old", "new"))
    }
}
