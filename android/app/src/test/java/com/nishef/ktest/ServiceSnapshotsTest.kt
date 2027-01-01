package com.nishef.ktest

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class ServiceSnapshotsTest {
    @Test
    fun aSilentTunnelIsNotCalledConnected() {
        assertEquals("Not responding", activeConnectionLabel(
            ProxyServiceSnapshot(connectionState = "connected", verifiedExitIP = "192.0.2.1", tunnelSilent = true),
            VpnServiceSnapshot()))
    }

    @Test fun proxyErrorIsObservableAndLateCollectorsReadLatest() = runBlocking {
        val previous = ProxyService.lastError
        try {
            ProxyService.lastError = null
            val update = async(start = CoroutineStart.UNDISPATCHED) {
                withTimeout(1000) { ProxyService.snapshot.first { it.lastError == "test failure" } }
            }
            ProxyService.lastError = "test failure"
            assertEquals("test failure", update.await().lastError)
            assertEquals("test failure", ProxyService.snapshot.first().lastError)
            assertEquals(ProxyService.connectionState, ProxyService.snapshot.value.connectionState)
        } finally {
            ProxyService.lastError = previous
        }
    }

    @Test fun listenerWithoutVerifiedExitIsNotConnected() {
        assertEquals("Unverified", activeConnectionLabel(
            ProxyServiceSnapshot(connectionState = "limited"), VpnServiceSnapshot()))
        assertEquals("Unverified", activeConnectionLabel(
            ProxyServiceSnapshot(connectionState = "connected"), VpnServiceSnapshot()))
    }

    @Test fun pendingExitAndFailedExitAreDistinct() {
        val proxy = ProxyServiceSnapshot(connectionState = "limited", exitCheckInProgress = true)
        assertEquals("Verifying", activeConnectionLabel(proxy, VpnServiceSnapshot()))
        assertEquals("Exit check failed", activeConnectionLabel(
            proxy.copy(exitCheckInProgress = false, exitCheckError = "timeout"), VpnServiceSnapshot()))
        assertEquals("Connected", activeConnectionLabel(
            proxy.copy(connectionState = "connected", exitCheckInProgress = false, verifiedExitIP = "192.0.2.1"),
            VpnServiceSnapshot()))
    }

    @Test fun verifiedProxyOnlyDoesNotRequireTun() {
        assertEquals("Connected", activeConnectionLabel(
            ProxyServiceSnapshot(connectionState = "connected", verifiedExitIP = "192.0.2.1"),
            VpnServiceSnapshot(state = "revoked", permissionRevoked = true)))
    }

    @Test fun oldOwnerBlocksNewSessionUntilBothCleanupsFinish() {
        val idle = ProxyServiceSnapshot()
        val vpn = VpnServiceSnapshot()
        assertTrue(canStartNativeSession(idle, vpn))
        assertFalse(canStartNativeSession(idle.copy(cleanupPending = true), vpn))
        assertFalse(canStartNativeSession(idle, vpn.copy(cleanupPending = true)))
        assertFalse(canStartNativeSession(idle, vpn.copy(state = "stopping")))
        assertTrue(canStartNativeSession(idle.copy(connectionState = "failed"), vpn.copy(state = "revoked")))
    }

    @Test fun verifiedExitDoesNotCertifyMissingRequestedTun() {
        val settings = ActiveConnectionSettings(
            ConnectionOptions.from(emptyMap<String, Any>()), "aether", "auto", true, "both", "{}")
        val proxy = ProxyServiceSnapshot(connectionState = "connected",
            verifiedExitIP = "192.0.2.1", activeSettings = settings)
        assertEquals("VPN inactive", activeConnectionLabel(proxy, VpnServiceSnapshot()))
        assertEquals("VPN active", activeConnectionLabel(proxy,
            VpnServiceSnapshot(state = "tun_running_unverified")))
    }

    @Test fun newProcessStartsWithoutRestoredConnectionProof() {
        val proxy = ProxyServiceSnapshot()
        val vpn = VpnServiceSnapshot()
        assertEquals("disconnected", proxy.connectionState)
        assertEquals("disconnected", vpn.state)
        assertTrue(proxy.verifiedExitIP.isEmpty())
        assertNull(proxy.activeSettings)
        assertEquals(0L, proxy.connectedAt)
        assertTrue(canStartNativeSession(proxy, vpn))
    }
    @Test fun legacyBothAndUnsupportedUpstreamNormalize() {
        assertEquals("vpn", normalizeCoverage("both"))
        assertEquals("proxy", normalizeCoverage("proxy"))
        assertEquals("", connectionUpstream("fast", "127.0.0.1:9050"))
        assertEquals("127.0.0.1:9050", connectionUpstream("balanced", " 127.0.0.1:9050 "))
    }

    @Test fun sniSpoofReadinessRequiresHttpsProof() {
        val settings = ActiveConnectionSettings(
            ConnectionOptions.from(emptyMap<String, Any>()), "sni-spoof", "example.org", true, "both", "{}")
        val proxy = ProxyServiceSnapshot(connectionState = "limited", activeSettings = settings)
        assertEquals("VPN inactive", activeConnectionLabel(proxy, VpnServiceSnapshot()))
        assertEquals("Unverified", activeConnectionLabel(proxy, VpnServiceSnapshot(state = "tun_running_unverified")))
        assertEquals("Unverified", activeConnectionLabel(proxy.copy(activeSettings = settings.copy(vpn = false)), VpnServiceSnapshot()))
    }

    @Test fun ipv6RequiresExplicitFamilyOrVerification() {
        assertFalse(shouldInstallIpv6("both", false))
        assertFalse(shouldInstallIpv6("ipv4", true))
        assertTrue(shouldInstallIpv6("ipv6", false))
        assertTrue(shouldInstallIpv6("both", true))
    }
}
