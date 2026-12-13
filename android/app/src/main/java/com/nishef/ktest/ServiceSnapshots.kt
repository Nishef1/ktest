package com.nishef.ktest

// Immutable process-local state. Both Android services share the app process.
// Observing snapshots performs no network work.
internal data class ProxyServiceSnapshot(
    val destinationFamily: String = "both",
    val lastError: String? = null,
    val connectionState: String = "disconnected",
    val connectedAt: Long = 0L,
    val verifiedExitIP: String = "",
    val verifiedExitCountry: String = "",
    val verifiedExitReport: String = "",
    val exitCheckError: String = "",
    val exitCheckInProgress: Boolean = false,
    val activeSettings: ActiveConnectionSettings? = null,
    val cleanupPending: Boolean = false
)

internal data class ActiveConnectionSettings(
    val options: ConnectionOptions,
    val mode: String,
    val requestedMethod: String,
    val vpn: Boolean,
    val family: String,
    val coreReport: String,
    val requestedCoverage: String = if (vpn) "vpn" else "proxy",
    val requestedUpstream: String = ""
)

internal data class VpnServiceSnapshot(
    val state: String = "disconnected",
    val lastError: String? = null,
    val ipv6RouteInstalled: Boolean = false,
    val capabilityReport: String = "",
    val permissionRevoked: Boolean = false,
    val cleanupPending: Boolean = false
)


/** Display only verified facts; a local listener alone is not Internet proof. */
internal fun activeConnectionLabel(proxy: ProxyServiceSnapshot, vpn: VpnServiceSnapshot): String = when {
    proxy.activeSettings?.vpn == true && vpn.state != "tun_running_unverified" -> "VPN inactive"
    proxy.activeSettings?.mode == "serverless" && proxy.connectionState in setOf("connected", "limited") -> "Serverless ready"
    proxy.verifiedExitIP.isBlank() && proxy.exitCheckInProgress -> "Verifying"
    proxy.verifiedExitIP.isBlank() && proxy.exitCheckError.isNotBlank() -> "Exit check failed"
    proxy.connectionState != "connected" || proxy.verifiedExitIP.isBlank() -> "Unverified"
    proxy.activeSettings?.vpn == true -> "VPN active"
    else -> "Connected"
}


/** Never admit new native work until both previous owners have released resources. */
internal fun canStartNativeSession(proxy: ProxyServiceSnapshot, vpn: VpnServiceSnapshot): Boolean =
    !proxy.cleanupPending && !vpn.cleanupPending &&
        proxy.connectionState in setOf("disconnected", "failed") &&
        vpn.state in setOf("disconnected", "failed", "revoked")


// VPN mode has always exposed loopback SOCKS/HTTP as well; legacy Both is
// the same data path. Keep persisted values backwards compatible.
internal fun normalizeCoverage(value: String?): String = if (value == "proxy") "proxy" else "vpn"

internal fun connectionUpstream(mode: String, value: String): String =
    if (mode in setOf("balanced", "aether")) value.trim() else ""

internal fun shouldInstallIpv6(family: String, serverless: Boolean, verifiedIpv6: Boolean): Boolean =
    family == "ipv6" || (family == "both" && (serverless || verifiedIpv6))
