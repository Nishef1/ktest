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
    val exitCheckInProgress: Boolean = false
)

internal data class VpnServiceSnapshot(
    val state: String = "disconnected",
    val lastError: String? = null,
    val ipv6RouteInstalled: Boolean = false
)
