package com.nishef.ktest

import androidx.compose.ui.graphics.vector.ImageVector

internal const val TAB_CONNECT = 0
internal const val TAB_PROTOCOLS = 1
internal const val TAB_TOOLS = 2
internal const val TAB_SETTINGS = 3

internal val appTabLabels = listOf("Connect", "Protocols", "Tools", "Settings")

internal enum class SettingsPage(val title: String, val detail: String) {
    SplitApps("Split tunneling", "Choose apps, domains and addresses that skip the VPN"),
    RouteTargets("Route targets", "Sites checked and preferred by routing"),
    Dns("DNS", "Resolver and ad blocking"),
    ProxyPorts("Local proxy ports", "SOCKS5 and HTTP"),
    Fronting("Domain fronting", "Local certificate, browsers only"),
    Identities("WARP identities", "Registration, backup and restore"),
    About("About", "Updates, core integrity, privacy and licenses");

    val icon: ImageVector
        get() = when (this) {
            SplitApps, RouteTargets, ProxyPorts -> KIcons.Route
            Dns -> KIcons.Globe
            Fronting, Identities -> KIcons.Key
            About -> KIcons.Info
        }
}
