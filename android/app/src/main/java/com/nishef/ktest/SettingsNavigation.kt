package com.nishef.ktest

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector

internal const val TAB_CONNECT = 0
internal const val TAB_PROTOCOLS = 1
internal const val TAB_TOOLS = 2
internal const val TAB_SETTINGS = 3

internal val appTabLabels = listOf("Connect", "Protocols", "Tools", "Settings")

internal enum class SettingsPage(val title: String, val detail: String) {
    SplitApps("Split tunneling", "Apps and sites that skip the VPN"),
    RouteTargets("Route targets", "Sites KTest checks and favors"),
    Dns("DNS", "Resolver and ad blocking"),
    Mtu("MTU test", "Largest packet this network carries"),
    ProxyPorts("Local proxy ports", "SOCKS5 and HTTP"),
    Fronting("Domain fronting", "Local certificate, browsers only"),
    Identities("WARP identities", "Registration, backup and restore"),
    About("About", "Updates, core integrity, privacy and licenses");

    val icon: ImageVector
        get() = when (this) {
            SplitApps -> KIcons.Route
            RouteTargets -> KIcons.Target
            ProxyPorts -> KIcons.Ethernet
            Dns -> KIcons.Globe
            Mtu -> KIcons.Tune
            Fronting -> KIcons.Key
            Identities -> KIcons.Person
            About -> KIcons.Info
        }

    val tint: Color
        get() = when (this) {
            SplitApps -> Color(0xFF007AFF)
            RouteTargets -> Color(0xFF34A853)
            Dns -> Color(0xFF5856D6)
            ProxyPorts -> Color(0xFFE8810C)
            Mtu -> Color(0xFFD6336C)
            Fronting -> Color(0xFFAF52DE)
            Identities -> Color(0xFF12879E)
            About -> Color(0xFF8E8E93)
        }
}
