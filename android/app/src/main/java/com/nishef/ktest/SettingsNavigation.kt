package com.nishef.ktest

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector

internal const val TAB_CONNECT = 0
internal const val TAB_SERVERS = 1
internal const val TAB_SUBSCRIPTIONS = 2
internal const val TAB_SETTINGS = 3

internal val appTabLabels = listOf("Home", "Servers", "Subscriptions", "Settings")

internal enum class SettingsPage(
    val title: String, val icon: ImageVector, val tint: Color, val group: Int, val parent: SettingsPage? = null,
    val lockedWhileConnected: Boolean = false
) {
    Interface("Interface", KIcons.Paint, Color(0xFF1AA9C9), 0),
    Tunnel("VPN and tunnel", KIcons.Shield, Color(0xFF0A7BFF), 0, lockedWhileConnected = true),
    Core("Core and local proxy", KIcons.Chip, Color(0xFF5E5CE6), 0),
    Share("Share internet", KIcons.Share, Color(0xFF28B34B), 0),
    SplitApps("Routing and apps", KIcons.Route, Color(0xFFF08A0B), 0, lockedWhileConnected = true),
    RouteTargets("Route targets", KIcons.Target, Color(0xFFD6336C), 0, lockedWhileConnected = true),
    Fronting("Domain fronting", KIcons.Key, Color(0xFFAF52DE), 0, lockedWhileConnected = true),
    Mux("Multiplexing", KIcons.Layers, Color(0xFF12A594), 1),
    Fragment("Anti-DPI for your servers", KIcons.Cut, Color(0xFFD9A400), 1),
    Testing("Testing and updates", KIcons.Bolt, Color(0xFF0A7BFF), 1),
    Identities("WARP identities", KIcons.Person, Color(0xFF12879E), 1, lockedWhileConnected = true),
    Speed("Speed test", KIcons.Gauge, Color(0xFFE5484D), 2),
    Tools("Network tools", KIcons.Wrench, Color(0xFF6E6E78), 2),
    About("About", KIcons.Info, Color(0xFF8E8E93), 2),
    Dns("Remote DNS", KIcons.Globe, Color(0xFF5856D6), -1, Core, lockedWhileConnected = true),
    Log("Core log", KIcons.Info, Color(0xFF8E8E93), -1, Core),
    Mtu("MTU test", KIcons.Tune, Color(0xFFD6336C), -1, Tunnel, lockedWhileConnected = true)
}
