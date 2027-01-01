package com.nishef.ktest

import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.Dp
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import com.nishef.ktest.ui.theme.Motion
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.Alignment
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.material3.Icon
import androidx.compose.ui.text.font.FontWeight
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal data class ConnectionMode(
    val id: String, val title: String, val subtitle: String, val available: Boolean,
    val limitation: String, val details: String
)

internal val nativeModes = setOf("aether", "tor", "psiphon")

internal val serverMode = ConnectionMode(SERVER_MODE, "My servers", "Servers you added", true, "", "")

internal val modes: List<ConnectionMode> by lazy {
    runCatching {
        val values = JSONObject(Mobilebridge.connectionModes()).getJSONArray("modes")
        (0 until values.length()).map { i ->
            val item = values.getJSONObject(i)
            val id = item.getString("id")
            val title = when (id) {
                "aether" -> "WARP"
                "mozilla" -> "Mozilla"
                "psiphon" -> "Psiphon"
                "lantern" -> "Lantern"
                "tor" -> "Tor"
                else -> item.getString("title")
            }
            val subtitle = when (id) {
                "psiphon" -> "Psiphon first; optional WARP-first chain"
                "tor" -> "Independent Tor with pluggable transports"
                else -> item.getString("subtitle")
            }
            ConnectionMode(id, title, subtitle, item.getBoolean("available"),
                item.optString("limitation"), item.optString("details"))
        } + serverMode
    }.getOrElse {
        listOf(ConnectionMode("balanced", "Balanced", "Connection catalog unavailable", false,
            "Cannot read the Go engine's mode definitions.", ""))
    }
}

internal enum class LinkState { Idle, Connecting, Disconnecting, Active, Unavailable }

@Composable
internal fun ConnectScreen(
    activeMode: ConnectionMode, state: LinkState, look: ConnectLook, status: JSONObject,
    exitReport: String, exitBusy: Boolean, exitError: String,
    servicePhase: String, connectedAt: Long,
    upstream: String,
    error: String?, onDismissError: () -> Unit,
    connectBlocked: Boolean,
    routeReport: JSONObject?, checkingRoute: Boolean, onCheckRoute: () -> Unit,
    coverage: String, vpnActive: Boolean, vpnReport: JSONObject, ipv6RouteInstalled: Boolean,
    destinationFamily: String,
    onCopy: (String) -> Unit, firstScreen: Dp, onPower: () -> Unit,
    serverTitle: String, serverSubtitle: String, serverPing: Long, blockedReason: String, systemVpn: Boolean, shared: CoreOptions,
    onServers: () -> Unit, onShare: () -> Unit
) {
    val locked = state == LinkState.Active || state == LinkState.Connecting || state == LinkState.Disconnecting || connectBlocked
    val verifiedExit = remember(exitReport) { runCatching { JSONObject(exitReport) }.getOrNull() }
    val active = state == LinkState.Active
    val preferences = LocalContext.current.getSharedPreferences("ktest_android", Context.MODE_PRIVATE)
    val fastExits = listOfNotNull(
        "WARP".takeIf { preferences.getBoolean("fast_use_warp", true) },
        "Tor".takeIf { preferences.getBoolean("fast_use_tor", false) }
    ).joinToString(" or ").ifEmpty { null }
    val traffic by ProxyService.traffic.collectAsStateWithLifecycle()
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.padding(start = 4.dp)) { ScreenTitle("KTest", "") }
        AnimatedVisibility(error != null, enter = fadeIn(Motion.smooth()) + expandVertically(Motion.bouncy()),
            exit = fadeOut(Motion.smooth(0.2f)) + shrinkVertically(Motion.smooth())) {
            Banner(error.orEmpty(), Tone.Danger, onDismissError)
        }
        val markHeight = (firstScreen - 430.dp).coerceIn(130.dp, 250.dp)
        val slack = (firstScreen - markHeight - 400.dp).coerceIn(12.dp, 70.dp)
        Column(Modifier.padding(top = slack * 0.55f, bottom = slack * 0.3f)) {
            val style = HomeLook.of(preferences.getString(HomeLook.PREFERENCE, null))
            ConnectHero(style, verifiedExit?.optString("country").orEmpty(), serverTitle, state, look, coverage != "proxy", servicePhase, status.optString("detail"), connectedAt, connectBlocked,
                if (style == HomeLook.Flag) (markHeight - 64.dp).coerceAtLeast(120.dp) else markHeight, onPower)
        }
        if (blockedReason.isNotBlank() && !active) Note(blockedReason, Tone.Warn)
        ServerCard(serverTitle, serverSubtitle, serverPing, locked, onServers)
        if (systemVpn) Note("Android carries this IKEv2 connection itself, so its traffic is not counted here and sharing is off.")
        else TrafficCards(if (active) traffic else TrafficSample(traffic.down, traffic.up))
        if (!systemVpn) SharedCard(shared, active, onShare)
        status.optString("lan_error").takeIf { active && it.isNotBlank() }?.let { Note(it, Tone.Danger) }
        if (activeMode.id == "sni-spoof") {
            Note("SNI Spoof keeps your ISP address. Only TCP is supported.", Tone.Warn)
        }
        val trouble = error != null || (active && exitError.isNotBlank())
        if (!active || trouble) NetworkReachNotice(trouble)
        PublicIpPanel(active, destinationFamily, !locked || active, verifiedExit, exitBusy, exitError)
        if (active && !systemVpn) {
            val exitNames = when {
                upstream.isNotBlank() -> null
                activeMode.id == "fast" -> fastExits
                activeMode.id == "balanced" -> "WARP, Psiphon or Tor"
                else -> null
            }
            SiteCheckPanel(routeReport, checkingRoute, exitNames, onCheckRoute)
            ConnectionDetails(status, verifiedExit, coverage, vpnActive, vpnReport, ipv6RouteInstalled)
            EndpointsPanel(status, onCopy)
        }
        if (coverage == "proxy") UsagePanel()
    }
}

@Composable
private fun SharedCard(shared: CoreOptions, active: Boolean, onOpen: () -> Unit) {
    var address by remember { mutableStateOf("") }
    if (shared.lan) WhileVisible {
        while (true) {
            address = withContext(Dispatchers.IO) { sharedAddresses().firstOrNull().orEmpty() }
            delay(5_000L)
        }
    }
    Panel(onClick = onOpen) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ColorTile(KIcons.Share, androidx.compose.ui.graphics.Color(0xFF28B34B))
            Spacer(Modifier.width(13.dp))
            Column(Modifier.weight(1f)) {
                Text(when {
                    !shared.lan -> "Share this connection"
                    active -> "Sharing with this network"
                    else -> "Sharing starts when you connect"
                }, color = K.text, fontSize = 16.sp,
                    fontWeight = FontWeight.Medium)
                Text(when {
                    !shared.lan -> "Off. Other devices can use it over Wi-Fi or hotspot"
                    address.isBlank() -> "No Wi-Fi or hotspot"
                    else -> "$address:${shared.lanPort}"
                }, color = K.muted, fontSize = 14.sp)
            }
            Icon(KIcons.ChevronRight, null, tint = K.muted, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun NetworkReachNotice(trouble: Boolean) {
    var reach by remember { mutableStateOf("open") }
    key(trouble) {
        WhileVisible {
            while (true) {
                reach = withContext(Dispatchers.IO) { Mobilebridge.networkReach() }
                delay(if (reach == "open") 120_000L else 20_000L)
            }
        }
    }
    val cut = "International internet is cut on this network: only Iranian sites answer. " +
        "KTest's connections will most likely fail until it returns."
    when (reach) {
        "national" -> Note(cut, Tone.Danger)
        "national-dns" -> Note("$cut DNS still reaches abroad, so only a DNS tunnel with your own " +
            "server may work. KTest does not include one.", Tone.Danger)
        "offline" -> Note("Nothing answers on this network, not even Iranian sites.", Tone.Warn)
    }
}

@Composable
private fun ConnectionDetails(
    status: JSONObject, verifiedExit: JSONObject?, coverage: String, vpnActive: Boolean,
    vpnReport: JSONObject, ipv6RouteInstalled: Boolean
) {
    var open by rememberSaveable { mutableStateOf(false) }
    Panel {
        MenuDisclosure("Connection details", open,
            status.optString("method").ifBlank { "Transport and session counters" }, { open = !open }) {
            status.optString("method").takeIf { it.isNotBlank() }?.let { KeyValue("Transport", it) }
            verifiedExit?.optString("country")?.takeIf { it.isNotBlank() }?.let {
                KeyValue("Verified exit country", countryLabel(it))
            }
            status.optString("tls_summary").takeIf { it.isNotBlank() }?.let { KeyValue("Handshake", it) }
            status.optString("dns_policy").takeIf { it.isNotBlank() }?.let { KeyValue("DNS", it) }
            if (status.optInt("tcp_attempts") > 0 || status.optInt("udp_associations") > 0) {
                KeyValue("TCP sessions", "${status.optInt("tcp_attempts")} · ${status.optInt("tcp_failures")} failed")
                KeyValue("UDP sessions", "${status.optInt("udp_associations")} · ${status.optInt("udp_failures")} failed")
            }
            val directIpv6 = status.optLong("direct_ipv6")
            val directIpv4 = status.optLong("direct_ipv4")
            if (directIpv6 + directIpv4 > 0) {
                KeyValue("Direct TCP by family", "$directIpv6 IPv6 · $directIpv4 IPv4")
            }
            val quicDirect = status.optInt("quic_direct")
            val quicOtherEdge = status.optInt("quic_other_edge")
            val quicToTcp = status.optInt("quic_to_tcp")
            if (quicDirect + quicOtherEdge + quicToTcp > 0) {
                KeyValue("Direct QUIC", "$quicDirect direct · $quicOtherEdge other address · $quicToTcp sent to TCP")
            }
            if (coverage != "proxy" && vpnActive) {
                Hairline()
                ActivePacketDetails(vpnReport, ipv6RouteInstalled)
            }
        }
    }
}

@Composable
internal fun ActivePacketDetails(report: JSONObject, ipv6RouteInstalled: Boolean, showEngine: Boolean = true) {
    if (!report.optBoolean("active")) {
        Note("Packet adapter status is not confirmed.", Tone.Warn)
        return
    }
    if (showEngine) KeyValue("Packet engine", report.optString("packet_adapter").ifBlank { "Not reported" })
    report.optString("packet_selection").takeIf { it.isNotBlank() }?.let { KeyValue("Selection", it) }
    report.optString("packet_route").takeIf { it.isNotBlank() }?.let { KeyValue("Packet route", it) }
    report.optString("dns_policy").takeIf { it.isNotBlank() }?.let { KeyValue("DNS policy", it) }
    if (report.has("domain_inspection")) {
        KeyValue("TUN domain inspection", if (report.optBoolean("domain_inspection")) "Enabled" else "Off · original destination")
    }
    val family = report.optString("destination_family")
    if (family.isNotBlank()) {
        KeyValue("Destination policy", when (family) {
            "ipv4" -> "IPv4 only"
            "ipv6" -> "IPv6 only"
            "both" -> "IPv4 + IPv6"
            else -> family
        })
    }
    KeyValue("IPv6 route", when {
        ipv6RouteInstalled -> "Installed"
        family == "ipv4" -> "Not requested"
        else -> "Not installed"
    })
    report.optInt("mtu").takeIf { it > 0 }?.let { KeyValue("MTU", "$it bytes") }
    report.optInt("recovery_limit").takeIf { it > 0 }?.let {
        KeyValue("Recovery budget used", "${report.optInt("recovery_used")} / $it")
    }
    report.optString("fallback_reason").takeIf { it.isNotBlank() }?.let { Note(it, Tone.Warn) }
    Note("Underlying network follows Android. Packet readiness does not independently verify device traffic.")
}

internal fun flagOf(country: String): String =
    if (country.length != 2 || !country.all { it in 'A'..'Z' }) "🌐"
    else String(Character.toChars(0x1F1E6 + (country[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (country[1] - 'A')))
