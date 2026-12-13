package com.nishef.ktest

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal data class ConnectionMode(
    val id: String, val title: String, val subtitle: String, val available: Boolean,
    val limitation: String, val details: String
)

internal val nativeModes = setOf("aether", "tor", "psiphon", "serverless")

// The Go catalog retains stable CLI labels and transport policies.
// Android uses shorter display labels while preserving exact mode IDs.
internal val modes: List<ConnectionMode> by lazy {
    runCatching {
        val values = JSONObject(Mobilebridge.connectionModes()).getJSONArray("modes")
        (0 until values.length()).map { i ->
            val item = values.getJSONObject(i)
            val id = item.getString("id")
            val title = when (id) {
                "aether" -> "Aether (WARP)"
                "psiphon" -> "Psiphon"
                "tor" -> "Tor"
                else -> item.getString("title")
            }
            val subtitle = when (id) {
                "psiphon" -> "Standalone CDN first; optional WARP-first chain"
                "tor" -> "Independent Tor; optional local anti-DPI"
                else -> item.getString("subtitle")
            }
            val details = when (id) {
                "psiphon" -> "Psiphon Auto uses CDN directly by default, without WARP keys. Choose WARP first in Connection method to try the chain when its keys exist. Local Fast anti-DPI is a separate optional carrier; each successful exit must be verified."
                "tor" -> "Tor runs independently and needs no WARP key. Fast anti-DPI is an optional local first hop, not Aether."
                else -> item.optString("details")
            }
            ConnectionMode(id, title, subtitle, item.getBoolean("available"),
                item.optString("limitation"), details)
        }
    }.getOrElse {
        listOf(ConnectionMode("balanced", "Balanced", "Connection catalog unavailable", false,
            "Cannot read the Go engine's mode definitions.", ""))
    }
}

internal enum class LinkState { Idle, Connecting, Disconnecting, Active, Unavailable }

@Composable
internal fun ConnectScreen(
    activeMode: ConnectionMode, state: LinkState, status: JSONObject,
    exitReport: String, exitBusy: Boolean, exitError: String,
    servicePhase: String, connectedAt: Long,
    upstream: String, onUpstream: (String) -> Unit,
    nativeMethod: String, onNativeMethod: (String) -> Unit,
    error: String?, onDismissError: () -> Unit,
    routePlan: RoutePlanState, connectBlocked: Boolean, scanBusy: Boolean, canTestRoutes: Boolean,
    onTestRoutes: () -> Unit, onCancelRouteTest: () -> Unit,
    routeReport: JSONObject?, checkingRoute: Boolean, onCheckRoute: () -> Unit,
    coverage: String, vpnActive: Boolean, vpnReport: JSONObject, ipv6RouteInstalled: Boolean, onCoverage: (String) -> Unit,
    destinationFamily: String, onDestinationFamily: (String) -> Unit,
    onMode: (String) -> Unit, onPower: () -> Unit, onCopy: (String) -> Unit
) {
    val locked = state == LinkState.Active || state == LinkState.Connecting || state == LinkState.Disconnecting || routePlan.busy || connectBlocked
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        // Connection is the primary action; keep it above network diagnostics
        // on compact phones so the user need not scroll before connecting.
        val verifiedExit = remember(exitReport) { runCatching { JSONObject(exitReport) }.getOrNull() }
        val exitConfirmed = state == LinkState.Active && !verifiedExit?.optString("ip").isNullOrBlank()
        Hero(activeMode, state, status, upstream, coverage, vpnActive, exitConfirmed, exitBusy, exitError, error != null, connectBlocked, routePlan.manualBusy, servicePhase, connectedAt, onPower)
        AnimatedVisibility(error != null, enter = fadeIn() + expandVertically(), exit = fadeOut() + shrinkVertically()) {
            Banner(error.orEmpty(), Tone.Danger, onDismissError)
        }
        if (scanBusy) Note("A CDN scan is running. Stop it in Tools before connecting or testing routes.", Tone.Warn)
        val active = state == LinkState.Active
        var connectionOptionsOpen by rememberSaveable { mutableStateOf(false) }
        var nativeDetailsOpen by rememberSaveable(activeMode.id) { mutableStateOf(false) }
        if (!active) {
            ModeCard(activeMode, !locked, onMode)
            if (activeMode.id in nativeModes) {
                NativeMethodPanel(activeMode.id, nativeMethod, onNativeMethod, !locked, state)
            }
            ConnectionOptionsSummary(coverage, destinationFamily, locked, connectionOptionsOpen) {
                connectionOptionsOpen = !connectionOptionsOpen
            }
            if (connectionOptionsOpen) ConnectionOptionsControls(
                coverage, destinationFamily, locked, onCoverage, onDestinationFamily)
            if (activeMode.available && activeMode.id in listOf("balanced", "aether")) {
                UpstreamPanel(activeMode.id, upstream, onUpstream, !locked)
            }
        }
        if (activeMode.id == "serverless") {
            Note("Serverless uses the ISP's public IP. VPN coverage routes device apps through the local Xray core; it does not create a foreign exit.", Tone.Warn)
            if (destinationFamily != "both") Note("Single-family mode disables FakeDNS and CDN destination rewrites to enforce numeric destinations. Both preserves the native profile.", Tone.Warn)
        }
        PublicIpPanel(active, destinationFamily, !locked || active, verifiedExit, exitBusy, exitError)
        if (active) {
            if (coverage != "proxy" && vpnActive) {
                Panel {
                    SectionLabel("Active VPN")
                    var details by rememberSaveable { mutableStateOf(false) }
                    KeyValue("Packet engine", vpnReport.optString("packet_adapter").ifBlank { "Not reported" })
                    if (details) {
                        ActivePacketDetails(vpnReport, ipv6RouteInstalled, showEngine = false)
                    } else {
                        vpnReport.optString("packet_selection").takeIf { it.isNotBlank() }?.let { KeyValue("Selection", it) }
                        vpnReport.optString("fallback_reason").takeIf { it.isNotBlank() }?.let { Note(it, Tone.Warn) }
                    }
                    SecondaryButton(if (details) "Hide VPN details" else "Show VPN details",
                        { details = !details }, Modifier.fillMaxWidth())
                }
            }
            if (status.optString("method").isNotBlank() || status.optString("tls_summary").isNotBlank()) {
                Panel {
                    SectionLabel("Active connection")
                    status.optString("method").takeIf { it.isNotBlank() }?.let { KeyValue("Selected transport", it) }
                    var transportDetails by rememberSaveable { mutableStateOf(false) }
                    if (transportDetails) {
                        status.optString("tls_summary").takeIf { it.isNotBlank() }?.let { KeyValue("Effective transport options", it) }
                        status.optString("dns_policy").takeIf { it.isNotBlank() }?.let { KeyValue("DNS policy", it) }
                    }
                    SecondaryButton(if (transportDetails) "Hide transport details" else "Show transport details",
                        { transportDetails = !transportDetails }, Modifier.fillMaxWidth())
                }
            }
            EndpointsPanel(status, routeReport, checkingRoute, onCheckRoute, onCopy,
                nativePacketRoute = vpnActive && vpnReport.optString("packet_route") == "Native Serverless SOCKS")
            ConnectionOptionsSummary(coverage, destinationFamily, true, connectionOptionsOpen) {
                connectionOptionsOpen = !connectionOptionsOpen
            }
            if (connectionOptionsOpen) ConnectionOptionsControls(
                coverage, destinationFamily, true, onCoverage, onDestinationFamily)
            if (activeMode.id in nativeModes) {
                SecondaryButton(if (nativeDetailsOpen) "Hide native method and diagnostics" else "Native method and diagnostics",
                    { nativeDetailsOpen = !nativeDetailsOpen }, Modifier.fillMaxWidth())
                if (nativeDetailsOpen) NativeMethodPanel(activeMode.id, nativeMethod, onNativeMethod, false, state)
            }
            if (activeMode.available && activeMode.id in listOf("balanced", "aether") && connectionOptionsOpen) {
                UpstreamPanel(activeMode.id, upstream, onUpstream, false)
            }
        }
        if ((activeMode.id == "balanced" || activeMode.id == "fast") && destinationFamily == "both") {
            RoutePlanPanel(routePlan, state == LinkState.Active, state == LinkState.Connecting,
                canTestRoutes, onTestRoutes, onCancelRouteTest)
        }
        if (coverage == "proxy") UsagePanel()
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

@Composable
private fun Hero(
    mode: ConnectionMode, state: LinkState, status: JSONObject, upstream: String,
    coverage: String, vpnActive: Boolean, exitConfirmed: Boolean, exitBusy: Boolean, exitError: String, failed: Boolean, connectBlocked: Boolean, manualTesting: Boolean,
    servicePhase: String, connectedAt: Long, onPower: () -> Unit
) {
    val phase = status.optString("phase")
    Column(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        val coverageHealthy = coverage == "proxy" || vpnActive
        val verifying = state == LinkState.Active && mode.id != "serverless" && !exitConfirmed && exitBusy
        val verificationFailed = state == LinkState.Active && mode.id != "serverless" && !exitConfirmed && !exitBusy && exitError.isNotBlank()
        val orbFailed = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) || (state == LinkState.Active && !coverageHealthy)
        PowerOrb(state, exitConfirmed && coverageHealthy, verifying, orbFailed, connectBlocked, onPower)
        Spacer(Modifier.height(14.dp))
        Text(
            when (state) {
                LinkState.Active -> when {
                    !coverageHealthy -> "VPN inactive"
                    mode.id == "serverless" -> "Serverless ready"
                    verifying -> "Verifying connection…"
                    verificationFailed -> "Exit verification failed"
                    !exitConfirmed -> "Route ready · IP unverified"
                    coverage != "proxy" -> "VPN active"
                    else -> "Connected"
                }
                LinkState.Connecting -> if (servicePhase == "recovering") "Recovering…" else "Connecting…"
                LinkState.Disconnecting -> "Disconnecting…"
                LinkState.Unavailable -> "Not available yet"
                LinkState.Idle -> if (manualTesting) "Testing routes…" else if (connectBlocked) "Connection paused" else if (orbFailed) "Connection failed" else "Tap to connect"
            },
            color = K.text, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp,
            textAlign = TextAlign.Center, modifier = Modifier.padding(horizontal = 16.dp)
                .semantics { liveRegion = LiveRegionMode.Polite }
        )
        Spacer(Modifier.height(6.dp))
        when (state) {
            LinkState.Active -> {
                if (!verifying && !verificationFailed) Uptime(connectedAt)
                // Only explain when something is wrong; a healthy connection
                // needs no sentence under the timer.
                val vpnMissing = coverage != "proxy" && !vpnActive
                if (!exitConfirmed || vpnMissing) {
                    Text(when {
                        verifying -> "Tunnel started; checking HTTPS and the public exit. You can cancel now."
                        verificationFailed -> "Public exit check failed. Retry the IP check below or disconnect and try another method."
                        vpnMissing -> "Apps configured for the local proxy can use it, but device-wide VPN is not active. Check Settings for the packet-adapter error."
                        mode.id == "serverless" -> "Native profile running. Check HTTPS endpoints to measure site access; public IP is a separate optional check."
                        else -> "The local packet/proxy path is ready, but public HTTPS exit verification has not succeeded. Internet access is not confirmed."
                    },
                        color = if (orbFailed) K.red else K.amber, fontSize = 12.sp, textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 22.dp))
                }
            }
            LinkState.Connecting -> Text(
                if (servicePhase == "recovering") "Restoring the selected connection after a network or core change"
                else if (servicePhase == "verifying") "Checking public HTTPS access before VPN activation"
                else if (servicePhase == "activating_vpn") "Activating VPN and attaching packet forwarding"
                else when (phase) {
                    "starting_core" -> status.optString("detail").takeIf { it.isNotBlank() && it != "Preparing connection" }
                        ?: "Starting ${mode.title}…"
                    "verifying_upstream" -> "Waiting for the tunnel and a working exit"
                    "calibrating" -> "Calibrating routes before connection"
                    else -> "Preparing routes and listeners"
                }, color = K.muted, fontSize = 13.sp, textAlign = TextAlign.Center
            )
            LinkState.Disconnecting -> Text(
                "Stopping the tunnel and releasing network resources",
                color = K.muted, fontSize = 13.sp, textAlign = TextAlign.Center
            )
            LinkState.Unavailable -> Text(mode.limitation.ifBlank { "This desktop core has not been ported." },
                color = K.amber, fontSize = 13.sp, textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 24.dp))
            LinkState.Idle -> Text(
                if (manualTesting) "Offline manual test · no VPN started"
                else "${mode.title} · " + when (coverage) { "vpn" -> "VPN coverage"; "both" -> "VPN + local proxy"; else -> "proxy apps only" },
                color = K.muted, fontSize = 13.sp, textAlign = TextAlign.Center
            )
        }
        if (state == LinkState.Connecting && servicePhase != "recovering") {
            val native = mode.id in nativeModes && (mode.id != "aether" || upstream.isBlank())
            // At most three steps: start, verify, activate VPN.
            val steps = buildList {
                add(if (native) "starting_core" to "Start core" else "preparing" to "Prepare")
                if (mode.id != "serverless") add("verifying" to "Verify")
                if (coverage != "proxy") add("activating_vpn" to "Activate VPN")
            }
            if (steps.size > 1) {
                Spacer(Modifier.height(16.dp))
                val current = when (val c = servicePhase.takeIf { it == "verifying" || it == "activating_vpn" } ?: phase) {
                    "preparing" -> if (native) "starting_core" else "preparing"
                    "verifying_upstream", "calibrating" -> "verifying"
                    else -> c
                }
                PhaseSteps(steps, current)
            }
        }
        if (state == LinkState.Active) {
            Spacer(Modifier.height(12.dp))
            @OptIn(ExperimentalLayoutApi::class)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(horizontal = 16.dp)) {
                Tag(mode.title, if (exitConfirmed && coverageHealthy) K.mint else K.amber)
                if (coverage != "proxy") Tag(if (vpnActive) "Packet VPN active" else "VPN inactive", if (vpnActive) K.cyan else K.amber)
                status.optString("method").takeIf { it.isNotBlank() }?.let { Tag(it, K.cyan) }
                // Public exit location is shown in the fixed top IP panel.
            }
            status.optString("tls_summary").takeIf { it.isNotBlank() }?.let {
                Text("Active TLS options: $it", color = K.muted, fontSize = 12.sp,
                    textAlign = TextAlign.Center, modifier = Modifier.padding(horizontal = 16.dp))
            }
        }
    }
}

@Composable
private fun Uptime(since: Long) {
    var now by remember(since) { mutableLongStateOf(android.os.SystemClock.elapsedRealtime()) }
    if (since > 0L) {
        WhileVisible {
            while (true) { now = android.os.SystemClock.elapsedRealtime(); delay(1000) }
        }
    }
    Text(
        if (since > 0) formatDuration(((now - since) / 1000).coerceAtLeast(0)) else "Local proxy active",
        color = K.mint, fontSize = 15.sp, fontFamily = K.mono, fontWeight = FontWeight.Medium
    )
}

@Composable
private fun PhaseSteps(steps: List<Pair<String, String>>, phase: String) {
    val current = steps.indexOfFirst { it.first == phase }.coerceAtLeast(0)
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
        steps.forEachIndexed { index, (_, label) ->
            val done = index < current
            val active = index == current
            Column(Modifier.weight(1f).semantics {
                stateDescription = when { done -> "Complete"; active -> "In progress"; else -> "Pending" }
            }, horizontalAlignment = Alignment.CenterHorizontally) {
                Box(
                    Modifier.size(22.dp).clip(CircleShape)
                        .background(when { done -> K.mint; active -> K.cyan.copy(alpha = .18f); else -> K.surfaceHigh })
                        .border(1.5.dp, when { done -> K.mint; active -> K.cyan; else -> K.stroke }, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    if (done) Icon(KIcons.Check, null, tint = K.bg, modifier = Modifier.size(14.dp))
                    else Text("${index + 1}", color = if (active) K.cyan else K.faint, fontSize = 11.sp,
                        fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(5.dp))
                Text(label, fontSize = 12.sp, textAlign = TextAlign.Center,
                    color = when { done -> K.mint; active -> K.text; else -> K.faint })
            }
            if (index < steps.lastIndex) {
                Box(Modifier.width(12.dp).padding(bottom = 18.dp).height(2.dp)
                    .clip(CircleShape).background(if (done) K.mint else K.stroke))
            }
        }
    }
}

@Composable
private fun PowerOrb(state: LinkState, exitConfirmed: Boolean, verifying: Boolean, failed: Boolean, connectBlocked: Boolean, onClick: () -> Unit) {
    val active = state == LinkState.Active
    val connecting = state == LinkState.Connecting
    val busy = connecting || verifying || state == LinkState.Disconnecting
    val enabled = active || connecting ||
        (state != LinkState.Disconnecting && state != LinkState.Unavailable && !connectBlocked)
    val iconColor by animateColorAsState(
        if (failed) K.red else if (verifying) K.amber else when (state) {
            LinkState.Active -> if (exitConfirmed) K.mint else K.amber
            LinkState.Connecting -> K.cyan
            LinkState.Disconnecting -> K.amber
            LinkState.Idle -> if (connectBlocked) K.faint else K.text
            LinkState.Unavailable -> K.faint
        },
        tween(120), label = "orbIcon"
    )
    // Keep the stable connected state static to avoid continuous redraws.
    val motion = if (busy) {
        val transition = rememberInfiniteTransition(label = "orb")
        transition.animateFloat(0f, 1f, infiniteRepeatable(
            tween(760, easing = LinearEasing)), label = "orbMotion")
    } else null
    // The main action stays visible on compact-height and landscape phones.
    val screenHeight = androidx.compose.ui.platform.LocalConfiguration.current.screenHeightDp
    val orbSize = when {
        screenHeight < 600 -> 164.dp
        screenHeight < 760 -> 192.dp
        else -> 228.dp
    }
    Box(
        Modifier.size(orbSize)
            .semantics { contentDescription = when (state) {
                LinkState.Active -> if (verifying) "Cancel verification and disconnect" else "Disconnect"; LinkState.Connecting -> "Cancel connection"
                LinkState.Disconnecting -> "Disconnecting"
                LinkState.Unavailable -> "Mode unavailable"
                LinkState.Idle -> if (connectBlocked) "Connect unavailable while route work is pending" else "Connect"
            } }
            .clip(CircleShape)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.minDimension / 2
            val glow = if (failed) K.red else when (state) {
                LinkState.Active -> if (exitConfirmed) K.mint else K.amber
                LinkState.Connecting -> K.cyan
                LinkState.Disconnecting -> K.amber
                else -> K.strokeStrong
            }
            drawCircle(Brush.radialGradient(listOf(glow.copy(alpha = if (active || busy) .22f else .10f), Color.Transparent),
                center, r), r)
            if (active) drawCircle(glow.copy(alpha = .16f), r * .9f, style = Stroke(1.5.dp.toPx()))
            val ringR = r * .72f
            val ringTopLeft = Offset(center.x - ringR, center.y - ringR)
            val ringSize = Size(ringR * 2, ringR * 2)
            drawCircle(K.stroke, ringR, style = Stroke(6.dp.toPx()))
            when {
                failed -> drawCircle(K.red, ringR, style = Stroke(6.dp.toPx()))
                active && !verifying -> drawCircle(Brush.sweepGradient(
                    if (exitConfirmed) listOf(K.mint, K.cyan, K.mint) else listOf(K.amber, K.faint, K.amber),
                    center), ringR, style = Stroke(6.dp.toPx()))
                busy -> rotate((motion?.value ?: 0f) * 360f) {
                    val progressColor = if (verifying || state == LinkState.Disconnecting) K.amber else K.cyan
                    drawArc(Brush.sweepGradient(listOf(Color.Transparent, progressColor, progressColor), center),
                        0f, 300f, false, ringTopLeft, ringSize, style = Stroke(6.dp.toPx(), cap = StrokeCap.Round))
                }
            }
            drawCircle(Brush.radialGradient(listOf(K.surfaceHigh, K.surface), center.copy(y = center.y - r * .2f), r * .7f), r * .6f)
            drawCircle(if (active || failed) glow.copy(alpha = .35f) else K.strokeStrong,
                r * .6f, style = Stroke(1.dp.toPx()))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Icon(KIcons.Power, null, tint = iconColor, modifier = Modifier.size(if (screenHeight < 600) 38.dp else 46.dp))
            Text(when (state) {
                LinkState.Active -> if (verifying) "Cancel" else "Disconnect"
                LinkState.Connecting -> "Cancel"
                LinkState.Disconnecting -> "Stopping"
                LinkState.Unavailable -> "Unavailable"
                LinkState.Idle -> if (connectBlocked) "Wait" else "Connect"
            }, color = iconColor, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun ConnectionOptionsSummary(coverage: String, destinationFamily: String, locked: Boolean,
                                     expanded: Boolean, onToggle: () -> Unit) {
    Panel(onClick = onToggle) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Route, K.cyan)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text("Connection options", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text((when (coverage) { "proxy" -> "Proxy"; "both" -> "VPN + proxy"; else -> "VPN" }) + " · " +
                    when (destinationFamily) { "ipv4" -> "IPv4 only"; "ipv6" -> "IPv6 only"; else -> "IPv4 + IPv6" } +
                    if (locked) " · Locked" else "", color = K.muted, fontSize = 12.sp)
            }
            Icon(KIcons.ExpandMore, null, tint = K.muted,
                modifier = Modifier.rotate(if (expanded) 180f else 0f))
        }
    }
}

@Composable
private fun ConnectionOptionsControls(coverage: String, destinationFamily: String, locked: Boolean,
                                      onCoverage: (String) -> Unit, onDestinationFamily: (String) -> Unit) {
    CoverageCard(coverage, onCoverage, !locked)
    Panel {
        SectionLabel("Destination IP family")
        Segmented(listOf("ipv4" to "IPv4 only", "both" to "Both", "ipv6" to "IPv6 only"),
            destinationFamily, onDestinationFamily, enabled = !locked)
        Text("Enforced for KTest-managed TCP and UDP destinations. DNS uses the selected address family; incompatible destinations fail instead of falling back. The native carrier and DNS infrastructure may use a different family. TLS fronting is disabled in single-family modes.",
            color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        if (locked) Text("Disconnect to change the destination family.", color = K.faint, fontSize = 11.sp)
    }
}

@Composable
private fun CoverageCard(coverage: String, onCoverage: (String) -> Unit, enabled: Boolean) {
    val vpn = coverage != "proxy"
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(if (vpn) KIcons.Shield else KIcons.Phone, if (vpn) K.cyan else K.muted)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Coverage", color = K.muted, fontSize = 12.sp)
                Text(when (coverage) { "vpn" -> "VPN · selected apps"; "both" -> "VPN + proxy"; else -> "Proxy apps only" },
                    color = K.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
            }
        }
        Segmented(listOf("vpn" to "VPN", "proxy" to "Proxy"), normalizeCoverage(coverage), onCoverage, enabled = enabled)
        Text(
            when (coverage) {
                "vpn" -> "Android routes apps according to your split-app settings, excluding KTest itself. Local SOCKS5/HTTP listeners remain available. VPN permission is requested on first use. Unsupported UDP flows are blocked, not sent directly."
                "both" -> "Android routes other apps through the VPN (excluding KTest itself), while SOCKS5/HTTP remain available to apps you explicitly configure."
                else -> "Only apps you point at the local SOCKS5 or HTTP address use KTest."
            },
            color = K.muted, fontSize = 12.sp, lineHeight = 17.sp
        )
    }
}

/** Regional-indicator emoji for an ISO country code, e.g. "GB" -> 🇬🇧. */
internal fun flagOf(country: String): String =
    if (country.length != 2 || !country.all { it in 'A'..'Z' }) "🌐"
    else String(Character.toChars(0x1F1E6 + (country[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (country[1] - 'A')))

@Composable
private fun PublicIpPanel(connected: Boolean, destinationFamily: String, canRefresh: Boolean,
                          verifiedExit: JSONObject?, exitBusy: Boolean, exitError: String) {
    // ProxyService owns connected-IP verification. The UI only reads its
    // result; a separate probe here would race and contradict notification.
    val context = androidx.compose.ui.platform.LocalContext.current
    val displayFamily = destinationFamily
    val cm = remember(context) { context.getSystemService(android.net.ConnectivityManager::class.java) }
    var currentHandle by remember(cm) { mutableLongStateOf(cm.activeNetwork?.networkHandle ?: -1L) }
    var cached by remember { mutableStateOf(lastDirectIp) }
    val before = cached?.takeIf { it.networkHandle == currentHandle && it.family == displayFamily }?.report
    var busyDirect by remember(displayFamily, connected) { mutableStateOf(false) }
    var directError by remember(displayFamily, connected) { mutableStateOf<String?>(null) }
    var refresh by remember(displayFamily, connected) { mutableIntStateOf(0) }
    var handledRefresh by remember(displayFamily, connected) { mutableIntStateOf(0) }
    // Bumped whenever the real (non-VPN) default network changes, so the
    // "Before" address follows Wi-Fi/cellular switches without restarting the app.
    var networkKey by remember { mutableIntStateOf(0) }
    LifecycleStartEffect(cm) {
        val current = cm.activeNetwork
        if (current == null || cm.getNetworkCapabilities(current)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) != true) {
            val handle = current?.networkHandle ?: -1L
            if (currentHandle != handle) {
                currentHandle = handle
                cached = null
                lastDirectIp = null
                networkKey++
            }
        }
        val cb = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return
                if (!caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) return
                if (network.networkHandle == currentHandle) return
                currentHandle = network.networkHandle
                cached = null
                lastDirectIp = null
                networkKey++
            }
            override fun onLost(network: android.net.Network) {
                if (network.networkHandle == currentHandle) {
                    currentHandle = -1L
                    cached = null
                    lastDirectIp = null
                    networkKey++
                }
            }
        }
        val registered = runCatching {
            cm.registerDefaultNetworkCallback(cb, android.os.Handler(android.os.Looper.getMainLooper()))
        }.isSuccess
        onStopOrDispose { if (registered) runCatching { cm.unregisterNetworkCallback(cb) } }
    }
    // One automatic lookup per app process, only while offline. Network
    // changes invalidate the display but do not trigger additional lookups.
    // Cancel the UI request on connection start; never publish a stale direct IP.
    key(refresh, displayFamily, connected, canRefresh) {
        WhileVisible {
            if (refresh == 0) {
                if (connected) {
                    initialDirectIpCheck.set(true)
                    return@WhileVisible
                }
                if (!canRefresh || ProxyService.connectionState !in setOf("disconnected", "failed") ||
                    !initialDirectIpCheck.compareAndSet(false, true)) return@WhileVisible
            } else {
                if (refresh == handledRefresh || !canRefresh) return@WhileVisible
                handledRefresh = refresh
            }
            if (connected) {
                try {
                    context.startService(android.content.Intent(context, ProxyService::class.java).apply {
                        action = ProxyService.ACTION_VERIFY_EXIT
                    })
                } catch (e: Exception) {
                    directError = e.message ?: "Unable to request exit verification"
                }
                return@WhileVisible
            }
            if (!canRefresh || ProxyService.connectionState !in setOf("disconnected", "failed")) return@WhileVisible
            val checkedNetwork = networkKey
            val checkedHandle = cm.activeNetwork?.networkHandle ?: -1L
            if (checkedHandle < 0L) {
                directError = "No active network"
                return@WhileVisible
            }
            busyDirect = true
            directError = null
            try {
                val result = runCatching {
                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        JSONObject(Mobilebridge.publicIPForFamily(false, displayFamily))
                    }
                }
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                if (checkedNetwork != networkKey || cm.activeNetwork?.networkHandle != checkedHandle ||
                    ProxyService.connectionState !in setOf("disconnected", "failed")) return@WhileVisible
                val ok = result.getOrNull()
                if (ok != null && ok.optString("ip").isNotBlank()) {
                    val snapshot = DirectIpSnapshot(checkedHandle, displayFamily, ok)
                    currentHandle = checkedHandle
                    cached = snapshot
                    lastDirectIp = snapshot
                } else {
                    directError = result.exceptionOrNull()?.message ?: "Could not read the current public IP"
                }
            } finally {
                busyDirect = false
            }
        }
    }
    val checkedExit = if (connected) verifiedExit else null
    val busy = if (connected) exitBusy else busyDirect
    val error = if (connected) exitError.ifBlank { directError.orEmpty() } else directError
    val families = when (displayFamily) {
        "ipv4" -> listOf("ipv4" to "v4")
        "ipv6" -> listOf("ipv6" to "v6")
        else -> listOf("ipv4" to "v4", "ipv6" to "v6")
    }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionLabel("IP & country")
            Spacer(Modifier.weight(1f))
            if (busy) Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(16.dp), color = K.mint, strokeWidth = 2.dp)
            }
            else IconButton(onClick = { refresh++ }, enabled = canRefresh, modifier = Modifier.size(48.dp)) {
                Icon(KIcons.Search, "Check IP again", tint = K.muted, modifier = Modifier.size(16.dp))
            }
        }
        for ((key, shortName) in families) {
            val direct = before?.optJSONObject(key)
            val exit = checkedExit?.optJSONObject(key)
            IpRow("Before $shortName", direct, K.muted,
                placeholder = if (busyDirect) "Checking…" else if (before != null || !directError.isNullOrBlank())
                    "Unavailable" else "Not checked")
            if (connected) IpRow("Exit $shortName", exit, if (exit != null) K.mint else K.amber,
                placeholder = if (exitBusy) "Checking…" else "Not verified")
            val failure = if (connected) checkedExit?.optString("${key}_error")
                else before?.optString("${key}_error")
            if (!failure.isNullOrBlank()) {
                Text("${shortName.uppercase()} check: ${failure.take(155)}",
                    color = K.amber, fontSize = 11.sp, lineHeight = 15.sp)
            }
        }
        Text(if (connected) "Exit is checked separately for IPv4 and IPv6."
            else "Public IP before connection. Tap the check icon to refresh.",
            color = K.muted, fontSize = 11.sp, lineHeight = 15.sp)
        if (!error.isNullOrBlank()) {
            Text(error.take(150), color = K.amber, fontSize = 11.sp, lineHeight = 15.sp)
        }
    }
}

@Composable
private fun IpRow(label: String, info: JSONObject?, tint: androidx.compose.ui.graphics.Color,
                  placeholder: String = "Checking…") {
    Row(Modifier.fillMaxWidth().heightIn(min = 40.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = K.muted, fontSize = 12.sp, modifier = Modifier.width(74.dp))
        Text(info?.optString("country")?.takeIf { it.length == 2 }?.let(::flagOf) ?: "🌐",
            fontSize = 19.sp, modifier = Modifier.width(30.dp))
        // IPv6 may need 39 characters. Wrap and allow long-press to copy it
        // rather than ellipsizing the only evidence of IPv6 connectivity.
        androidx.compose.foundation.text.selection.SelectionContainer(
            modifier = Modifier.weight(1f)
        ) {
            Text(info?.optString("ip")?.takeIf { it.isNotBlank() } ?: placeholder,
                color = if (info != null) tint else K.faint,
                softWrap = true, fontSize = 12.sp,
                lineHeight = 16.sp, fontFamily = K.mono)
        }
        Text(info?.optString("country")?.takeIf { it.length == 2 } ?: "  ",
            color = tint, fontSize = 12.sp, modifier = Modifier.width(27.dp))
    }
}

/** Survives tab switches/recomposition within the process. */
private data class DirectIpSnapshot(val networkHandle: Long, val family: String, val report: JSONObject)
private var lastDirectIp: DirectIpSnapshot? = null
private val initialDirectIpCheck = java.util.concurrent.atomic.AtomicBoolean(false)

@Composable
@OptIn(ExperimentalMaterial3Api::class)
private fun ModeCard(active: ConnectionMode, enabled: Boolean, onMode: (String) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    Panel(onClick = if (enabled) ({ open = true }) else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Shield, if (active.available) K.mint else K.amber)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Connection mode", color = K.muted, fontSize = 12.sp)
                Text(active.title, color = K.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                Text(active.subtitle, color = K.muted, fontSize = 13.sp, lineHeight = 18.sp)
            }
            if (enabled) Icon(KIcons.ChevronRight, "Change mode", tint = K.muted)
            else Icon(KIcons.Lock, "Locked while connected", tint = K.faint, modifier = Modifier.size(18.dp))
        }
    }
    LaunchedEffect(enabled) { if (!enabled) open = false }
    if (open && enabled) ModalBottomSheet(
        onDismissRequest = { open = false },
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = K.surface, scrimColor = Color.Black.copy(alpha = .6f)
    ) {
        Column(
            Modifier.fillMaxWidth().heightIn(max = 620.dp).verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp).padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("Connection mode", color = K.text, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
            Text("Choose the connection profile for your next session.", color = K.muted, fontSize = 13.sp)
            Spacer(Modifier.height(4.dp))
            modes.sortedByDescending { it.available }.forEach { mode ->
                val selected = mode.id == active.id
                val shape = RoundedCornerShape(18.dp)
                Row(
                    Modifier.fillMaxWidth().clip(shape)
                        .background(if (selected) K.mint.copy(alpha = .08f) else K.bg)
                        .border(1.dp, if (selected) K.mint.copy(alpha = .45f) else K.stroke, shape)
                        .clickable(enabled = enabled && mode.available, role = Role.RadioButton) { onMode(mode.id); open = false }
                        .semantics { this.selected = selected }
                        .padding(14.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Box(Modifier.padding(top = 2.dp).size(18.dp).clip(CircleShape)
                        .border(2.dp, if (selected) K.mint else if (mode.available) K.strokeStrong else K.stroke, CircleShape),
                        contentAlignment = Alignment.Center) {
                        if (selected) Box(Modifier.size(8.dp).background(K.mint, CircleShape))
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(mode.title, color = if (mode.available) K.text else K.muted, fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f, fill = false))
                            if (!mode.available) { Spacer(Modifier.width(8.dp)); Tag("Unavailable", K.amber) }
                            else if (selected) { Spacer(Modifier.width(8.dp)); Tag("Selected", K.mint) }
                        }
                        Text(mode.subtitle, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
                        if (mode.limitation.isNotBlank() && (selected || !mode.available))
                            Text(mode.limitation, color = if (mode.available) K.faint else K.amber.copy(alpha = .8f),
                                fontSize = 11.sp, lineHeight = 15.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun NativeMethodPanel(mode: String, method: String, onMethod: (String) -> Unit, enabled: Boolean, state: LinkState) {
    val choices = remember(mode) {
        runCatching {
            val catalog = JSONObject(if (mode == "serverless") Mobilebridge.serverlessMethodCatalog()
                else Mobilebridge.aetherProfileCatalog(mode, "auto"))
            val methods = catalog.getJSONArray("methods")
            (0 until methods.length()).map { i ->
                val item = methods.getJSONObject(i)
                item.getString("id") to item.getString("title")
            }
        }.getOrElse { emptyList() }
    }
    var expanded by remember { mutableStateOf(false) }
    Panel {
        val needsWARP = mode == "aether" || (mode == "psiphon" && method == "psiphon-warp")
        if (needsWARP && state != LinkState.Active) {
            val privateDir = androidx.compose.ui.platform.LocalContext.current.filesDir.absolutePath
            var identityStatus by remember(privateDir) { mutableStateOf<JSONObject?>(null) }
            LaunchedEffect(privateDir, method) {
                identityStatus = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching { JSONObject(Mobilebridge.aetherIdentityStatus(privateDir)) }.getOrNull()
                }
            }
            val valid = identityStatus?.optInt("valid", -1) ?: -1
            if (valid >= 0) {
                Note(if (valid == 0) "No saved WARP key. Aether will attempt registration automatically." else "Saved WARP identities: $valid · manage in Settings.",
                    if (valid == 0) Tone.Warn else Tone.Info)
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Bolt, K.cyan)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Connection method", color = K.muted, fontSize = 12.sp)
                Box {
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(8.dp))
                            .clickable(enabled = enabled && choices.size > 1, role = Role.Button) { expanded = true }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(choices.firstOrNull { it.first == method }?.second ?: "Method unavailable · select another",
                            color = if (choices.any { it.first == method }) K.text else K.amber,
                            fontSize = 16.sp, fontWeight = FontWeight.SemiBold,
                            maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        if (enabled && choices.size > 1) Icon(KIcons.ExpandMore, "Choose method", tint = K.cyan)
                    }
                    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false },
                        containerColor = K.surfaceHigh) {
                        choices.forEach { (id, title) ->
                            DropdownMenuItem(
                                text = { Text(title, color = if (id == method) K.mint else K.text) },
                                trailingIcon = { if (id == method) Icon(KIcons.Check, null, tint = K.mint) },
                                enabled = enabled, onClick = { if (enabled) onMethod(id); expanded = false })
                        }
                    }
                }
            }
        }
        if (choices.isEmpty()) {
            Note(if (mode == "serverless") "Serverless profiles unavailable. Check the pinned Xray bundle."
                else "Native method catalog unavailable. Check the packaged Aether core before starting.", Tone.Warn)
        } else if (choices.none { it.first == method }) {
            Note("The saved method is no longer compatible with this mode. Select a supported method before connecting.", Tone.Warn)
        }
        if (mode == "serverless") {
            Note("Choose Fragment A, Fragment B or OOB (v65). The method uses the network's own IP and DNS policy. No WARP or Psiphon key is needed. Protected services may still reject your ISP address.")
        }
        if (mode == "aether") {
            Note("Aether is a WARP connection, not a switch that enables Psiphon or Tor. H2, H3 and WireGuard require a saved WARP key; missing keys are registered before the first scan.")
            val prefs = androidx.compose.ui.platform.LocalContext.current
                .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
            var viaFast by remember(prefs) { mutableStateOf(prefs.getBoolean("aether_via_fast", false)) }
            var savedFragment by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all).fragmentation) }
            var savedGoolCountry by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all).goolExitLoc) }
            var savedRoutes by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all).aetherRoutes) }
            DisposableEffect(prefs) {
                val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
                    if (key == null || key == "aether_fragment") savedFragment = ConnectionOptions.from(prefs.all).fragmentation
                    if (key == null || key == "aether_gool_exit_loc") savedGoolCountry = ConnectionOptions.from(prefs.all).goolExitLoc
                    if (key == null || key == "aether_route_options") savedRoutes = ConnectionOptions.from(prefs.all).aetherRoutes
                    if (key == null || key == "aether_via_fast") viaFast = prefs.getBoolean("aether_via_fast", false)
                }
                prefs.registerOnSharedPreferenceChangeListener(listener)
                savedFragment = ConnectionOptions.from(prefs.all).fragmentation
                savedGoolCountry = ConnectionOptions.from(prefs.all).goolExitLoc
                savedRoutes = ConnectionOptions.from(prefs.all).aetherRoutes
                viaFast = prefs.getBoolean("aether_via_fast", false)
                onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
            }
            if (method == "auto" || method in setOf("gool-h2", "gool-h3")) {
                CountryPicker(savedGoolCountry, { value ->
                    savedGoolCountry = value
                    prefs.edit().putString("aether_gool_exit_loc", value).apply()
                }, "Gool exit country", enabled = enabled && Mobilebridge.aetherModernOptionsAvailable(), allowPolicy = true)
                if (savedGoolCountry.lowercase() !in setOf("", "auto", "off", "any")) {
                    Note(when {
                        !Mobilebridge.aetherModernOptionsAvailable() -> "Requested Gool country needs Aether 2.5 or newer."
                        method == "auto" -> "Country policy applies to Gool only; Auto may select another method."
                        else -> "The requested country is checked by Aether before accepting the tunnel."
                    }, if (method == "auto" || !Mobilebridge.aetherModernOptionsAvailable()) Tone.Warn else Tone.Info)
                }
            }
            val routeValues = remember(savedRoutes) { aetherRouteValues(savedRoutes) }
            val countryKey = when (method) {
                "masque-h2", "masque-h3" -> "masque_country"
                "wireguard" -> "wg_country"
                "mim-h2", "mim-h3" -> "mim_country"
                "wiw" -> "wiw_country"
                else -> ""
            }
            val country = routeValues?.optString(countryKey).orEmpty()
            if (countryKey.isNotEmpty() && configuredRouteValue(country)) KeyValue("Requested exit country", country)
            val customCount = aetherRouteGroups.values.flatten().count { configuredRouteValue(routeValues?.optString(it.key).orEmpty()) }
            if (customCount > 0) {
                KeyValue("Saved advanced policies", "$customCount custom")
                if (method == "auto") Note("Per-transport policies apply only when that method is selected.")
            }
            val shapingPolicy = routeValues?.optString("anti_dpi").orEmpty().ifBlank { "auto" }
            KeyValue("Saved shaping policy", shapingPolicy.replaceFirstChar { it.uppercase() })
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Optional: Fast anti-DPI before HTTP/2", color = K.text, fontSize = 14.sp)
                    Text("Optional TCP carrier for H2 only. H3 and WireGuard use their own compatible UDP paths; direct alternatives remain available.",
                        color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
                }
                Switch(viaFast && shapingPolicy == "auto", { viaFast = it; prefs.edit().putBoolean("aether_via_fast", it).apply() }, enabled = enabled && shapingPolicy == "auto",
                    colors = SwitchDefaults.colors(checkedThumbColor = K.bg, checkedTrackColor = K.mint,
                        uncheckedThumbColor = K.muted, uncheckedTrackColor = K.surfaceHigh, uncheckedBorderColor = K.strokeStrong))
            }
            if (viaFast && shapingPolicy != "auto") {
                Note("Fast preference is saved but inactive in the selected shaping policy.")
            } else if (viaFast && method != "auto" && method !in setOf("masque-h2", "gool-h2", "mim-h2")) {
                Note("Fast is inactive for this transport. Only HTTP/2 can use the TCP carrier.", Tone.Warn)
            } else if (viaFast && configuredRouteValue(routeValues?.optString("h2_upstream").orEmpty())) {
                Note("Fast is inactive when a custom H2 upstream is configured.", Tone.Warn)
            } else if (viaFast && savedFragment.trim().ifEmpty { "auto" }.lowercase() != "auto") {
                Note("Fast is inactive because saved TLS fragmentation is $savedFragment. Set fragmentation to auto in Settings to enable the carrier.", Tone.Warn)
            }
        }
        if (mode == "psiphon") {
            val prefs = androidx.compose.ui.platform.LocalContext.current
                .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
            var viaAether by remember { mutableStateOf(prefs.getBoolean("native_via_aether", false)) }
            if (method == "auto") {
                Text("Psiphon connection order", color = K.text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Segmented(listOf("direct" to "CDN first", "warp" to "WARP first"),
                    if (viaAether) "warp" else "direct",
                    { selected ->
                        viaAether = selected == "warp"
                        prefs.edit().putBoolean("native_via_aether", viaAether).apply()
                    }, enabled = enabled)
                Note(if (viaAether)
                    "1. If saved WARP keys are valid, try Psiphon inside Aether. 2. If unsuccessful or keys are missing, use independent Psiphon CDN. No WARP key is required for step 2."
                    else "1. Try independent Psiphon CDN directly (no WARP key). Aether will not be started in this mode unless you choose WARP first.")
            } else if (method == "psiphon-warp") {
                Note("Explicit Psiphon-through-WARP: WARP keys are required. Select Auto to allow standalone CDN fallback.", Tone.Warn)
            } else {
                Note("Explicit standalone Psiphon: WARP is never started, regardless of the saved Auto preference.")
            }
        }
        if (mode == "psiphon" || mode == "tor") {
            val prefs = androidx.compose.ui.platform.LocalContext.current
                .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
            var viaFast by remember(mode) { mutableStateOf(prefs.getBoolean("native_via_fast", true)) }
            var advanced by remember(mode) { mutableStateOf(false) }
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                .clickable(enabled = enabled, role = Role.Button) { advanced = !advanced },
                verticalAlignment = Alignment.CenterVertically) {
                Text("Advanced: local Fast anti-DPI", color = K.muted, fontSize = 13.sp,
                    modifier = Modifier.weight(1f))
                Text(if (viaFast) "Enabled" else "Disabled", color = K.faint, fontSize = 12.sp)
                Icon(KIcons.ExpandMore, "Show advanced carrier settings", tint = K.muted)
            }
            if (advanced) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Try local Fast carrier before direct dialing", modifier = Modifier.weight(1f),
                        color = K.text, fontSize = 13.sp)
                    Switch(viaFast, { viaFast = it; prefs.edit().putBoolean("native_via_fast", it).apply() },
                        enabled = enabled)
                }
                Note("Fast is a local anti-DPI helper, NOT Aether/WARP. If it fails to start, direct dialing remains available; standalone Psiphon also retries directly when the helper cannot carry it.")
            }
        }
        if (mode == "psiphon") {
            val prefs = androidx.compose.ui.platform.LocalContext.current
                .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
            var region by remember { mutableStateOf(prefs.getString("psiphon_region", "").orEmpty()) }
            var open by remember { mutableStateOf(false) }
            val countries = listOf("" to "Automatic", "US" to "United States", "DE" to "Germany", "NL" to "Netherlands",
                "GB" to "United Kingdom", "FR" to "France", "CA" to "Canada", "SE" to "Sweden", "CH" to "Switzerland",
                "AT" to "Austria", "BE" to "Belgium", "DK" to "Denmark", "ES" to "Spain", "IT" to "Italy", "NO" to "Norway",
                "FI" to "Finland", "PL" to "Poland", "JP" to "Japan", "SG" to "Singapore", "IN" to "India", "BR" to "Brazil",
                "AU" to "Australia", "HK" to "Hong Kong", "CZ" to "Czechia", "RO" to "Romania", "BG" to "Bulgaria")
            Box {
                Column(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    .clip(RoundedCornerShape(8.dp)).clickable(enabled = enabled, role = Role.Button) { open = true }) {
                    Text("Psiphon exit country", color = K.muted, fontSize = 12.sp)
                    Text(countries.firstOrNull { it.first == region }?.let { if (it.first.isEmpty()) it.second else "${it.second} (${it.first})" }
                        ?: region, color = K.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
                DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = K.surfaceHigh) {
                    countries.forEach { (code, name) ->
                        DropdownMenuItem(
                            text = { Text(if (code.isEmpty()) name else "$name ($code)", color = if (code == region) K.mint else K.text) },
                            trailingIcon = { if (code == region) Icon(KIcons.Check, null, tint = K.mint) },
                            enabled = enabled, onClick = {
                                if (enabled) { region = code; prefs.edit().putString("psiphon_region", code).apply() }
                                open = false
                            })
                    }
                }
            }
            Text("Psiphon is asked to leave from this country. If it has no server there, the connection fails instead of using another country.",
                color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
        }
        var coreLog by remember(mode) { mutableStateOf("") }
        var logsOpen by rememberSaveable(mode) { mutableStateOf(false) }
        SecondaryButton(if (logsOpen) "Hide core diagnostics" else "Show core diagnostics",
            { logsOpen = !logsOpen }, Modifier.fillMaxWidth())
        if (logsOpen) {
        key(mode, state) {
            WhileVisible {
                do {
                    coreLog = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        runCatching { Mobilebridge.nativeLog() }.getOrDefault("")
                    }
                    if (state == LinkState.Idle || state == LinkState.Unavailable) break
                    delay(2000)
                } while (true)
            }
        }
        if (coreLog.isBlank()) {
            Note("No core stages or warnings reported yet.")
        } else {
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(K.bg).padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Core stages and warnings", color = K.muted, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                Text(coreLog, color = K.faint, fontSize = 11.sp, lineHeight = 15.sp, fontFamily = K.mono)
            }
        }
        }
    }
}

@Composable
private fun UpstreamPanel(mode: String, upstream: String, onUpstream: (String) -> Unit, enabled: Boolean) {
    var open by rememberSaveable { mutableStateOf(upstream.isNotBlank()) }
    Panel {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button) { open = !open },
            verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Route, K.muted)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Upstream SOCKS5", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                Text(if (upstream.isBlank()) "Optional · not set" else upstream, color = if (upstream.isBlank()) K.muted else K.cyan,
                    fontSize = 12.sp, fontFamily = if (upstream.isBlank()) null else K.mono)
            }
            Icon(KIcons.ExpandMore, null, tint = K.muted,
                modifier = Modifier.rotate(if (open) 180f else 0f))
        }
        AnimatedVisibility(open) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    if (mode == "aether") "Leave empty to use the packaged Aether core. Enter an address only to use an existing local SOCKS5 exit instead."
                    else "Balanced can send protected traffic through a separately running local SOCKS5 exit.",
                    color = K.muted, fontSize = 12.sp, lineHeight = 17.sp
                )
                KField(upstream, onUpstream, "Local address, e.g. 127.0.0.1:9050", enabled = enabled, mono = true,
                    keyboardType = androidx.compose.ui.text.input.KeyboardType.Uri)
 
            }
        }
    }
}

@Composable
private fun EndpointsPanel(
    status: JSONObject, routeReport: JSONObject?, checking: Boolean,
    onCheckRoute: () -> Unit, onCopy: (String) -> Unit, nativePacketRoute: Boolean
) {
    Panel {
        SectionLabel("Local proxy")
        for ((label, key) in listOf("SOCKS5" to "socks", "HTTP" to "http")) {
            val address = status.optString(key)
            if (address.isNotBlank()) EndpointRow(label, address, onCopy)
        }
        if (status.optString("xray_error").isNotBlank()) {
            Note(if (status.optString("mode") == "serverless")
                "Serverless Xray failure: ${status.optString("xray_error")}"
                else "Xray unavailable; other routes may remain active: ${status.optString("xray_error")}", Tone.Warn)
        }
        val nativeCandidates = status.optInt("native_cdn_candidates")
        if (nativeCandidates > 0) {
            KeyValue("Native CDN candidates", nativeCandidates.toString())
            Note("Passed to the native core; its actual CDN peer is not reported.")
        }
        if (status.optBoolean("fronting")) {
            val edgeIp = status.optString("front_edge_ip")
            if (edgeIp.isNotBlank()) {
                KeyValue("Last observed fronting edge", edgeIp, mono = true)
                KeyValue("Response evidence", status.optString("front_edge_family") + " · HTTP " +
                    status.optInt("front_edge_status"))
                Note("Observed response in this session; not the VPN exit IP.")
            }
            val accepted = status.optInt("front_accepted")
            val refused = status.optInt("front_refused")
            val disabled = status.optString("front_disabled")
            Note(
                if (disabled.isNotBlank()) "Domain fronting retired: $disabled"
                else "Optional fronting active · $accepted accepted TLS sessions · $refused rejected by clients",
                if (disabled.isNotBlank() || refused > 0) Tone.Warn else Tone.Info
            )
 
        }
        if (status.optString("mode") == "serverless") {
            KeyValue("DNS policy", status.optString("dns_policy").ifBlank { "Pinned Xray DNS" })
            Note(if (nativePacketRoute) "Device traffic goes directly to native Serverless SOCKS; Go counters only cover the local Go proxy."
                else "Go DNS counters do not cover the native profile's internal DNS queries.")
        }
        if (status.optString("dns_error").isNotBlank()) {
            Note("Last DNS transport failure (${status.optInt("dns_failures")}): ${status.optString("dns_error")}", Tone.Warn)
        }
        // Aggregate transport observations contain no URLs, IPs, headers,
        // cookies or account data. They do not prove a particular app used QUIC.
        if (status.optInt("tcp_attempts") > 0 || status.optInt("udp_associations") > 0 || status.optInt("udp_failures") > 0) {
            KeyValue("Go TCP", "${status.optInt("tcp_attempts")} attempts · ${status.optInt("tcp_failures")} failed")
            KeyValue("Go UDP", "${status.optInt("udp_associations")} sessions · ${status.optInt("udp_failures")} failed")
            val method = status.optString("last_route")
            if (method.isNotBlank()) Note("Last observed route: $method · first response: ${status.optLong("last_route_ms")} ms · connect: ${status.optLong("last_connect_ms")} ms")
            val lastFailure = status.optString("last_failure")
            if (lastFailure.isNotBlank()) Note("Last classified failure: $lastFailure", Tone.Warn)
        }
        // Learned per network: which kind of filtering appears here and which
        // method family beats it. Evidence from past connections, not a guarantee.
        val filtering = status.optString("filtering")
        if (filtering.isNotBlank()) Note("Filtering on this network: $filtering")
        SecondaryButton(if (checking) "Checking HTTPS routes…" else "Check HTTPS endpoints", onCheckRoute,
            Modifier.fillMaxWidth(), busy = checking, icon = KIcons.Check)
 
        if (routeReport != null) {
            val ok = routeReport.optInt("verified")
            val attempted = routeReport.optInt("attempted")
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("$ok of $attempted target checks passed", color = if (ok > 0) K.mint else K.amber,
                    fontSize = 14.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            }
            KeyValue("HTTPS responses", routeReport.optInt("reachable").toString())
            val targets = routeReport.optJSONArray("targets")
            if (targets != null) for (i in 0 until targets.length()) {
                val t = targets.optJSONObject(i) ?: continue
                val skipped = t.optBoolean("Skipped")
                val success = t.optBoolean("Success")
                Row(verticalAlignment = Alignment.Top) {
                    Box(Modifier.padding(top = 6.dp).size(8.dp).background(when { skipped -> K.faint; success -> K.mint; else -> K.amber }, CircleShape))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(t.optString("Target"), color = K.text, fontSize = 13.sp)
                        val detail = t.optString("Detail")
                        if (!success && detail.isNotBlank()) Text(detail, color = K.faint, fontSize = 11.sp,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    Text(when {
                        skipped -> "skipped"
                        else -> "${t.optLong("Took") / 1_000_000} ms"
                    }, color = K.muted, fontSize = 12.sp, fontFamily = K.mono)
                }
            }
            Note(routeReport.optString("note"))
        }
    }
}

@Composable
private fun EndpointRow(label: String, address: String, onCopy: (String) -> Unit) {
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1600); copied = false } }
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(shape).background(K.bg).border(1.dp, K.stroke, shape)
            .semantics { contentDescription = "Copy $label proxy address" }
            .clickable(role = Role.Button) { onCopy(address); copied = true }
            .padding(start = 14.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, color = K.muted, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp,
            modifier = Modifier.width(62.dp))
        Text(address, color = K.text, fontSize = 15.sp, fontFamily = K.mono, modifier = Modifier.weight(1f))
        // One tap target per row: avoid nested click semantics and duplicate copy.
        Icon(if (copied) KIcons.Check else KIcons.Copy, null,
            tint = if (copied) K.mint else K.muted, modifier = Modifier.size(20.dp))
    }
}

@Composable
private fun UsagePanel() {
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Phone, K.muted)
            Spacer(Modifier.width(14.dp))
            Column {
                Text("Proxy apps only", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                Text("Not a system-wide VPN", color = K.muted, fontSize = 12.sp)
            }
        }
        for ((n, step) in listOf(
            "Connect, then copy the SOCKS5 or HTTP address.",
            "In the app you want to use (for example Telegram or a browser with proxy support), add a SOCKS5 or HTTP proxy with that address.",
            "Other apps keep using your normal network."
        ).withIndex()) {
            Row(verticalAlignment = Alignment.Top) {
                Text("${n + 1}", color = K.mint, fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    modifier = Modifier.width(20.dp))
                Text(step, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
            }
        }
    }
}
