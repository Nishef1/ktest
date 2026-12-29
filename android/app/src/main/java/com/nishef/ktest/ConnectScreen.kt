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
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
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

internal val nativeModes = setOf("aether", "tor", "psiphon")

// The Go catalog retains stable CLI labels and transport policies.
// Android uses shorter display labels while preserving exact mode IDs.
internal val modes: List<ConnectionMode> by lazy {
    runCatching {
        val values = JSONObject(Mobilebridge.connectionModes()).getJSONArray("modes")
        (0 until values.length()).map { i ->
            val item = values.getJSONObject(i)
            val id = item.getString("id")
            val title = when (id) {
                "aether" -> "Aether"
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
    onMode: (String) -> Unit, onPower: () -> Unit, onCopy: (String) -> Unit,
    shaping: AetherTlsState, onShaping: (String) -> Unit, onSaveAether: () -> Unit,
    onOpenRoutes: (String) -> Unit = {},
    onSelectProtocol: (mode: String, method: String) -> Unit = { _, _ -> }
) {
    val locked = state == LinkState.Active || state == LinkState.Connecting || state == LinkState.Disconnecting || routePlan.busy || connectBlocked
    var allProtocolsOpen by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        // Connection is the primary action; keep it above network diagnostics
        // on compact phones so the user need not scroll before connecting.
        val verifiedExit = remember(exitReport) { runCatching { JSONObject(exitReport) }.getOrNull() }
        val exitConfirmed = state == LinkState.Active && !verifiedExit?.optString("ip").isNullOrBlank()
        Hero(activeMode, state, status.optString("method"), verifiedExit?.optString("country").orEmpty(), coverage, vpnActive, exitConfirmed, exitBusy, exitError, error != null, connectBlocked, routePlan.manualBusy, servicePhase, connectedAt,
            activeMode.id == "aether" && shaping.quickDirty(nativeMethod), onPower)
        if (state == LinkState.Active || state == LinkState.Connecting) {
            AutoConnectBadge(active = true)
        }
        AnimatedVisibility(error != null, enter = fadeIn() + expandVertically(), exit = fadeOut() + shrinkVertically()) {
            Banner(error.orEmpty(), Tone.Danger, onDismissError)
        }
        if (scanBusy) Note("A CDN scan is running. Stop it in Tools before connecting or testing routes.", Tone.Warn)
        val active = state == LinkState.Active
        var connectionOptionsOpen by rememberSaveable { mutableStateOf(false) }
        var nativeDetailsOpen by rememberSaveable(activeMode.id) { mutableStateOf(false) }
        if (!active) {
            // Sleek iOS 2-tile Quick Deck: Mode + Coverage right above the fold.
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Panel(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = if (!locked) ({ connectionOptionsOpen = !connectionOptionsOpen }) else null
                ) {
                    val colors = LocalNoirColors.current
                    val vpn = coverage != "proxy"
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconTile(if (vpn) KIcons.Shield else KIcons.Phone, if (vpn) colors.accent else colors.textSecondary, 34.dp)
                        Spacer(Modifier.weight(1f))
                        Text(if (vpn) "VPN" else "Proxy", color = if (vpn) colors.accent else colors.textSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text("Coverage", color = colors.textSecondary, fontSize = 11.sp)
                        Text(if (vpn) "Device VPN" else "Proxy only", color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                Panel(
                    modifier = Modifier.weight(1f),
                    padding = 14.dp,
                    onClick = if (!locked) ({ onCoverage(if (coverage == "proxy") "vpn" else "proxy") }) else null
                ) {
                    val colors = LocalNoirColors.current
                    val fam = when (destinationFamily) { "ipv4" -> "IPv4"; "ipv6" -> "IPv6"; else -> "Dual" }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconTile(KIcons.Globe, colors.connected, 34.dp)
                        Spacer(Modifier.weight(1f))
                        Text(fam, color = colors.connected, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text("Quick switch", color = colors.textSecondary, fontSize = 11.sp)
                        Text(if (coverage == "proxy") "Enable VPN" else "Use proxy", color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
            ModeCard(activeMode, !locked, onMode)
            Panel(padding = DesignTokens.space14, onClick = { allProtocolsOpen = true }) {
                val colors = LocalNoirColors.current
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    IconTile(KIcons.Bolt, colors.accent, 36.dp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("All protocols · Ping & sort", color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text("Test every protocol & variant together, then pick the fastest",
                            color = colors.textSecondary, fontSize = 12.sp)
                    }
                    Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(18.dp))
                }
            }
            if (activeMode.available && activeMode.id in setOf("psiphon", "balanced", "fast")) {
                ShapingShortcuts(shaping, !locked, onShaping)
            }
            if (activeMode.id in nativeModes) {
                NativeMethodPanel(activeMode.id, nativeMethod, onNativeMethod, !locked, state,
                    tuning = if (activeMode.id == "aether" && activeMode.available) {
                        { AetherQuickEditor(nativeMethod, shaping, !locked, onSaveAether, onShaping) }
                    } else null)
            }
            if (activeMode.id == "sni-spoof") {
                Panel {
                    SectionLabel("SNI Spoof")
                    OutlinedTextField(value = nativeMethod, onValueChange = onNativeMethod,
                        modifier = Modifier.fillMaxWidth(), label = { Text("Helper hostname") },
                        singleLine = true, enabled = !locked,
                        placeholder = { Text("Upstream default") },
                        supportingText = { Text("Leave empty to use the built-in default. Local TCP access; no remote VPN exit.") })
                }
            }
            ConnectionOptionsMenu(coverage, destinationFamily, locked, connectionOptionsOpen,
                { connectionOptionsOpen = !connectionOptionsOpen }, onCoverage, onDestinationFamily)
            if (activeMode.available && activeMode.id in listOf("balanced", "aether")) {
                UpstreamPanel(activeMode.id, upstream, onUpstream, !locked)
            }
        }
        if (activeMode.id == "sni-spoof") {
            Note("SNI Spoof preserves your ISP IP. Only TCP is supported; apps that require UDP or QUIC may not work.", Tone.Warn)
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
                    verifiedExit?.optString("country")?.takeIf { it.isNotBlank() }?.let {
                        KeyValue("Verified exit country", countryLabel(it))
                    }
                    var transportDetails by rememberSaveable { mutableStateOf(false) }
                    if (transportDetails) {
                        status.optString("tls_summary").takeIf { it.isNotBlank() }?.let { KeyValue("Effective transport options", it) }
                        status.optString("dns_policy").takeIf { it.isNotBlank() }?.let { KeyValue("DNS policy", it) }
                    }
                    SecondaryButton(if (transportDetails) "Hide transport details" else "Show transport details",
                        { transportDetails = !transportDetails }, Modifier.fillMaxWidth())
                }
            }
            EndpointsPanel(status, routeReport, checkingRoute, onCheckRoute, onCopy)
            ConnectionOptionsMenu(coverage, destinationFamily, true, connectionOptionsOpen,
                { connectionOptionsOpen = !connectionOptionsOpen }, onCoverage, onDestinationFamily)
            if (activeMode.id in nativeModes) {
                Panel {
                    MenuDisclosureHeader("Native method & diagnostics", nativeDetailsOpen) {
                        nativeDetailsOpen = !nativeDetailsOpen
                    }
                    MenuDisclosureBody(nativeDetailsOpen) {
                        NativeMethodPanel(activeMode.id, nativeMethod, onNativeMethod, false, state)
                    }
                }
            }
            if (activeMode.available && activeMode.id in listOf("balanced", "aether") && connectionOptionsOpen) {
                UpstreamPanel(activeMode.id, upstream, onUpstream, false)
            }
        }
        // Compact one-row shortcut keeps the Connect canvas clean and iOS-like
        // while keeping Route plan, Targets and Split apps one tap away.
        Panel(padding = DesignTokens.space14, onClick = { onOpenRoutes(ROUTES_SECTION_PLAN) }) {
            val colors = LocalNoirColors.current
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Route, if (routePlan.busy) colors.probing else colors.accent, 36.dp)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("Routes & split apps", color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text(if (routePlan.busy) "Route test running · tap to view" else "Route plan, targets and per-app rules",
                        color = colors.textSecondary, fontSize = 12.sp)
                }
                Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(18.dp))
            }
        }
        if (coverage == "proxy") UsagePanel()
    }
    if (allProtocolsOpen) {
        ProtocolPingSheet(
            activeMode = activeMode.id,
            activeMethod = nativeMethod,
            canPick = !locked,
            onPick = onSelectProtocol,
            onDismiss = { allProtocolsOpen = false }
        )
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
    mode: ConnectionMode, state: LinkState, method: String, country: String,
    coverage: String, vpnActive: Boolean, exitConfirmed: Boolean, exitBusy: Boolean, exitError: String, failed: Boolean, connectBlocked: Boolean, manualTesting: Boolean,
    servicePhase: String, connectedAt: Long, aetherQuickDirty: Boolean, onPower: () -> Unit
) {
    val colors = LocalNoirColors.current
    Column(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        val coverageHealthy = coverage == "proxy" || vpnActive
        val verifying = state == LinkState.Active && !exitConfirmed && exitBusy
        val verificationFailed = state == LinkState.Active && !exitConfirmed && !exitBusy && exitError.isNotBlank()
        val orbFailed = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) || (state == LinkState.Active && !coverageHealthy)
        PowerOrb(state, exitConfirmed && coverageHealthy, verifying, orbFailed, connectBlocked, onPower)
        Spacer(Modifier.height(14.dp))
        Text(
            when (state) {
                LinkState.Active -> when {
                    !coverageHealthy -> "VPN inactive"
                    verifying -> "Verifying connection…"
                    verificationFailed -> "Exit verification failed"
                    !exitConfirmed -> "Route ready · IP unverified"
                    coverage != "proxy" -> "VPN active"
                    else -> "Connected"
                }
                LinkState.Connecting -> if (servicePhase == "recovering") "Recovering…" else "Connecting…"
                LinkState.Disconnecting -> "Disconnecting…"
                LinkState.Unavailable -> "Not available yet"
                LinkState.Idle -> if (manualTesting) "Testing routes…" else if (connectBlocked) "Connection paused" else if (orbFailed) "Connection failed" else if (aetherQuickDirty) "Save & connect" else "Tap to connect"
            },
            color = colors.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.7).sp,
            textAlign = TextAlign.Center, modifier = Modifier.padding(horizontal = 16.dp)
                .semantics { liveRegion = LiveRegionMode.Polite }
        )
        when {
            state == LinkState.Active && exitConfirmed && coverageHealthy && connectedAt > 0L -> {
                Spacer(Modifier.height(6.dp))
                Uptime(connectedAt)
            }
            state == LinkState.Unavailable -> {
                Spacer(Modifier.height(6.dp))
                Text(mode.limitation.ifBlank { "This desktop core has not been ported." },
                    color = colors.probing, fontSize = 13.sp, textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 24.dp))
            }
            state == LinkState.Idle -> {
                Spacer(Modifier.height(6.dp))
                Text(
                    if (manualTesting) "Offline manual test · no VPN started"
                    else "${mode.title} · " + when (coverage) {
                        "vpn" -> "VPN coverage"
                        "both" -> "VPN + local proxy"
                        else -> "proxy apps only"
                    },
                    color = colors.textSecondary, fontSize = 13.sp, textAlign = TextAlign.Center
                )
            }
        }
        if (state == LinkState.Active && exitConfirmed && coverageHealthy) {
            Spacer(Modifier.height(12.dp))
            @OptIn(ExperimentalLayoutApi::class)
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.padding(horizontal = 16.dp)
            ) {
                val code = country.trim().uppercase()
                val flag = code.takeIf { it.length == 2 && it.all { ch -> ch in 'A'..'Z' } }?.let(::flagOf)
                Tag(if (flag == null) mode.title else "$flag ${mode.title}", colors.connected)
                Tag(if (coverage == "proxy") "Local proxy" else "Packet VPN active", colors.accent)
                if (method.isNotBlank()) Tag(method, colors.accent)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ShapingShortcuts(shaping: AetherTlsState, enabled: Boolean, onOpen: (String) -> Unit) {
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Connection tuning", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f))
            if (shaping.dirty) Text("Unsaved", color = K.amber, fontSize = 12.sp)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            listOf(
                "sni" to "SNI",
                "fingerprint" to "Fingerprint",
                "fragment" to "Fragment"
            ).forEach { (axis, title) ->
                AssistChip(onClick = { onOpen(axis) }, label = { Text(title) }, enabled = enabled,
                    trailingIcon = { Icon(KIcons.ChevronRight, null, modifier = Modifier.size(14.dp)) })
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
        color = LocalNoirColors.current.connected, fontSize = 15.sp, fontFamily = K.mono, fontWeight = FontWeight.Medium
    )
}

@Composable
private fun PowerOrb(state: LinkState, exitConfirmed: Boolean, verifying: Boolean, failed: Boolean, connectBlocked: Boolean, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val active = state == LinkState.Active
    val connecting = state == LinkState.Connecting
    val busy = connecting || verifying || state == LinkState.Disconnecting
    val enabled = active || connecting ||
        (state != LinkState.Disconnecting && state != LinkState.Unavailable && !connectBlocked)
    val interaction = remember { MutableInteractionSource() }
    val iconColor by animateColorAsState(
        if (failed) colors.error else if (verifying) colors.probing else when (state) {
            LinkState.Active -> if (exitConfirmed) colors.connected else colors.probing
            LinkState.Connecting -> colors.accent
            LinkState.Disconnecting -> colors.probing
            LinkState.Idle -> if (connectBlocked) colors.textSecondary.copy(alpha = 0.6f) else colors.textPrimary
            LinkState.Unavailable -> colors.textSecondary.copy(alpha = 0.5f)
        },
        tween(160), label = "orbIcon"
    )
    // Keep the stable connected state static to avoid continuous redraws.
    val motion = if (busy) {
        val transition = rememberInfiniteTransition(label = "orb")
        transition.animateFloat(0f, 1f, infiniteRepeatable(
            tween(820, easing = LinearEasing)), label = "orbMotion")
    } else null
    // The main action stays visible on compact-height and landscape phones.
    val screenHeight = androidx.compose.ui.platform.LocalConfiguration.current.screenHeightDp
    val orbSize = when {
        screenHeight < 600 -> 168.dp
        screenHeight < 760 -> 196.dp
        else -> 232.dp
    }
    Box(
        Modifier.size(orbSize)
            .pressSpring(interaction, 0.94f)
            .semantics { contentDescription = when (state) {
                LinkState.Active -> if (verifying) "Cancel verification and disconnect" else "Disconnect"; LinkState.Connecting -> "Cancel connection"
                LinkState.Disconnecting -> "Disconnecting"
                LinkState.Unavailable -> "Mode unavailable"
                LinkState.Idle -> if (connectBlocked) "Connect unavailable while route work is pending" else "Connect"
            } }
            .clip(CircleShape)
            .clickable(interactionSource = interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val r = size.minDimension / 2
            val glow = if (failed) colors.error else when (state) {
                LinkState.Active -> if (exitConfirmed) colors.connected else colors.probing
                LinkState.Connecting -> colors.accent
                LinkState.Disconnecting -> colors.probing
                else -> if (isGlass) colors.accent else colors.border
            }
            drawCircle(
                Brush.radialGradient(
                    listOf(glow.copy(alpha = if (active || busy) 0.30f else if (isGlass) 0.14f else 0.08f), Color.Transparent),
                    center, r
                ), r
            )
            if (active || isGlass) {
                drawCircle(glow.copy(alpha = if (active) 0.22f else 0.10f), r * 0.90f, style = Stroke(1.2.dp.toPx()))
            }
            val ringR = r * 0.72f
            val ringTopLeft = Offset(center.x - ringR, center.y - ringR)
            val ringSize = Size(ringR * 2, ringR * 2)
            drawCircle(if (isGlass) Color(0x24FFFFFF) else colors.border, ringR, style = Stroke(if (isGlass) 4.dp.toPx() else 6.dp.toPx()))
            when {
                failed -> drawCircle(colors.error, ringR, style = Stroke(5.dp.toPx()))
                active && !verifying -> drawCircle(Brush.sweepGradient(
                    if (exitConfirmed) listOf(colors.connected, colors.accent, colors.connected)
                    else listOf(colors.probing, colors.textSecondary, colors.probing),
                    center), ringR, style = Stroke(5.dp.toPx()))
                busy -> rotate((motion?.value ?: 0f) * 360f) {
                    val progressColor = if (verifying || state == LinkState.Disconnecting) colors.probing else colors.accent
                    drawArc(Brush.sweepGradient(listOf(Color.Transparent, progressColor, progressColor), center),
                        0f, 300f, false, ringTopLeft, ringSize, style = Stroke(5.dp.toPx(), cap = StrokeCap.Round))
                }
            }
            val domeR = r * 0.60f
            drawCircle(
                Brush.radialGradient(
                    if (isGlass) listOf(Color(0x55FFFFFF), colors.surface, colors.card)
                    else listOf(colors.surface, colors.card),
                    center.copy(y = center.y - r * 0.26f), r * 0.78f
                ), domeR
            )
            if (isGlass) {
                // Crisp iOS Liquid-Glass top specular rim catching light across the dome.
                val domeTL = Offset(center.x - domeR, center.y - domeR)
                val domeSize = Size(domeR * 2, domeR * 2)
                drawArc(
                    Brush.verticalGradient(listOf(Color(0x78FFFFFF), Color.Transparent)),
                    200f, 140f, false, domeTL, domeSize, style = Stroke(1.6.dp.toPx(), cap = StrokeCap.Round)
                )
            }
            drawCircle(
                if (active || failed) glow.copy(alpha = 0.42f) else if (isGlass) Color(0x38FFFFFF) else colors.border,
                domeR, style = Stroke(1.dp.toPx())
            )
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
private fun ConnectionOptionsMenu(
    coverage: String, destinationFamily: String, locked: Boolean, expanded: Boolean, onToggle: () -> Unit,
    onCoverage: (String) -> Unit, onDestinationFamily: (String) -> Unit
) {
    val coverageLabel = when (coverage) {
        "proxy" -> "Proxy"
        "both" -> "VPN + proxy"
        else -> "VPN"
    }
    val family = when (destinationFamily) {
        "ipv4" -> "IPv4 only"
        "ipv6" -> "IPv6 only"
        else -> "IPv4 + IPv6"
    }
    Panel {
        MenuDisclosureHeader("Connection options", expanded,
            "$coverageLabel · $family" + if (locked) " · Locked" else "", onToggle)
        MenuDisclosureBody(expanded) {
            CoverageCard(coverage, onCoverage, !locked)
            Hairline()
            SectionLabel("Destination IP family")
            Segmented(listOf("ipv4" to "IPv4 only", "both" to "Both", "ipv6" to "IPv6 only"),
                destinationFamily, onDestinationFamily, enabled = !locked)
            Text("Controls destinations inside the tunnel, not the IP family Aether uses to reach its server.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
            Text("Incompatible destinations fail instead of falling back. TLS fronting requires Both.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
            if (locked) Text("Disconnect to change the destination family.", color = K.faint, fontSize = 11.sp)
        }
    }
}

@Composable
private fun CoverageCard(coverage: String, onCoverage: (String) -> Unit, enabled: Boolean) {
    val vpn = coverage != "proxy"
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

/** Regional-indicator emoji for an ISO country code, e.g. "GB" -> 🇬🇧. */
internal fun flagOf(country: String): String =
    if (country.length != 2 || !country.all { it in 'A'..'Z' }) "🌐"
    else String(Character.toChars(0x1F1E6 + (country[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (country[1] - 'A')))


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
            modes.forEach { mode ->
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
private fun ConnectionCountryControl(mode: String, method: String, enabled: Boolean) {
    val countryKey = when {
        mode == "psiphon" -> "psiphon_region"
        mode != "aether" -> return
        method.startsWith("gool-") -> "aether_gool_exit_loc"
        method in setOf("masque-h2", "masque-h3") -> "masque_country"
        method == "wireguard" -> "wg_country"
        method in setOf("mim-h2", "mim-h3") -> "mim_country"
        method == "wiw" -> "wiw_country"
        else -> return
    }
    val prefs = androidx.compose.ui.platform.LocalContext.current
        .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
    var saved by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all)) }
    DisposableEffect(prefs) {
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, _ ->
            saved = ConnectionOptions.from(prefs.all)
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        saved = ConnectionOptions.from(prefs.all)
        onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    val value = when (countryKey) {
        "psiphon_region" -> saved.psiphonRegion
        "aether_gool_exit_loc" -> saved.goolExitLoc
        else -> aetherRouteValues(saved.aetherRoutes)?.optString(countryKey).orEmpty()
    }
    var error by remember(countryKey) { mutableStateOf("") }
    val modern = remember { Mobilebridge.aetherModernOptionsAvailable() }
    Hairline()
    CountryPicker(value, { choice ->
        if (enabled) {
            error = runCatching {
                val current = ConnectionOptions.from(prefs.all)
                when (countryKey) {
                    "psiphon_region" -> prefs.edit().putString(countryKey, choice).apply()
                    "aether_gool_exit_loc" -> {
                        Mobilebridge.validateAetherTransportLocation(current.handshakeVia, current.nat64, current.h3Opener, choice)
                        prefs.edit().putString(countryKey, choice).apply()
                    }
                    else -> {
                        val routes = JSONObject(current.aetherRoutes)
                        if (choice == "auto") routes.remove(countryKey) else routes.put(countryKey, choice)
                        val normalized = Mobilebridge.normalizeAetherRouteSettings(routes.toString(), current.sni,
                            current.socksPort.toLong(), current.httpPort.toLong())
                        prefs.edit().putString("aether_route_options", normalized).apply()
                    }
                }
            }.exceptionOrNull()?.message.orEmpty()
        }
    }, "Exit country", enabled = enabled && (countryKey != "aether_gool_exit_loc" || modern),
        defaultValue = if (mode == "psiphon") "" else "auto")
    val forcedWarpCountry = countryKey in setOf("masque_country", "wg_country", "mim_country", "wiw_country") &&
        value.trim().lowercase() !in setOf("", "auto", "any", "off")
    if (error.isNotBlank()) Note(error, Tone.Danger)
    else if (countryKey == "aether_gool_exit_loc" && !modern) Note("Gool country selection requires Aether 2.5 or newer.", Tone.Warn)
    else if (forcedWarpCountry) Note("Forcing a country on WARP often rejects working exits (IR via FRA) and causes endless reconnecting. Use Auto, or Gool / Psiphon for a country.", Tone.Warn)
    else Text("Applies on next connection · availability is verified at connection time.",
        color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
}

@Composable
private fun NativeMethodPanel(
    mode: String, method: String, onMethod: (String) -> Unit, enabled: Boolean, state: LinkState,
    tuning: (@Composable () -> Unit)? = null
) {
    val choices = remember(mode) {
        runCatching {
            val catalog = JSONObject(Mobilebridge.aetherProfileCatalog(mode, "auto"))
            val methods = catalog.getJSONArray("methods")
            (0 until methods.length()).map { i ->
                val item = methods.getJSONObject(i)
                item.getString("id") to item.getString("title")
            }
        }.getOrElse { emptyList() }
    }
    var expanded by remember { mutableStateOf(false) }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconTile(KIcons.Bolt, K.cyan)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(if (mode == "aether") "Aether method" else "Connection method", color = K.muted, fontSize = 12.sp)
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
        tuning?.invoke()
        if (state != LinkState.Active) {
            ConnectionCountryControl(mode, method, enabled)
        }
        var aetherDetails by rememberSaveable { mutableStateOf(false) }
        if (tuning != null) {
            MenuDisclosureHeader("Aether details", aetherDetails, "WARP identity and optional H2 carrier") {
                aetherDetails = !aetherDetails
            }
        }
        val showDetails = tuning == null || aetherDetails
        MenuDisclosureBody(showDetails) {
        val needsWARP = mode == "aether" || (mode == "psiphon" && method == "psiphon-warp")
        if (needsWARP && state != LinkState.Active && showDetails) {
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
        if (choices.isEmpty()) {
            Note("Native method catalog unavailable. Check the packaged Aether core before starting.", Tone.Warn)
        } else if (choices.none { it.first == method }) {
            Note("The saved method is no longer compatible with this mode. Select a supported method before connecting.", Tone.Warn)
        }
        if (mode == "aether" && showDetails) {
            Note("Aether is a WARP connection, not a switch that enables Psiphon or Tor. H2, H3 and WireGuard require a saved WARP key; missing keys are registered before the first scan.")
            val prefs = androidx.compose.ui.platform.LocalContext.current
                .getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE)
            var viaFast by remember(prefs) { mutableStateOf(prefs.getBoolean("aether_via_fast", false)) }
            var savedFragment by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all).fragmentation) }
            var savedRoutes by remember(prefs) { mutableStateOf(ConnectionOptions.from(prefs.all).aetherRoutes) }
            DisposableEffect(prefs) {
                val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
                    if (key == null || key == "aether_fragment") savedFragment = ConnectionOptions.from(prefs.all).fragmentation
                    if (key == null || key == "aether_route_options") savedRoutes = ConnectionOptions.from(prefs.all).aetherRoutes
                    if (key == null || key == "aether_via_fast") viaFast = prefs.getBoolean("aether_via_fast", false)
                }
                prefs.registerOnSharedPreferenceChangeListener(listener)
                savedFragment = ConnectionOptions.from(prefs.all).fragmentation
                savedRoutes = ConnectionOptions.from(prefs.all).aetherRoutes
                viaFast = prefs.getBoolean("aether_via_fast", false)
                onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
            }
            val routeValues = remember(savedRoutes) { aetherRouteValues(savedRoutes) }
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
        var coreLog by remember(mode) { mutableStateOf("") }
        var logsOpen by rememberSaveable(mode) { mutableStateOf(false) }
        MenuDisclosureHeader("Core diagnostics", logsOpen) { logsOpen = !logsOpen }
        MenuDisclosureBody(logsOpen) {
        if (logsOpen) key(mode, state) {
            WhileVisible {
                do {
                    coreLog = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        runCatching { Mobilebridge.nativeLog() }.getOrDefault("")
                    }
                    if (state == LinkState.Idle || state == LinkState.Unavailable) break
                    delay(if (state == LinkState.Active) 5_000L else 2_000L)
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
