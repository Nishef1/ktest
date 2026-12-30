package com.nishef.ktest

// Phase B2 modularization: this file lives under ui/ for organization but
// deliberately keeps package com.nishef.ktest. All declarations it uses
// (K, Panel, state classes, panels) are internal to the module, so keeping
// one package avoids import churn and visibility changes during the move;
// only moved declarations that are referenced from their original file were
// promoted from private to internal. Names and signatures are unchanged.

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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import mobilebridge.Mobilebridge
import org.json.JSONObject

@Composable
internal fun PublicIpPanel(connected: Boolean, destinationFamily: String, canRefresh: Boolean,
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
    Panel(padding = 0.dp) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionLabel("IP & country")
            Spacer(Modifier.weight(1f))
            if (busy) Box(Modifier.offset(x = 10.dp).size(40.dp), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(16.dp), color = K.mint, strokeWidth = 2.dp)
            }
            else IconButton(onClick = { refresh++ }, enabled = canRefresh, modifier = Modifier.offset(x = 10.dp).size(40.dp)) {
                Icon(KIcons.Refresh, "Check IP again", tint = K.muted, modifier = Modifier.size(20.dp))
            }
        }
        for ((key, shortName) in families) {
            val direct = before?.optJSONObject(key)
            val exit = checkedExit?.optJSONObject(key)
            val missing = key == "ipv6" && families.size > 1 && direct?.optString("ip").isNullOrBlank()
            if (!missing) IpRow(if (connected) "Before $shortName" else "IP$shortName", direct, K.muted,
                placeholder = if (busyDirect) "Checking…" else if (before != null || !directError.isNullOrBlank())
                    "Not available" else "Not checked")
            val unchanged = exit != null && direct?.optString("ip").orEmpty().isNotBlank() &&
                exit.optString("ip") == direct?.optString("ip")
            if (connected) IpRow("Exit $shortName", exit,
                if (exit == null) K.amber else if (unchanged) K.text else K.mint,
                placeholder = if (exitBusy) "Checking…" else "Not verified")
            if (connected && unchanged) Text("Sites see your own address. This route opens blocked sites without changing it.",
                color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
            val failure = if (connected) checkedExit?.optString("${key}_error")
                else before?.optString("${key}_error")
            if (!failure.isNullOrBlank() && (key == "ipv4" || families.size == 1)) {
                Text(if (key == "ipv6") "No answer over IPv6. This network may not offer it."
                    else "The IPv4 check failed. Tap refresh to try again.",
                    color = K.amber, fontSize = 12.sp, lineHeight = 16.sp)
            }
        }
        if (!error.isNullOrBlank()) {
            Text("The IP check did not finish. Tap refresh to try again.",
                color = K.amber, fontSize = 12.sp, lineHeight = 16.sp)
        }
        }
    }
}

@Composable
private fun IpRow(label: String, info: JSONObject?, tint: androidx.compose.ui.graphics.Color,
                  placeholder: String = "Checking…") {
    Row(Modifier.fillMaxWidth().heightIn(min = 28.dp), verticalAlignment = Alignment.CenterVertically) {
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
            color = tint, fontSize = 12.sp, textAlign = TextAlign.End, modifier = Modifier.width(27.dp))
    }
}

private data class DirectIpSnapshot(val networkHandle: Long, val family: String, val report: JSONObject)
private var lastDirectIp: DirectIpSnapshot? = null
private val initialDirectIpCheck = java.util.concurrent.atomic.AtomicBoolean(false)

@Composable
internal fun EndpointsPanel(status: JSONObject, onCopy: (String) -> Unit) {
    Panel {
        SectionLabel("Local proxy")
        for ((label, key) in listOf("SOCKS5" to "socks", "HTTP" to "http")) {
            val address = status.optString(key)
            if (address.isNotBlank()) EndpointRow(label, address, onCopy)
        }
        if (status.optString("xray_error").isNotBlank()) {
            Note(if (status.optString("mode") == "sni-spoof")
                "SNI Spoof Xray failure: ${status.optString("xray_error")}"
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
        val filtering = status.optString("filtering")
        if (filtering.isNotBlank()) Note("Filtering on this network: $filtering")
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SiteCheckPanel(
    report: JSONObject?, checking: Boolean, exitNames: String?, onCheck: () -> Unit
) {
    val targets = report?.optJSONArray("targets")
    val rows = (0 until (targets?.length() ?: 0)).mapNotNull { targets?.optJSONObject(it) }
    val open = rows.count { it.optBoolean("Success") }
    var details by rememberSaveable { mutableStateOf(false) }
    Panel {
        Row(Modifier.semantics { liveRegion = LiveRegionMode.Polite }, verticalAlignment = Alignment.CenterVertically) {
            Text("Sites", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f))
            Text(when {
                checking -> "Trying routes…"
                report == null -> "Not checked"
                else -> "$open of ${rows.size} open"
            }, color = when {
                report == null -> K.muted
                open == rows.size -> K.mint
                else -> K.amber
            }, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }
        if (checking) LinearProgressIndicator(Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.faint.copy(alpha = .25f))
        if (rows.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                rows.forEach { row ->
                    val tone = when {
                        row.optBoolean("Skipped") -> K.faint
                        row.optBoolean("Success") -> K.mint
                        else -> K.amber
                    }
                    Row(
                        Modifier.border(1.dp, tone.copy(alpha = .45f), RoundedCornerShape(50))
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                            .semantics(mergeDescendants = true) {
                                contentDescription = row.optString("Target") + when {
                                    row.optBoolean("Skipped") -> ", not checked"
                                    row.optBoolean("Success") -> ", open"
                                    else -> ", not open"
                                }
                            },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(if (row.optBoolean("Success")) KIcons.Check else KIcons.Close, null,
                            tint = tone, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(row.optString("Target"), color = K.text, fontSize = 12.sp)
                    }
                }
            }
            if (open < rows.size && exitNames != null) {
                Note("A site no direct route opens is retried through a $exitNames exit, which can take a few minutes. Check again after that.")
            }
        }
        if (details) rows.forEach { row ->
            val success = row.optBoolean("Success")
            Row(verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1f)) {
                    Text(row.optString("Target"), color = K.text, fontSize = 13.sp)
                    val detail = row.optString("Detail")
                    if (!success && detail.isNotBlank()) Text(detail, color = K.faint, fontSize = 11.sp,
                        maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
                Text(if (row.optBoolean("Skipped")) "skipped" else "${row.optLong("Took") / 1_000_000} ms",
                    color = K.muted, fontSize = 12.sp, fontFamily = K.mono)
            }
        }
        MediaChecks(remember(report) { parseMedia(report?.optJSONArray("media")) })
        if (details && report != null) Note(report.optString("note"))
        SecondaryButton(if (checking) "Checking…" else "Check sites again", onCheck,
            Modifier.fillMaxWidth(), busy = checking, icon = KIcons.Check)
        if (rows.isNotEmpty()) {
            SecondaryButton(if (details) "Hide details" else "Show details", { details = !details },
                Modifier.fillMaxWidth())
        }
    }
}

@Composable
private fun EndpointRow(label: String, address: String, onCopy: (String) -> Unit) {
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1600); copied = false } }
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(shape).background(K.surfaceHigh).border(1.dp, K.stroke, shape)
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
internal fun UsagePanel() {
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
