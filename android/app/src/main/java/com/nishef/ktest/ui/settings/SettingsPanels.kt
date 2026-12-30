package com.nishef.ktest

// Phase B2 modularization: this file lives under ui/ for organization but
// deliberately keeps package com.nishef.ktest. All declarations it uses
// (K, Panel, state classes, panels) are internal to the module, so keeping
// one package avoids import churn and visibility changes during the move;
// only moved declarations that are referenced from their original file were
// promoted from private to internal. Names and signatures are unchanged.

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

@Composable
internal fun ActiveSettingsPanel(
    saved: ConnectionOptions, savedValues: Map<String, *>,
    active: ActiveConnectionSettings?, status: JSONObject,
    serviceState: String, vpnState: String, onRefreshCore: () -> Unit
) {
    var expanded by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
    Panel {
        val savedMode = (savedValues["mode"] as? String ?: "aether").let { if (it == "serverless") "aether" else it }
        val savedMethod = savedValues["method_$savedMode"] as? String ?: if (savedMode == "sni-spoof") "" else "auto"
        val savedCoverage = normalizeCoverage(savedValues["coverage"] as? String)
        val savedFamily = savedValues["destination_family"] as? String ?: "both"
        val session = active?.options
        val differs = active != null && (saved != session || savedMode != active.mode ||
            savedMethod != active.requestedMethod || savedFamily != active.family ||
            savedCoverage != active.requestedCoverage)
        MenuDisclosureHeader("Session and saved settings", expanded,
            if (active == null) "Next connection · $savedMode" else "Session · ${active.mode}") {
            expanded = !expanded
        }
        if (differs) Note("Saved preferences differ from the session inputs. They will be used on the next manual connection.", Tone.Warn)
        MenuDisclosureBody(expanded) {
        KeyValue("Saved mode", savedMode)
        KeyValue("Saved method", savedMethod)
        KeyValue("Saved coverage", when (savedCoverage) { "proxy" -> "Local proxy"; "both" -> "VPN + proxy"; else -> "System-wide VPN" })
        KeyValue("Saved destination family", savedFamily)
        Hairline()
        if (active == null) {
            Note(if (serviceState in setOf("connecting", "recovering", "verifying", "activating_vpn", "disconnecting"))
                "Connection is changing. Active settings are not confirmed yet."
            else "No confirmed active session. Saved settings apply to the next connection.")
        } else {
            val initial = JSONObject(active.coreReport)
            val sameSession = status.optLong("generation", -1) == initial.optLong("generation", -2)
            val currentMatches = status.optBoolean("running") && sameSession
            val current = if (currentMatches) status else initial
            if (!currentMatches) Note("No matching live core report. Values below were observed at session activation, not confirmed now.", Tone.Warn)
            SectionLabel(if (currentMatches) "Last observed active core" else "Historical · session activation")
            KeyValue("Mode", current.optString("mode", active.mode))
            KeyValue("Requested method", active.requestedMethod)
            KeyValue("Core-selected method", current.optString("method").ifBlank { "Not reported" })
            KeyValue("Effective transport options", current.optString("tls_summary").ifBlank { "Not reported / not applicable" })
            KeyValue("DNS policy", current.optString("dns_policy").ifBlank { "Not reported" })
            KeyValue("Configured DNS", current.optString("dns_override").ifBlank { "Auto / default" }, mono = true)
            KeyValue("Destination family", current.optString("destination_family", active.family))
            KeyValue("Session coverage selection", active.requestedCoverage)
            KeyValue("Coverage", if (active.vpn && vpnState == "tun_running_unverified") "VPN adapter running" else if (active.vpn) "VPN not confirmed" else "Local proxy")
            KeyValue(if (currentMatches) "Active SOCKS5" else "SOCKS5 at activation", current.optString("socks").ifBlank { "Not reported" }, mono = true)
            KeyValue(if (currentMatches) "Active HTTP" else "HTTP at activation", current.optString("http").ifBlank { "Not reported" }, mono = true)
            KeyValue("Core fronting", if (current.optBoolean("fronting")) "Enabled in core" else "Off")
            current.optString("front_disabled").takeIf { it.isNotBlank() }?.let { Note(it, Tone.Warn) }
            SecondaryButton("Refresh core report", onRefreshCore, Modifier.fillMaxWidth())
            Hairline()
            Note("Session input values below are not proof that every transport uses them. Auto selection can choose a different effective method.")
        }
        fun display(value: String) = value.ifBlank { "Auto / default" }
        fun yesNo(value: Boolean) = if (value) "On" else "Off"
        val rows = listOf(
            Triple("DNS", display(saved.dns), session?.dns?.let(::display)),
            Triple("Fingerprint", saved.fingerprint, session?.fingerprint),
            Triple("MASQUE SNI", saved.sni, session?.sni),
            Triple("Fragmentation", saved.fragmentation, session?.fragmentation),
            Triple("Requested Gool country", saved.goolExitLoc, session?.goolExitLoc),
            Triple("Gool NAT64", saved.nat64, session?.nat64),
            Triple("H3 helper", saved.handshakeVia, session?.handshakeVia),
            Triple("H3 opener", saved.h3Opener, session?.h3Opener),
            Triple("Psiphon region", display(saved.psiphonRegion), session?.psiphonRegion?.let(::display)),
            Triple("Native via Aether", yesNo(saved.nativeViaAether), session?.nativeViaAether?.let(::yesNo)),
            Triple("Aether via Fast", yesNo(saved.aetherViaFast), session?.aetherViaFast?.let(::yesNo)),
            Triple("Native via Fast", yesNo(saved.nativeViaFast), session?.nativeViaFast?.let(::yesNo)),
            Triple("Mozilla via Fast", yesNo(saved.mozillaViaFast), session?.mozillaViaFast?.let(::yesNo)),
            Triple("SOCKS5 port", saved.socksPort.toString(), session?.socksPort?.toString()),
            Triple("HTTP port", saved.httpPort.toString(), session?.httpPort?.toString()),
            Triple("Fronting opt-in", yesNo(saved.fronting), session?.fronting?.let(::yesNo)),
            Triple("App routing", "${saved.splitMode} · ${saved.splitPackages.size}",
                session?.let { if (active?.vpn == true) "${it.splitMode} · ${it.splitPackages.size}" else "Not applied (proxy only)" }),
            Triple("Iran direct", yesNo(saved.iranDirect), session?.let {
                if (active?.vpn == true) yesNo(it.iranDirect) else "Not applied"
            }),
            Triple("Direct domains", display(saved.splitDomains), session?.let { if (active?.vpn == true) display(it.splitDomains) else "Not applied" }),
            Triple("Direct CIDRs", display(saved.splitCIDRs), session?.let { if (active?.vpn == true) display(it.splitCIDRs) else "Not applied" }),
            Triple("Blocked domains", display(saved.splitBlockedDomains), session?.let { if (active?.vpn == true) display(it.splitBlockedDomains) else "Not applied" }),
            Triple("Blocked CIDRs", display(saved.splitBlockedCIDRs), session?.let { if (active?.vpn == true) display(it.splitBlockedCIDRs) else "Not applied" }),
            Triple("Bypass LAN", yesNo(saved.splitLAN), session?.let { if (active?.vpn == true) yesNo(it.splitLAN) else "Not applied" })
        )
        val savedRoutes = aetherRouteValues(saved.aetherRoutes)
        val sessionRoutes = session?.let { aetherRouteValues(it.aetherRoutes) }
        val routeRows = aetherRouteGroups.values.flatten().mapNotNull { field ->
            val stored = savedRoutes?.optString(field.key).orEmpty()
            val input = sessionRoutes?.optString(field.key)
            if (!configuredRouteValue(stored) && !configuredRouteValue(input.orEmpty())) null
            else Triple(field.label, display(stored), input?.let(::display))
        }
        if (savedRoutes == null) Note("Saved advanced route settings are invalid.", Tone.Warn)
        (rows + routeRows).forEach { (label, stored, input) ->
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                KeyValue("$label · saved", stored)
                if (input != null) KeyValue("Session input", input, if (input == stored) K.muted else K.amber)
            }
        }
        }
    }
}

@Composable
internal fun PrivacyRow(icon: ImageVector, title: String, body: String) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = K.mint, modifier = Modifier.padding(top = 2.dp).size(18.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = K.text, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(body, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
internal fun AppMark(size: androidx.compose.ui.unit.Dp = 36.dp) {
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.3f)).background(K.accentBrush),
        contentAlignment = Alignment.Center
    ) { Icon(KIcons.Power, null, tint = K.bg, modifier = Modifier.size(size * 0.56f)) }
}

@Composable
internal fun ManualDnsPanel(saved: String, editable: Boolean, canStart: () -> Boolean, onSave: (String) -> Unit) {
    var draft by androidx.compose.runtime.saveable.rememberSaveable(saved) { mutableStateOf(saved) }
    var error by remember(saved) { mutableStateOf<String?>(null) }
    var open by remember { mutableStateOf(false) }
    val presets = listOf(
        "" to "Automatic",
        "1.1.1.1:53" to "Cloudflare · standard",
        "1.1.1.2:53" to "Cloudflare · malware protection",
        "8.8.8.8:53" to "Google Public DNS",
        "9.9.9.9:53" to "Quad9 · security",
        "94.140.14.14:53" to "AdGuard · ads & trackers",
        "94.140.15.15:53" to "AdGuard · alternate",
        "[2606:4700:4700::1111]:53" to "Cloudflare IPv6",
        "[2001:4860:4860::8888]:53" to "Google IPv6"
    )
    val adBlock = saved in setOf("94.140.14.14:53", "94.140.15.15:53")
    Panel {
        SectionLabel("DNS resolver")
        Box {
            SecondaryButton(presets.firstOrNull { it.first == draft }?.second ?: "Custom DNS",
                { open = true }, Modifier.fillMaxWidth(), enabled = editable)
            DropdownMenu(open, { open = false }) {
                presets.forEach { (address, title) ->
                    DropdownMenuItem(text = { Text(title) }, onClick = {
                        draft = address
                        error = null
                        open = false
                    })
                }
            }
        }
        Hairline()
        KeyValue("Ad & tracker blocking", if (adBlock) "Enabled · AdGuard DNS" else "Off")
        SecondaryButton(if (adBlock) "Disable blocking · use Auto" else "Enable ad & tracker blocking", {
            if (canStart()) {
                val next = if (adBlock) "" else "94.140.14.14:53"
                runCatching { Mobilebridge.validateDNSOverride(next) }.onSuccess {
                    onSave(it)
                    draft = it
                    error = null
                }.onFailure { error = it.message ?: "Invalid DNS address" }
            }
        }, Modifier.fillMaxWidth(), enabled = editable)
        Note("DNS filtering blocks known advertising and tracking domains. It cannot remove ads served from the same domain as content or traffic using independent DNS.")
        if (adBlock) Note("No unfiltered DNS fallback for this preset.", Tone.Warn)
        KeyValue("Saved DNS", saved.ifBlank { "Automatic" }, mono = true)
        KField(draft, { draft = it; error = null }, "DNS IP or IP:port (empty = Auto)",
            enabled = editable, mono = true)
        Note("IPv4 or IPv6 literal; IPv6 with a port must use brackets. Manual DNS is ordinary UDP/TCP, not encrypted DoH. Protected modes send it through their exit; local modes use the selected resolver directly. Auto uses the existing DNS policy.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SecondaryButton("Save DNS", {
                if (canStart()) {
                    try {
                        val normalized = Mobilebridge.validateDNSOverride(draft)
                        onSave(normalized)
                        draft = normalized
                        error = null
                    } catch (e: Exception) {
                        error = e.message ?: "Invalid DNS address"
                    }
                }
            }, Modifier.weight(1f), enabled = editable && draft != saved)
            SecondaryButton("Automatic", {
                if (canStart()) {
                    onSave("")
                    draft = ""
                    error = null
                }
            }, Modifier.weight(1f), enabled = editable && (saved.isNotBlank() || draft.isNotBlank()))
        }
        error?.let { Note(it, Tone.Warn) }
        Note("Saved for the next connection. Standard custom DNS can use encrypted fallback. AdGuard filtering does not fall back to unfiltered DNS.")
    }
}

internal data class SettingsDestination(val id: Int, val title: String, val detail: String, val icon: ImageVector)

@Composable
internal fun SettingsDestinationGroup(title: String, items: List<SettingsDestination>, onOpen: (Int) -> Unit) {
    // Classic iOS Inset Grouped anatomy: uppercase label above the rounded glass container.
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            title.uppercase(),
            color = K.muted,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.8.sp,
            modifier = Modifier.padding(start = 16.dp, top = 4.dp)
        )
        Panel(padding = 0.dp) {
            Column {
                items.forEachIndexed { index, item ->
                    SettingsDestinationRow(item) { onOpen(item.id) }
                    if (index < items.lastIndex) {
                        Box(Modifier.padding(start = 60.dp)) { Hairline() }
                    }
                }
            }
        }
    }
}

@Composable
internal fun SettingsDestinationRow(item: SettingsDestination, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier.fillMaxWidth()
            .pressSpring(interaction, 0.98f)
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        IconTile(item.icon, K.cyan, 34.dp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(item.title, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(item.detail, color = K.muted, fontSize = 12.sp, maxLines = 1, lineHeight = 16.sp)
        }
        Icon(KIcons.ChevronRight, null, tint = K.faint, modifier = Modifier.size(18.dp))
    }
}

@Composable
internal fun SettingsBack(parent: String, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier.heightIn(min = 44.dp)
            .pressSpring(interaction, 0.94f)
            .clip(RoundedCornerShape(999.dp))
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick)
            .padding(end = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(KIcons.ExpandMore, null, tint = K.cyan, modifier = Modifier.rotate(90f))
        Spacer(Modifier.width(4.dp))
        Text(parent, color = K.cyan, fontSize = 15.sp, fontWeight = FontWeight.Medium)
    }
}
