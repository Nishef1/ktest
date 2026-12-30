package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

@Composable
internal fun ProtocolList(
    items: List<ProtocolItem>, selectedMode: String, selectedMethod: String, state: ProtocolsState,
    scope: CoroutineScope, editable: Boolean, onSelect: (ProtocolItem) -> Unit, onOpen: (ProtocolItem) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        ScreenTitle("Protocols", "Tap a protocol to use it or tune it for this network.")
        if (state.pinging) {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Testing ${state.pingDone} of ${state.pingTotal}", color = K.text, fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    TextButton(onClick = { state.stop() }) { Text("Stop") }
                }
                LinearProgressIndicator(
                    progress = { if (state.pingTotal > 0) state.pingDone.toFloat() / state.pingTotal else 0f },
                    modifier = Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.surfaceHigh
                )
            }
        } else {
            SecondaryButton("Test reachability of all", { state.pingAll(scope) }, Modifier.fillMaxWidth(),
                enabled = editable && !state.busy, icon = KIcons.Bolt)
        }
        if (!editable) Note("Disconnect to switch or tune protocols.")
        if (state.error.isNotBlank() && state.messageFor.isBlank()) Note(state.error, Tone.Danger)
        for ((group, entries) in items.groupBy { it.group }) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(group, color = K.muted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(start = 4.dp).semantics { heading() })
                Panel(padding = 4.dp) {
                    Column {
                        entries.forEach { item ->
                            val selected = item.mode == selectedMode &&
                                (item.mode != "aether" || item.method == selectedMethod)
                            ProtocolRow(item, selected, bestPing(state.results, item), editable,
                                { onSelect(item) }, { onOpen(item) })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ProtocolRow(
    item: ProtocolItem, selected: Boolean, ping: PingResult?, editable: Boolean,
    onSelect: () -> Unit, onOpen: () -> Unit
) {
    val colors = LocalNoirColors.current
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .background(if (selected) colors.accent.copy(alpha = 0.10f) else colors.card),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier.size(52.dp).selectable(selected = selected, enabled = editable, role = Role.RadioButton,
                onClick = onSelect).semantics { contentDescription = "Use ${item.title}" },
            contentAlignment = Alignment.Center
        ) {
            Box(
                Modifier.size(20.dp).clip(CircleShape)
                    .background(if (selected) colors.accent else colors.surface),
                contentAlignment = Alignment.Center
            ) {
                if (selected) Icon(KIcons.Check, null, tint = colors.canvas, modifier = Modifier.size(14.dp))
            }
        }
        Row(
            Modifier.weight(1f).heightIn(min = 60.dp).clickable(role = Role.Button, onClick = onOpen)
                .padding(end = 10.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(item.title, color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text(item.detail, color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp,
                    maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            if (ping != null) {
                Spacer(Modifier.width(8.dp))
                Text(
                    if (ping.rttMs >= 0L) "${ping.rttMs} ms" else if (ping.status == "unavailable") "N/A" else "Failed",
                    color = when {
                        ping.status == "verified" -> colors.connected
                        ping.rttMs >= 0L -> colors.accent
                        else -> colors.textSecondary
                    },
                    fontSize = 12.sp, fontFamily = K.mono
                )
            }
            Spacer(Modifier.width(4.dp))
            Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
internal fun ProtocolPage(
    item: ProtocolItem, selected: Boolean, state: ProtocolsState, scope: CoroutineScope,
    preferences: SharedPreferences, editable: Boolean, linkState: LinkState,
    methodSetting: String, onMethodSetting: (String) -> Unit,
    upstream: String, onUpstream: (String) -> Unit,
    onUse: () -> Unit, onBack: () -> Unit
) {
    val context = LocalContext.current
    LaunchedEffect(item.id) { state.clearFeedback(item.id) }
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        TextButton(onClick = onBack) {
            Icon(KIcons.ChevronRight, null, modifier = Modifier.size(18.dp).graphicsLayer { rotationZ = 180f })
            Spacer(Modifier.width(4.dp))
            Text("Protocols")
        }
        ScreenTitle(item.title, item.detail)
        if (!editable) Note("Disconnect to change these settings.")
        PrimaryButton(if (selected) "Selected for connecting" else "Use this protocol", onUse,
            enabled = editable && !selected && !state.busy)

        if (item.group == GROUP_SMART || item.group == GROUP_WARP) {
            val method = if (item.mode == "aether") item.method else "auto"
            OptimizeCard(state, editable) { state.optimize(scope, context, preferences, method) }
            if (item.group == GROUP_SMART || method == "auto") {
                Note("Balanced, Fast and WARP Automatic share these values.")
            }
            ProtocolEditor(method, state, preferences, editable)
            if (item.mode == "aether" && method in setOf("auto", "masque-h2", "gool-h2", "mim-h2")) {
                Panel {
                    PreferenceSwitch(preferences, "aether_via_fast", false, "Try local anti-DPI first",
                        "Carries the HTTP/2 handshake through the Fast helper.", editable)
                }
            }
            if (item.mode == "aether" || item.mode == "balanced") {
                Panel {
                    SectionLabel("Use your own exit instead")
                    KField(upstream, onUpstream, "SOCKS5 address, e.g. 127.0.0.1:9050", enabled = editable,
                        mono = true)
                }
            }
        }

        if (item.mode == "psiphon") {
            PsiphonSettings(preferences, editable, methodSetting, onMethodSetting)
        }
        if (item.mode == "tor") {
            Panel {
                PreferenceSwitch(preferences, "native_via_fast", true, "Try local anti-DPI first",
                    "Falls back to direct dialing when the helper cannot carry it.", editable)
            }
        }
        if (item.mode == "lantern") LanternSettings(editable, methodSetting, onMethodSetting)
        if (item.mode == "mozilla") {
            MozillaPanel(selectedCountry = methodSetting, onCountryChange = onMethodSetting, enabled = editable)
        }
        if (item.mode == "sni-spoof") {
            Panel {
                SectionLabel("Helper hostname")
                KField(methodSetting, onMethodSetting, "Blank uses the built-in default", enabled = editable)
                Note("Keeps your ISP address. TCP only.", Tone.Warn)
            }
        }

        VariantTests(item, state, scope, editable)
        if (item.mode in nativeModes) CoreLog(linkState)
    }
}

@Composable
private fun OptimizeCard(state: ProtocolsState, editable: Boolean, onOptimize: () -> Unit) {
    Panel {
        Text("Optimize for this network", color = K.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        Text("Tries real tunnels with different handshake settings, measures them and fills in the best values below. Takes a few minutes.",
            color = K.muted, fontSize = 13.sp, lineHeight = 18.sp)
        if (state.optimizing.isNotBlank()) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.surfaceHigh)
            Text(state.optimizeProgress, color = K.muted, fontSize = 12.sp, lineHeight = 16.sp, maxLines = 2,
                overflow = TextOverflow.Ellipsis)
            SecondaryButton("Cancel", { state.stop() }, Modifier.fillMaxWidth())
        } else {
            PrimaryButton("Optimize for this network", onOptimize, enabled = editable && !state.busy)
        }
        if (state.message.isNotBlank()) Note(state.message, Tone.Good)
        if (state.error.isNotBlank()) Note(state.error, Tone.Danger)
        if (state.report.isNotBlank() && state.optimizing.isBlank()) {
            var open by rememberSaveable { mutableStateOf(false) }
            MenuDisclosureHeader("Test details", open) { open = !open }
            if (open) Text(state.report, color = K.muted, fontSize = 11.sp, lineHeight = 15.sp, fontFamily = K.mono)
        }
    }
}

@Composable
private fun ProtocolEditor(method: String, state: ProtocolsState, preferences: SharedPreferences, editable: Boolean) {
    var saved by remember(method, state.revision) { mutableStateOf(loadProtocolValues(preferences, method)) }
    var draft by remember(method, state.revision) { mutableStateOf(saved) }
    var error by remember(method) { mutableStateOf("") }
    var advancedOpen by rememberSaveable(method) { mutableStateOf(false) }
    val keys = remember(method) { protocolFieldKeys(method) }
    val modern = remember { Mobilebridge.aetherModernOptionsAvailable() }
    val enabled = editable && state.optimizing.isBlank()
    val fields = protocolFields.filter { it.key in keys }

    fun visible(field: ProtocolField): Boolean = when (field.key) {
        "ech_domain", "ech_dns" -> draft.get("ech_mode") == "on"
        else -> true
    }

    for (section in listOf(SECTION_SHAPING, SECTION_ROUTE, SECTION_TLS)) {
        val own = fields.filter { it.section == section && visible(it) }
        if (own.isEmpty()) continue
        Panel {
            if (section == SECTION_TLS) {
                MenuDisclosureHeader(section, advancedOpen) { advancedOpen = !advancedOpen }
            } else {
                SectionLabel(section)
            }
            if (section != SECTION_TLS || advancedOpen) {
                own.forEach { field ->
                    FieldEditor(field, draft.get(field.key), enabled && (modern || field.key !in modernOnly)) { value ->
                        draft = draft.with(field.key, value)
                        error = ""
                    }
                }
            }
        }
    }

    if (draft != saved) {
        PrimaryButton("Save changes", {
            try {
                val checked = saveProtocolValues(preferences, method, draft)
                saved = checked
                draft = checked
                error = ""
            } catch (e: Exception) {
                error = e.message ?: "Invalid value"
            }
        }, enabled = enabled)
        SecondaryButton("Discard changes", { draft = saved; error = "" }, Modifier.fillMaxWidth())
    }
    if (error.isNotBlank()) Note(error, Tone.Danger)
    if (!sharedMethod(method) && preferences.contains(protocolPrefKey(method))) {
        TextButton(onClick = {
            preferences.edit().remove(protocolPrefKey(method)).apply()
            state.revision++
        }, enabled = enabled) { Text("Reset to the automatic values") }
    }
}

private val modernOnly = setOf("opener", "handshake_via", "h3_helper_region", "nat64", "gool_exit_loc",
    "masque_mtu", "gool_mtu", "mim_mtu")

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FieldEditor(field: ProtocolField, value: String, enabled: Boolean, onChange: (String) -> Unit) {
    when (field.kind) {
        FieldKind.Choice -> Column {
            Text(field.label, color = K.muted, fontSize = 12.sp)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                field.options.forEach { (option, label) ->
                    FilterChip(selected = value.ifBlank { "auto" }.equals(option, true),
                        onClick = { onChange(option) }, enabled = enabled, label = { Text(label) })
                }
            }
        }
        FieldKind.ExitCountry -> CountryPicker(value, onChange, field.label, enabled, allowPolicy = true)
        FieldKind.Country -> CountryPicker(value, onChange, field.label, enabled)
        FieldKind.Text, FieldKind.ServerName -> KField(value, onChange, field.label, enabled = enabled,
            mono = true, supporting = field.hint)
        FieldKind.Number -> KField(value, onChange, field.label, enabled = enabled, mono = true,
            keyboardType = androidx.compose.ui.text.input.KeyboardType.Number, supporting = field.hint)
    }
}

@Composable
internal fun PreferenceSwitch(
    preferences: SharedPreferences, key: String, default: Boolean, title: String, detail: String, enabled: Boolean
) {
    var checked by remember(key) { mutableStateOf(preferences.getBoolean(key, default)) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(detail, color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked, { checked = it; preferences.edit().putBoolean(key, it).apply() }, enabled = enabled)
    }
}

@Composable
private fun PsiphonSettings(
    preferences: SharedPreferences, editable: Boolean, method: String, onMethod: (String) -> Unit
) {
    val choices = remember {
        runCatching {
            val methods = JSONObject(Mobilebridge.aetherProfileCatalog("psiphon", "auto")).getJSONArray("methods")
            (0 until methods.length()).map {
                val entry = methods.getJSONObject(it)
                entry.getString("id") to entry.getString("title")
            }
        }.getOrDefault(emptyList())
    }
    var region by remember { mutableStateOf(preferences.getString("psiphon_region", "").orEmpty()) }
    var viaAether by remember { mutableStateOf(preferences.getBoolean("native_via_aether", false)) }
    Panel {
        SectionLabel("Route")
        if (choices.size > 1) {
            Column {
                choices.forEach { (id, title) ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        .selectable(selected = id == method, enabled = editable, role = Role.RadioButton) { onMethod(id) },
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(title, color = if (id == method) K.cyan else K.text, fontSize = 14.sp,
                            modifier = Modifier.weight(1f))
                        if (id == method) Icon(KIcons.Check, null, tint = K.cyan)
                    }
                }
            }
        }
        if (method == "auto") {
            Text("Order", color = K.muted, fontSize = 12.sp)
            Segmented(listOf("direct" to "CDN first", "warp" to "WARP first"), if (viaAether) "warp" else "direct", {
                viaAether = it == "warp"
                preferences.edit().putBoolean("native_via_aether", viaAether).apply()
            }, enabled = editable)
        }
        CountryPicker(region, {
            region = it
            preferences.edit().putString("psiphon_region", it).apply()
        }, "Exit country", editable, defaultValue = "")
        PreferenceSwitch(preferences, "native_via_fast", true, "Try local anti-DPI first",
            "Falls back to direct dialing when the helper cannot carry it.", editable)
    }
}

@Composable
private fun LanternSettings(editable: Boolean, method: String, onMethod: (String) -> Unit) {
    val directory = LocalContext.current.applicationInfo.nativeLibraryDir
    val ready = remember(directory) { runCatching { Mobilebridge.lanternAvailable(directory) }.getOrDefault(false) }
    val countries = remember {
        runCatching {
            val list = JSONObject(Mobilebridge.lanternCountries()).getJSONArray("countries")
            (0 until list.length()).map { list.getJSONObject(it).getString("code") }
        }.getOrNull()
    }
    Panel {
        SectionLabel("Exit")
        CountryPicker(method, onMethod, "Exit country", editable, defaultValue = "auto", allowed = countries)
        if (!ready) Note("The Lantern core is not included in this build.", Tone.Warn)
        else Note("Another country is tried if the selected one stalls; check the exit after connecting.")
    }
}

@Composable
private fun VariantTests(item: ProtocolItem, state: ProtocolsState, scope: CoroutineScope, editable: Boolean) {
    val context = LocalContext.current
    val variants = state.results.filter { it.mode == item.mode && (it.method == item.method || item.mode != "aether") }
    if (variants.isEmpty()) return
    Panel {
        SectionLabel("Variants")
        variants.take(12).forEach { variant ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(variant.label, color = K.text, fontSize = 14.sp)
                    Text(if (variant.rttMs >= 0L) "${variant.rttMs} ms · ${variant.detail}" else variant.detail,
                        color = K.muted, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                if (state.verifyingId == variant.id) {
                    Text("Testing", color = K.muted, fontSize = 12.sp)
                } else {
                    TextButton(onClick = { state.verify(scope, context, variant) },
                        enabled = editable && !state.busy && variant.status != "unavailable") { Text("Verify") }
                }
            }
        }
    }
}

@Composable
private fun CoreLog(linkState: LinkState) {
    var open by rememberSaveable { mutableStateOf(false) }
    var log by remember { mutableStateOf("") }
    Panel {
        MenuDisclosureHeader("Core log", open) { open = !open }
        if (open) {
            key(linkState) {
                WhileVisible {
                    do {
                        log = withContext(Dispatchers.IO) { runCatching { Mobilebridge.nativeLog() }.getOrDefault("") }
                        delay(if (linkState == LinkState.Active) 5_000L else 2_000L)
                    } while (linkState != LinkState.Idle && linkState != LinkState.Unavailable)
                }
            }
            Text(log.ifBlank { "Nothing reported yet." }, color = K.muted, fontSize = 11.sp, lineHeight = 15.sp,
                fontFamily = K.mono)
        }
    }
}
