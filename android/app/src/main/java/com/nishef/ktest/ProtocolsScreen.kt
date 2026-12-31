package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
    scope: CoroutineScope, preferences: SharedPreferences, editable: Boolean,
    onSelect: (ProtocolItem) -> Unit, onOpen: (ProtocolItem) -> Unit
) {
    val context = LocalContext.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        ScreenTitle("Protocols", "Tap one to use it. The sliders open its settings.")
        if (state.testingAll) {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(state.testingTitle, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text("${state.testDone + 1} of ${state.testTotal} · ${state.elapsed} s",
                            color = K.muted, fontSize = 13.sp)
                    }
                    TextButton(onClick = { state.skip() }, enabled = !state.skipping) {
                        Text(if (state.skipping) "Skipping…" else "Skip")
                    }
                    TextButton(onClick = { state.stop() }) { Text("Stop") }
                }
                LinearProgressIndicator(
                    progress = { if (state.testTotal > 0) state.testDone.toFloat() / state.testTotal else 0f },
                    modifier = Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.surfaceHigh
                )
                Note("One that does not answer in about a minute is passed over; Tor and Psiphon get a little longer. Open a protocol to give it a longer test.")
            }
        } else {
            SecondaryButton("Test all protocols", { state.test(scope, context, preferences, items) },
                Modifier.fillMaxWidth(), enabled = editable && !state.busy, icon = KIcons.Bolt)
        }
        if (!editable) Note("Disconnect to switch, test or tune protocols.")
        for ((group, entries) in items.groupBy { it.group }) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(group.uppercase(), color = K.muted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.4.sp, modifier = Modifier.padding(start = 16.dp).semantics { heading() })
                Panel(padding = 0.dp) {
                    Column {
                        entries.forEachIndexed { index, item ->
                            if (index > 0) RowSeparator(52.dp)
                            val selected = item.mode == selectedMode &&
                                (item.mode != "aether" || item.method == selectedMethod)
                            ProtocolRow(item, selected, state.results[item.id], state.testingId == item.id,
                                editable, { onSelect(item) }, { onOpen(item) })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ProtocolRow(
    item: ProtocolItem, selected: Boolean, result: TestResult?, testing: Boolean, editable: Boolean,
    onSelect: () -> Unit, onOpen: () -> Unit
) {
    val colors = LocalNoirColors.current
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Row(
            Modifier.weight(1f).heightIn(min = 56.dp)
                .selectable(selected = selected, role = if (editable) Role.RadioButton else Role.Button,
                    onClick = if (editable) onSelect else onOpen)
                .padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.width(52.dp), contentAlignment = Alignment.Center) {
                if (selected) Icon(KIcons.Check, null, tint = colors.accent, modifier = Modifier.size(22.dp))
                else Box(Modifier.size(18.dp).border(1.5.dp, colors.textSecondary.copy(alpha = 0.45f), CircleShape))
            }
            Column(Modifier.weight(1f)) {
                Text(item.title, color = colors.textPrimary, fontSize = 17.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
                val closed = result?.takeIf { it.ok }?.closed.orEmpty()
                Text(if (closed.isEmpty()) item.detail else "Not fully open: ${closed.joinToString(", ")}",
                    color = if (closed.isEmpty()) colors.textSecondary else colors.probing,
                    fontSize = 13.sp, lineHeight = 17.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            if (testing) {
                CircularProgressIndicator(Modifier.size(16.dp), color = colors.accent, strokeWidth = 2.dp)
            } else if (result != null) {
                Text(result.badge, color = when {
                    result.skipped -> colors.textSecondary
                    result.timedOut || (result.ok && result.closed.isNotEmpty()) -> colors.probing
                    result.ok -> colors.connected
                    else -> colors.error
                }, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
        }
        IconButton(onClick = onOpen, modifier = Modifier.padding(end = 4.dp).size(48.dp)) {
            Icon(KIcons.Tune, "${item.title} settings", tint = colors.accent, modifier = Modifier.size(20.dp))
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
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        PageTitle(item.title, item.detail, "Protocols", onBack)
        if (!editable) Note("Disconnect to change these settings.")
        if (selected) Note("Selected. Connect uses this protocol.", Tone.Good)
        else PrimaryButton("Use this protocol", onUse, enabled = editable && !state.busy)
        TestCard(item, state, editable) { state.test(scope, context, preferences, listOf(item)) }

        if (item.mode == "fast") {
            Panel {
                PreferenceSwitch(preferences, "fast_use_warp", true, "Use WARP for sites that stay blocked",
                    "Off keeps WARP out. Sites blocked by address, such as Telegram, then need Tor.",
                    editable)
                PreferenceSwitch(preferences, "fast_use_tor", false, "Use Tor for sites that stay blocked",
                    "Opens Telegram without WARP. Slower, and some sites refuse Tor.",
                    editable)
            }
        }

        if (item.group == GROUP_SMART || item.group == GROUP_WARP) {
            val method = if (item.mode == "aether") item.method else "auto"
            OptimizeCard(state, method, editable, { state.pin(preferences, method) }) {
                state.optimize(scope, context, preferences, method)
            }
            if (item.group == GROUP_SMART || method == "auto") {
                Note("Balanced, Fast and WARP Automatic use these same settings.")
            }
            ProtocolEditor(method, state, preferences, editable)
            if (item.mode == "aether" && method in setOf("auto", "masque-h2", "gool-h2", "mim-h2")) {
                Panel {
                    PreferenceSwitch(preferences, "aether_via_fast", false, "Try local anti-DPI first",
                        "Reaches the server using the unblocking methods of Fast.", editable)
                }
            }
            if (item.mode == "aether" || item.mode == "balanced") {
                Panel {
                    SectionLabel("Use another app's proxy instead")
                    KField(upstream, onUpstream, "SOCKS5 address, e.g. 127.0.0.1:9050", enabled = editable,
                        mono = true)
                }
            }
        }

        if (item.mode == "psiphon") {
            PsiphonSettings(preferences, editable, methodSetting, onMethodSetting) { state.forgetResults("psiphon") }
        }
        if (item.mode == "tor") {
            Panel {
                PreferenceSwitch(preferences, "native_via_fast", true, "Try local anti-DPI first",
                    "Connects directly if that does not work.", editable)
            }
        }
        if (item.mode == "lantern") LanternSettings(editable, methodSetting, onMethodSetting)
        if (item.mode == "mozilla") {
            MozillaPanel(selectedCountry = methodSetting, onCountryChange = onMethodSetting, enabled = editable, onReady = onUse)
        }
        if (item.mode == "sni-spoof") {
            Panel {
                SectionLabel("Helper hostname")
                KField(methodSetting, onMethodSetting, "Blank uses the built-in default", enabled = editable)
                Note("Keeps your ISP address. TCP only.", Tone.Warn)
            }
        }

        if (item.mode in nativeModes) CoreLog(linkState)
    }
}

@Composable
private fun OptimizeCard(state: ProtocolsState, method: String, editable: Boolean, onPin: () -> Unit, onOptimize: () -> Unit) {
    val running = state.optimizing == method
    val outcome = state.optimized[method]
    if (!running && outcome == null) {
        SecondaryButton("Optimize for this network", onOptimize, Modifier.fillMaxWidth(), enabled = editable && !state.busy)
        Text(if (state.optimizing.isNotBlank()) "Another protocol is being optimized."
            else "Tries up to 8 settings through real tunnels and remembers the best one for this network. Takes up to 8 minutes.",
            color = K.muted, fontSize = 12.sp, lineHeight = 16.sp, modifier = Modifier.padding(horizontal = 4.dp))
        return
    }
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Optimize for this network", color = K.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f).semantics { heading() })
            if (running) Text("%d:%02d".format(state.optimizeSeconds / 60, state.optimizeSeconds % 60),
                color = K.muted, fontSize = 13.sp, fontFamily = K.mono)
        }
        if (running) {
            val fraction = optimizeFraction(state.optimizeProgress)
            if (fraction == null || state.stopping) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.surfaceHigh)
            } else {
                LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth(),
                    color = K.cyan, trackColor = K.surfaceHigh)
            }
            Text(if (state.stopping) "Closing the current test" else state.optimizeProgress, color = K.muted,
                fontSize = 13.sp, lineHeight = 18.sp, minLines = 2, maxLines = 2, overflow = TextOverflow.Ellipsis)
            SecondaryButton(if (state.stopping) "Stopping…" else "Stop and use the best so far", { state.stop() },
                Modifier.fillMaxWidth(), enabled = !state.stopping)
            return@Panel
        }
        if (outcome == null) return@Panel
        if (outcome.found) {
            Text(if (outcome.stopped) "Best before you stopped" else "Best setting here", color = K.muted, fontSize = 13.sp)
            Text(outcome.summary, color = K.text, fontSize = 15.sp, lineHeight = 21.sp)
            Note(if (outcome.pinned) "These values are now fixed on every network. Set the fields back to auto to undo."
                else "Connect tries this first on this network for 24 hours. Other networks still choose for themselves.", Tone.Good)
        } else if (outcome.stopped && outcome.problem.isBlank()) {
            Note("Stopped before any setting finished. Your settings are unchanged.")
        }
        if (outcome.problem.isNotBlank()) Note(outcome.problem, Tone.Danger)
        SecondaryButton("Run again", onOptimize, Modifier.fillMaxWidth(), enabled = editable && !state.busy)
        if (outcome.found && outcome.pinnable && !outcome.pinned) {
            TextButton(onClick = onPin, enabled = editable && !state.busy) { Text("Use these values on every network") }
        }
        if (outcome.report.isNotBlank()) {
            var open by rememberSaveable(method) { mutableStateOf(false) }
            MenuDisclosure("Test details", open, onToggle = { open = !open }) {
                Text(outcome.report, color = K.muted, fontSize = 11.sp, lineHeight = 15.sp, fontFamily = K.mono)
            }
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
            val editors: @Composable () -> Unit = {
                own.forEach { field ->
                    FieldEditor(field, draft.get(field.key), enabled && (modern || field.key !in modernOnly)) { value ->
                        val next = draft.with(field.key, value)
                        if (field.kind == FieldKind.ExitCountry) {
                            try {
                                saved = saveProtocolValues(preferences, method, saved.with(field.key, value))
                                draft = next
                                state.forgetResults(method)
                                error = ""
                            } catch (e: Exception) {
                                error = e.message ?: "Invalid country"
                            }
                        } else {
                            draft = next
                            error = ""
                        }
                    }
                }
            }
            if (section == SECTION_TLS) {
                MenuDisclosure(section, advancedOpen, onToggle = { advancedOpen = !advancedOpen }, content = editors)
            } else {
                SectionLabel(section)
                editors()
                if (section == SECTION_ROUTE) Note(exitCountryNote(method))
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
                state.revision++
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
                    Chip(label, value.ifBlank { "auto" }.equals(option, true), { onChange(option) }, enabled)
                }
            }
        }
        FieldKind.ExitCountry -> CountryPicker(value, onChange, field.label, enabled, allowPolicy = true,
            allowed = goolCountries.takeIf { field.key == "gool_exit_loc" }, automaticDetail = "Any country is accepted")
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
        IosSwitch(checked, { checked = it; preferences.edit().putBoolean(key, it).apply() }, enabled = enabled)
    }
}

@Composable
private fun PsiphonSettings(
    preferences: SharedPreferences, editable: Boolean, method: String, onMethod: (String) -> Unit,
    onRegionChanged: () -> Unit
) {
    val context = LocalContext.current
    val countries = remember(editable) {
        runCatching { Mobilebridge.psiphonCountries(context.filesDir.canonicalPath) }.getOrDefault("")
            .split(",").filter { it.length == 2 }
    }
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
            Segmented(listOf("direct" to "Psiphon first", "warp" to "WARP first"), if (viaAether) "warp" else "direct", {
                viaAether = it == "warp"
                preferences.edit().putBoolean("native_via_aether", viaAether).apply()
            }, enabled = editable)
        }
        CountryPicker(region, {
            region = it
            preferences.edit().putString("psiphon_region", it).apply()
            onRegionChanged()
        }, "Exit country", editable, defaultValue = "", allowed = countries.takeIf { it.isNotEmpty() })
        if (region.isNotBlank() && countries.isNotEmpty() && region.uppercase() !in countries) {
            Note("Psiphon has no server in ${countryName(region)} now. Choose another country.", Tone.Warn)
        }
        PreferenceSwitch(preferences, "native_via_fast", true, "Try local anti-DPI first",
            "Connects directly if that does not work.", editable)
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
        CountryPicker(method, onMethod, "Preferred country", editable, defaultValue = "auto", allowed = countries)
        if (!ready) Note("The Lantern core is not included in this build.", Tone.Warn)
        else Note("Lantern assigns servers to free users. Your country is used only when Lantern offers it, so check the exit after connecting.")
    }
}

@Composable
private fun TestCard(item: ProtocolItem, state: ProtocolsState, editable: Boolean, onTest: () -> Unit) {
    val result = state.results[item.id]
    if (result == null && state.testingId != item.id) {
        SecondaryButton("Test this connection", onTest, Modifier.fillMaxWidth(),
            enabled = editable && !state.busy, icon = KIcons.Bolt)
        return
    }
    Panel {
        if (state.testingId == item.id) {
            TestActivity("Testing the real connection", "${state.elapsed} s. Opening the tunnel, then loading profiles, photos and videos through it.")
            SecondaryButton("Cancel", { state.stop() }, Modifier.fillMaxWidth())
        } else {
            if (result != null) {
                Note(result.summary, when {
                    result.skipped -> Tone.Info
                    result.timedOut || (result.ok && result.closed.isNotEmpty()) -> Tone.Warn
                    result.ok -> Tone.Good
                    else -> Tone.Danger
                })
                if (result.detail.isNotBlank()) Text(result.detail, color = K.muted, fontSize = 12.sp,
                    lineHeight = 16.sp, maxLines = 6, overflow = TextOverflow.Ellipsis)
                MediaChecks(result.media)
            }
            SecondaryButton("Test again", onTest,
                Modifier.fillMaxWidth(), enabled = editable && !state.busy, icon = KIcons.Bolt)
        }
    }
}

@Composable
private fun CoreLog(linkState: LinkState) {
    var open by rememberSaveable { mutableStateOf(false) }
    var log by remember { mutableStateOf("") }
    Panel {
        MenuDisclosure("Core log", open, onToggle = { open = !open }) {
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
