package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.material3.Icon
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.FilterChip
import androidx.compose.material3.AlertDialog
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.TextButton
import java.util.Locale
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal fun countryLabel(code: String): String {
    val normalized = code.uppercase(Locale.ROOT)
    if (normalized.length != 2 || normalized.any { it !in 'A'..'Z' }) return code
    val flag = String(Character.toChars(0x1F1E6 + (normalized[0] - 'A'))) +
        String(Character.toChars(0x1F1E6 + (normalized[1] - 'A')))
    return "$flag ${Locale("", normalized).getDisplayCountry(Locale.getDefault())} ($normalized)"
}

@Composable
internal fun CountryPicker(value: String, onChange: (String) -> Unit, label: String,
                           enabled: Boolean, defaultValue: String = "auto", allowPolicy: Boolean = false,
                           allowed: List<String>? = null) {
    var open by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var custom by remember { mutableStateOf(false) }
    val codes = remember(allowed) {
        (allowed ?: Locale.getISOCountries().toList()).sortedBy { Locale("", it).getDisplayCountry(Locale.getDefault()) }
    }
    val display = if (value.isBlank() || value.equals(defaultValue, true)) defaultValue.ifBlank { "auto" }.replaceFirstChar { it.uppercase() }
        else value.split(",").joinToString(", ") { countryLabel(it.trim()) }
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(14.dp))
        .background(K.bg).clickable(enabled = enabled, role = Role.Button) {
            query = ""; custom = false; open = true
        }.padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        IconTile(KIcons.Globe, K.cyan)
        Column(Modifier.weight(1f)) {
            Text(label, color = K.muted, fontSize = 12.sp)
            Text(display, color = if (enabled) K.text else K.muted, fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold)
        }
        if (enabled) Icon(KIcons.ExpandMore, null, tint = K.cyan)
    }
    if (open) AlertDialog(
        onDismissRequest = { open = false },
        title = { Text(label) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(),
                    label = { Text(if (custom) "Country policy, e.g. NL,GB or !IR" else "Search countries") }, singleLine = true)
                if (!custom) LazyColumn(Modifier.fillMaxWidth().heightIn(max = 320.dp)) {
                    item {
                        TextButton({ onChange(defaultValue); open = false }, Modifier.fillMaxWidth()) {
                            Text(defaultValue.ifBlank { "auto" }.replaceFirstChar { it.uppercase() })
                        }
                    }
                    items(codes.filter { countryLabel(it).contains(query, true) }) { code ->
                        TextButton({ onChange(code); open = false }, Modifier.fillMaxWidth()) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(countryLabel(code), Modifier.weight(1f), color = K.text)
                                if (code.equals(value, true)) Icon(KIcons.Check, null, tint = K.mint)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (custom) TextButton({ onChange(query.trim()); open = false }, enabled = query.isNotBlank()) { Text("Use policy") }
            else if (allowPolicy) TextButton({ custom = true; query = value }) { Text("Multiple / exclude") }
        },
        dismissButton = { TextButton({ open = false }) { Text("Cancel") } }
    )
}

internal val aetherFingerprints = listOf("auto", "none", "chrome", "firefox", "semi-python", "go")

internal data class AetherRouteField(val key: String, val label: String, val hint: String = "Auto")

internal val aetherRouteGroups = linkedMapOf(
    "Exit country" to listOf(
        AetherRouteField("masque_country", "MASQUE country", "NL,GB or !IR"),
        AetherRouteField("wg_country", "WireGuard country", "NL,GB or !IR"),
        AetherRouteField("mim_country", "MiM country", "NL,GB or !IR"),
        AetherRouteField("wiw_country", "WARP-in-WARP country", "NL,GB or !IR"),
        AetherRouteField("exit_seconds", "Recheck interval (seconds)", "60–86400")
    ),
    "Endpoint" to listOf(
        AetherRouteField("masque_peer", "MASQUE peer", "IP:port"),
        AetherRouteField("wg_peer", "WireGuard peer", "IP:port"),
        AetherRouteField("gool_peer", "Gool inner peer", "IP:port"),
        AetherRouteField("mim_peers", "MiM peers", "Outer IP:port[,inner IP:port]"),
        AetherRouteField("wiw_peers", "WARP-in-WARP peers", "Outer IP:port[,inner IP:port]")
    ),
    "MTU" to listOf(
        AetherRouteField("masque_mtu", "MASQUE tunnel MTU", "1280–1500"),
        AetherRouteField("gool_mtu", "Gool tunnel MTU", "1280–1500"),
        AetherRouteField("mim_mtu", "MiM tunnel MTU", "1280–1500")
    ),
    "TLS / ECH" to listOf(
        AetherRouteField("ech_mode", "ECH"),
        AetherRouteField("ech_domain", "ECH domain", "DNS hostname"),
        AetherRouteField("ech_dns", "ECH DNS URL", "https://…"),
        AetherRouteField("tls_verify", "TLS verification"),
        AetherRouteField("tls_groups", "TLS groups", "X25519:P-256"),
        AetherRouteField("tls_key_shares", "TLS key shares", "Colon-separated names"),
        AetherRouteField("tls_sigalgs", "TLS signature algorithms", "Colon-separated names"),
        AetherRouteField("tls_compress", "TLS certificate compression", "zlib:brotli:zstd")
    ),
    "Upstream" to listOf(AetherRouteField("h2_upstream", "H2 upstream proxy", "socks5://host:port"))
)

internal fun aetherRouteValues(raw: String): JSONObject? = runCatching { JSONObject(raw) }.getOrNull()

internal fun configuredRouteValue(value: String): Boolean = value.trim().lowercase() !in setOf("", "auto")

internal class AetherTlsState(preferences: SharedPreferences) {
    private val initial = ConnectionOptions.from(preferences.all)
    var fingerprint by mutableStateOf(initial.fingerprint)
    var sni by mutableStateOf(initial.sni)
    var fragment by mutableStateOf(initial.fragmentation)
    var handshakeVia by mutableStateOf(initial.handshakeVia)
    var nat64 by mutableStateOf(initial.nat64)
    var opener by mutableStateOf(initial.h3Opener)
    var goolExitLoc by mutableStateOf(initial.goolExitLoc)
    var savedFingerprint by mutableStateOf(fingerprint)
    var savedSni by mutableStateOf(sni)
    var savedFragment by mutableStateOf(fragment)
    var savedHandshakeVia by mutableStateOf(handshakeVia)
    var savedNat64 by mutableStateOf(nat64)
    var savedOpener by mutableStateOf(opener)
    var savedGoolExitLoc by mutableStateOf(goolExitLoc)
    var routes by mutableStateOf(initial.aetherRoutes)
    var savedRoutes by mutableStateOf(routes)
    var quickSni by mutableStateOf<String?>(null)
    var quickOpener by mutableStateOf<String?>(null)
    var quickMessage by mutableStateOf("")
    var quickError by mutableStateOf("")
    val dirty: Boolean get() = fingerprint != savedFingerprint || sni != savedSni || fragment != savedFragment ||
        handshakeVia != savedHandshakeVia || nat64 != savedNat64 || opener != savedOpener || goolExitLoc != savedGoolExitLoc || routes != savedRoutes
    fun refreshExternalCountrySettings(saved: ConnectionOptions) {
        if (goolExitLoc == savedGoolExitLoc) goolExitLoc = saved.goolExitLoc
        savedGoolExitLoc = saved.goolExitLoc
        if (saved.aetherRoutes == savedRoutes) return
        val old = aetherRouteValues(savedRoutes)
        val draft = aetherRouteValues(routes)
        val updated = aetherRouteValues(saved.aetherRoutes)
        if (routes == savedRoutes) {
            routes = saved.aetherRoutes
        } else if (old != null && draft != null && updated != null) {
            for (key in listOf("masque_country", "wg_country", "mim_country", "wiw_country")) {
                if (draft.optString(key) == old.optString(key)) {
                    if (updated.has(key)) draft.put(key, updated.get(key)) else draft.remove(key)
                }
            }
            routes = draft.toString()
        }
        savedRoutes = saved.aetherRoutes
        showDetails = false
        details = ""
    }
    fun discard() {
        fingerprint = savedFingerprint
        sni = savedSni
        fragment = savedFragment
        handshakeVia = savedHandshakeVia
        nat64 = savedNat64
        opener = savedOpener
        goolExitLoc = savedGoolExitLoc
        routes = savedRoutes
        message = ""
        error = ""
    }
    var busy by mutableStateOf(false)
    var message by mutableStateOf("")
    var diagnosticMessage by mutableStateOf(false)
    var error by mutableStateOf("")
    var details by mutableStateOf("")
    var showDetails by mutableStateOf(false)
    var comparing by mutableStateOf(false)
    var measuring by mutableStateOf(false)
    var cancelling by mutableStateOf(false)
    fun cancelTest(scope: CoroutineScope) {
        if (cancelling || (!comparing && !measuring)) return
        cancelling = true
        val comparison = comparing
        scope.launch {
            while (cancelling && (if (comparison) comparing else measuring)) {
                withContext(Dispatchers.IO) {
                    if (comparison) Mobilebridge.cancelAetherNativeComparison()
                    else Mobilebridge.cancelAetherTLSCalibration()
                }
                delay(100)
            }
        }
    }
    var capabilities by mutableStateOf("")
}

// F&F (Fragment + Fingerprint) and the MASQUE server name of Aether's
// handshakes. Auto, the default, is measured per network and saved; a fixed
// value is used as given. Read by ProxyService at each start.
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun AetherTlsPanel(state: AetherTlsState, scope: CoroutineScope, preferences: SharedPreferences, privateDir: String, canMeasure: Boolean, canStart: () -> Boolean, section: Int, shapingEntry: String = "sni") {
    val context = LocalContext.current.applicationContext
    var fingerprint by state::fingerprint
    var sni by state::sni
    var fragment by state::fragment
    var handshakeVia by state::handshakeVia
    var nat64 by state::nat64
    var opener by state::opener
    var goolExitLoc by state::goolExitLoc
    val modernCore = remember { Mobilebridge.aetherModernOptionsAvailable() }
    var busy by state::busy
    var message by state::message
    var error by state::error
    var details by state::details
    var showDetails by state::showDetails
    var comparing by state::comparing
    var capabilities by state::capabilities
    val routeValues = remember(state.routes) { aetherRouteValues(state.routes) }
    val antiDPI = routeValues?.optString("anti_dpi").orEmpty().ifBlank { "auto" }
    val echRequired = routeValues?.optString("ech_mode")?.trim()?.equals("on", true) == true
    val savedAntiDPI = aetherRouteValues(state.savedRoutes)?.optString("anti_dpi").orEmpty().ifBlank { "auto" }
    val customTLS = remember(state.savedRoutes) { runCatching { Mobilebridge.aetherUsesCustomTLS(state.savedRoutes) }.getOrDefault(true) }

    // Validated by the same Go parser the connection uses.
    fun save(fp: String, name: String, frag: String): Boolean {
        if (!canStart() || busy) return false
        return try {
            Mobilebridge.validateAetherTLS(fp, name, frag)
            if (name.contains(",")) Mobilebridge.validateAetherMultiSNI(name)
            val helper = handshakeVia.trim().ifBlank { "off" }
            val nat = nat64.trim().ifBlank { "auto" }
            val opening = opener.trim().ifBlank { "auto" }
            val country = goolExitLoc.trim().ifBlank { "auto" }
            Mobilebridge.validateAetherTransportLocation(helper, nat, opening, country)
            val ports = ConnectionOptions.from(preferences.all)
            val normalizedRoutes = Mobilebridge.normalizeAetherRouteSettings(state.routes, name, ports.socksPort.toLong(), ports.httpPort.toLong())
            preferences.edit().putString("aether_fingerprint", fp).putString("masque_sni", name)
                .putString("aether_fragment", frag)
                .putString("aether_handshake_via", helper).putString("aether_nat64", nat)
                .putString("aether_h3_opener", opening).putString("aether_gool_exit_loc", country).putString("aether_route_options", normalizedRoutes).apply()
            state.routes = normalizedRoutes
            state.savedRoutes = normalizedRoutes
            state.showDetails = false
            state.details = ""
            state.savedGoolExitLoc = country
            goolExitLoc = country
            state.savedHandshakeVia = helper
            state.savedNat64 = nat
            if (opening != state.savedOpener) state.quickOpener = null
            state.savedOpener = opening
            handshakeVia = helper
            nat64 = nat
            opener = opening
            state.savedFingerprint = fp
            if (name != state.savedSni) state.quickSni = null
            state.savedSni = name
            state.savedFragment = frag
            fingerprint = fp
            sni = name
            fragment = frag
            error = ""
            true
        } catch (e: Exception) {
            error = e.message ?: "Invalid value"
            false
        }
    }

    var shapingAxis by rememberSaveable(shapingEntry) { mutableStateOf(shapingEntry) }
    LaunchedEffect(shapingEntry) { shapingAxis = shapingEntry }
    Panel {
        SectionLabel(when (section) {
            10 -> "Connection shaping"
            11 -> "Gool exit location"
            12 -> "HTTP/3 transport"
            13 -> "Exit policies"
            14 -> "Transport endpoints"
            15 -> "Tunnel MTU"
            16 -> "TLS / ECH"
            17 -> "H2 upstream"
            else -> "Connection optimization"
        })
        KeyValue("Packaged core", Mobilebridge.aetherCoreVersion())
        if (!modernCore) Note("Gool country selection, NAT64 and H3 extras require Aether 2.5 or newer. TLS settings remain available.", Tone.Warn)
        if (section == 10) {
        Segmented(listOf("off" to "Off", "auto" to "Auto", "manual" to "Manual"), antiDPI, { choice ->
            val next = JSONObject(routeValues?.toString() ?: "{}")
            if (choice == "auto") next.remove("anti_dpi") else next.put("anti_dpi", choice)
            state.routes = next.toString()
            message = ""; error = ""
        }, enabled = canMeasure && !busy && routeValues != null)
        Note(when (antiDPI) {
            "off" -> "Optional Aether shaping is disabled. Your country, peer, MTU and DNS settings remain saved."
            "manual" -> "Only explicitly selected TLS, ECH and H3 options are applied. Automatic shaping and local masks are disabled."
            else -> "Measure and reuse compatible network settings. Explicit options keep priority."
        })
        Hairline()
        Segmented(listOf("sni" to "SNI", "fingerprint" to "Fingerprint", "fragment" to "Fragment"), shapingAxis, { choice ->
            shapingAxis = choice
            if (state.diagnosticMessage) { message = ""; error = "" }
        }, enabled = !busy)
        if (shapingAxis == "fingerprint") {
        SectionLabel("Fingerprint · handshake appearance")
        Note("Auto measures compatible options. None uses core defaults. Named profiles primarily change TLS 1.2; QUIC uses a separate TLS 1.3 comparison.")
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            aetherFingerprints.forEach { fp ->
                FilterChip(selected = fingerprint == fp, onClick = {
                    fingerprint = fp
                    message = ""
                    error = ""
                }, label = { Text(if (fp == "none") "None" else fp) }, enabled = canMeasure && !busy && antiDPI != "off")
            }
        }
        if (fingerprint == "none") Note("Core default TLS handshake. No custom fingerprint or automatic fingerprint selection.")
        }
        if (shapingAxis == "sni") {
        SectionLabel("SNI · server name")
        OutlinedTextField(
            value = sni, onValueChange = { sni = it; message = ""; error = "" }, modifier = Modifier.fillMaxWidth(),
            label = { Text("MASQUE SNI") },
            supportingText = { Text(if (echRequired) "Required ECH uses Auto SNI" else "Example: chatgpt.com,www.chess.com,cloudflareinsights.com (no URL or port)") },
            singleLine = true, enabled = canMeasure && !busy && !echRequired && antiDPI != "off", keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
        )
        Note("Enter auto or up to 12 comma-separated server names. A fixed single name is never replaced. Applies to MASQUE H2/H3, Gool and MiM. Explicit SNI excludes ECH alternatives; WireGuard, standalone Psiphon and Tor do not use MASQUE SNI.")
        }
        if (shapingAxis == "fragment") {
        SectionLabel("Fragmentation · HTTP/2 only")
        OutlinedTextField(
            value = fragment, onValueChange = { fragment = it; message = ""; error = "" }, modifier = Modifier.fillMaxWidth(),
            label = { Text("TLS fragmentation") }, supportingText = { Text("Auto, off, or size/delay (8-16/2-10)") },
            singleLine = true, enabled = canMeasure && !busy && antiDPI != "off", keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii)
        )
        Note("A fixed range or off takes priority over optional H2 shaping. Applies to TCP TLS, not QUIC/H3. The actual website TLS name is never rewritten.")
        }
        var helperExpanded by rememberSaveable { mutableStateOf(false) }
        Hairline()
        MenuDisclosureHeader("Optional SNI helper", helperExpanded, "Android only") {
            helperExpanded = !helperExpanded
        }
        MenuDisclosureBody(helperExpanded) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = routeValues?.optString("sni_spoof_domain").isNullOrBlank(),
                onClick = {
                    val next = JSONObject(routeValues?.toString() ?: "{}")
                    next.remove("sni_spoof_domain")
                    state.routes = next.toString()
                    message = ""; error = ""
                },
                label = { Text("Off") },
                enabled = canMeasure && !busy && routeValues != null && antiDPI != "off"
            )
            val preset = remember { runCatching { Mobilebridge.sniSpoofDefaultDomain() }.getOrDefault("") }
            FilterChip(
                selected = preset.isNotBlank() && routeValues?.optString("sni_spoof_domain") == preset,
                onClick = {
                    val next = JSONObject(routeValues?.toString() ?: "{}")
                    next.put("sni_spoof_domain", preset)
                    state.routes = next.toString()
                    message = ""; error = ""
                },
                label = { Text("Default") },
                enabled = preset.isNotBlank() && canMeasure && !busy && routeValues != null && antiDPI != "off"
            )
        }
        OutlinedTextField(
            value = routeValues?.optString("sni_spoof_domain").orEmpty(),
            onValueChange = { value ->
                val next = JSONObject(routeValues?.toString() ?: "{}")
                if (value.isBlank()) next.remove("sni_spoof_domain") else next.put("sni_spoof_domain", value)
                state.routes = next.toString()
                message = ""; error = ""
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("SNI helper domain") },
            supportingText = { Text("Blank = disabled. Requires compatible Xray and kernel. For VPN bootstrap, use the existing Fast helper with an eligible TCP transport.") },
            singleLine = true,
            enabled = canMeasure && !busy && routeValues != null && antiDPI != "off"
        )
        Note("Experimental. Local helper does not change public IP. Actual VPN egress is verified separately.")
        }
        }
        if (section == 11) {
        SectionLabel("Gool exit location")
        CountryPicker(goolExitLoc, { goolExitLoc = it; message = ""; error = "" }, "Gool exit country",
            enabled = modernCore && canMeasure && !busy, allowPolicy = true)
        Note("Select Gool H2 or H3 to require this country. Auto method may use another transport. Country availability and fixed IP are not guaranteed.")
        SectionLabel("NAT64 routing")
        Note("Keep Auto unless you need a particular translator. This is a route setting, not a country guarantee.")
        Text("Gool NAT64 route", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto", "off", "NL", "GB", "FI", "US").forEach { value ->
                FilterChip(selected = nat64 == value, onClick = { nat64 = value; message = ""; error = "" },
                    label = { Text(value) }, enabled = modernCore && canMeasure && !busy)
            }
        }
        }
        if (section == 12) {
        SectionLabel("HTTP/3")
        Text("Required handshake helper", color = K.text, fontSize = 14.sp)
        CountryPicker(handshakeVia, { handshakeVia = it; message = ""; error = "" }, "Helper country",
            enabled = modernCore && canMeasure && !busy && antiDPI != "off", defaultValue = "off")
        if (antiDPI == "off") Note("These optional settings are saved but inactive while connection shaping is Off.", Tone.Warn)
        Note("Optional Psiphon helper for the IPv4 H3 handshake; the core then moves traffic back to the local line. Not for H2, IPv6, or existing chains.")
        CountryPicker(routeValues?.optString("h3_helper_region").orEmpty(), { value ->
            val next = JSONObject(routeValues?.toString() ?: "{}")
            if (value == "off") next.remove("h3_helper_region") else next.put("h3_helper_region", value)
            state.routes = next.toString()
            error = ""; message = ""
        }, "Optional helper country", defaultValue = "off",
            enabled = modernCore && canMeasure && !busy && antiDPI == "auto" && routeValues != null &&
                handshakeVia.trim().lowercase() in setOf("", "off", "auto"))
        Note("Optional helper is compared with direct IPv4 H3. Availability is not guaranteed.")
        Text("H3 opener", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto", "stun", "quic-v2", "off").forEach { value ->
                FilterChip(selected = opener == value, onClick = { opener = value; message = ""; error = "" },
                    label = { Text(value) }, enabled = modernCore && canMeasure && !busy && antiDPI != "off")
            }
        }
        }
        if (section in 13..17) {
        val group = listOf("Exit country", "Endpoint", "MTU", "TLS / ECH", "Upstream")[section - 13]
        val values = routeValues
        if (values == null) {
            Note("Saved advanced settings are unreadable. Reset the draft to repair them.", Tone.Warn)
            SecondaryButton("Reset advanced draft", { state.routes = "{}"; error = ""; message = "" },
                Modifier.fillMaxWidth(), enabled = canMeasure && !busy)
        } else {
            fun update(key: String, value: String) {
                val next = JSONObject(values.toString())
                if (configuredRouteValue(value)) next.put(key, value) else next.remove(key)
                if (key == "ech_mode") {
                    if (value == "on") sni = "auto"
                    else { next.remove("ech_domain"); next.remove("ech_dns") }
                }
                state.routes = next.toString()
                message = ""; error = ""
            }
            aetherRouteGroups.forEach { (title, fields) ->
                if (group == title) {
                    Note(when (title) {
                        "Exit country" -> "Applies to the named standalone method. Auto may select another method. Country is not a fixed IP."
                        "Endpoint" -> "Manual peers skip discovery. Use public IP:port; bracket IPv6. MiM and WiW allow two peers."
                        "MTU" -> "Outer MASQUE only, on Aether 2.5+. H3 is capped by the core; WireGuard inner MTU is managed upstream."
                        "TLS / ECH" -> "Custom TLS skips normal TLS calibration. Required ECH uses Auto SNI and refuses clear-name fallback."
                        else -> "H2 only. Use a separate SOCKS5 or HTTP proxy without credentials. It cannot be KTest's own listener."
                    })
                    fields.forEach { field ->
                        val key = field.key
                        val value = values.optString(key)
                        val supported = !key.endsWith("_mtu") || modernCore
                        val editable = canMeasure && !busy && supported &&
                            (key !in setOf("ech_domain", "ech_dns") || echRequired)
                        if (key.endsWith("_country")) {
                            CountryPicker(value, { update(key, it) }, field.label, editable, allowPolicy = true)
                        } else if (key == "ech_mode" || key == "tls_verify") {
                            Text(field.label, color = K.text, fontSize = 14.sp)
                            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                (if (key == "ech_mode") listOf("auto", "on", "off") else listOf("auto", "on")).forEach { choice ->
                                    FilterChip(selected = value.ifBlank { "auto" }.equals(choice, true),
                                        onClick = { update(key, choice) }, enabled = editable, label = { Text(choice) })
                                }
                            }
                        } else {
                            OutlinedTextField(value = value, onValueChange = { update(key, it) },
                                modifier = Modifier.fillMaxWidth(), label = { Text(field.label) },
                                placeholder = { Text(field.hint) }, supportingText = { Text(when {
                                    key.endsWith("_mtu") -> "Example: 1360; blank = auto"
                                    key == "exit_seconds" -> "Example: 120 seconds; valid 60–86400"
                                    key.endsWith("_peer") || key.endsWith("_peers") -> "Public gateway IP:port; IPv6 in brackets"
                                    key == "h2_upstream" -> "Example: socks5://127.0.0.1:1080 (separate proxy)"
                                    else -> "Example / format: ${field.hint}; blank = auto"
                                }) }, singleLine = true, enabled = editable,
                                keyboardOptions = KeyboardOptions(keyboardType = if (key.endsWith("_mtu") || key == "exit_seconds") KeyboardType.Number else KeyboardType.Ascii))
                            if (!supported) Note("Unavailable with the packaged core.", Tone.Warn)
                        }
                    }
                }
            }
        }
        }
        if (section == 18) {
        var savedExpanded by rememberSaveable { mutableStateOf(false) }
        MenuDisclosureHeader("Saved Aether values", savedExpanded) { savedExpanded = !savedExpanded }
        MenuDisclosureBody(savedExpanded) {
        KeyValue("Saved Aether shaping", aetherRouteValues(state.savedRoutes)?.optString("anti_dpi").orEmpty().ifBlank { "auto" })
        KeyValue("Saved fingerprint", state.savedFingerprint)
        KeyValue("Saved SNI", state.savedSni, mono = true)
        KeyValue("Saved fragmentation", state.savedFragment, mono = true)
        KeyValue("Saved H3 helper", state.savedHandshakeVia, mono = true)
        KeyValue("Optional helper country", aetherRouteValues(state.savedRoutes)?.optString("h3_helper_region").orEmpty().ifBlank { "off" })
        KeyValue("Requested Gool exit country", state.savedGoolExitLoc, mono = true)
        KeyValue("Saved Gool NAT64", state.savedNat64, mono = true)
        KeyValue("Saved H3 opener", state.savedOpener, mono = true)
        val savedRoutes = aetherRouteValues(state.savedRoutes)
        aetherRouteGroups.values.flatten().forEach { field ->
            val value = savedRoutes?.optString(field.key).orEmpty()
            if (configuredRouteValue(value)) KeyValue(field.label, value, mono = true)
        }
        }
        }
        if (state.dirty) Note("Unsaved Aether settings. Save or discard before testing.", Tone.Warn)
        if (state.dirty) SecondaryButton("Discard changes", { state.discard() }, Modifier.fillMaxWidth(), enabled = !busy)
        SecondaryButton("Save for next connection", {
            if (save(fingerprint, sni.trim().ifBlank { "auto" }, fragment.trim().ifBlank { "auto" })) {
                state.diagnosticMessage = false
                message = "Saved · applies on the next connection"
            }
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && state.dirty)
        if (section in 10..18) {
        var depth by rememberSaveable(section) { mutableStateOf("quick") }
        var transport by rememberSaveable(section, shapingAxis) { mutableStateOf(when (section) {
            10, 15, 16, 17 -> "masque-h2"
            11 -> "gool-h2"
            12 -> "masque-h3"
            else -> "auto"
        }) }
        var selectedAxis by rememberSaveable(section) { mutableStateOf(when (section) {
            10 -> "fingerprint"
            11 -> "nat64"
            12 -> "opener"
            15 -> "mtu"
            else -> "route"
        }) }
        val axis = if (section == 10) shapingAxis else selectedAxis
        var progress by remember { mutableStateOf("") }
        var expandedResults by rememberSaveable { mutableStateOf(false) }
        val measuring = state.measuring
        if (comparing || measuring) {
            WhileVisible {
                while (true) {
                    progress = withContext(Dispatchers.IO) {
                        if (comparing) Mobilebridge.aetherNativeComparisonStatus()
                        else Mobilebridge.aetherTLSCalibrationStatus()
                    }
                    delay(500)
                }
            }
        }
        if (section == 18) {
        if (savedAntiDPI != "auto") Note("Automatic TLS calibration is off in this policy. Real-tunnel comparison remains available.")
        if (customTLS) Note("Normal TLS diagnostics are unavailable with saved custom TLS or H2 upstream settings.", Tone.Warn)
        Note("TLS reachability is preliminary. Only a real MASQUE H2 tunnel with verified HTTPS can confirm a usable SNI.")
        SecondaryButton(if (measuring) "Measuring TLS…" else "Measure TLS candidates", {
            if (canStart() && !busy && !state.dirty && !customTLS && savedAntiDPI == "auto") {
                busy = true
                state.measuring = true
                state.cancelling = false
                progress = ""
                error = ""
                state.diagnosticMessage = true
                message = ""
                scope.launch {
                    try {
                        message = withContext(Dispatchers.IO) {
                            Mobilebridge.setAetherTLSRouteOptions(state.savedFingerprint, state.savedSni, state.savedFragment,
                                state.savedHandshakeVia, state.savedNat64, state.savedOpener, state.savedGoolExitLoc, state.savedRoutes)
                            ProxyService.prepareUnderlyingNetwork(context)
                            Mobilebridge.calibrateAetherTLS(privateDir)
                        }
                    } catch (e: CancellationException) {
                        Mobilebridge.cancelAetherTLSCalibration()
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Measurement failed"
                    } finally {
                        state.measuring = false
                        state.cancelling = false
                        busy = false
                    }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && !state.dirty && !customTLS && savedAntiDPI == "auto", busy = measuring)
        if (measuring) {
            TestActivity(if (state.cancelling) "Stopping TLS measurement…" else "TLS measurement running",
                if (state.cancelling) "Closing active probes" else progress.ifBlank { "Preparing network…" })
            SecondaryButton(if (state.cancelling) "Stopping…" else "Cancel TLS measurement",
                { state.cancelTest(scope) }, Modifier.fillMaxWidth(), enabled = !state.cancelling)
        }
        }
        SectionLabel(if (section == 18) "Transport comparison" else "Test this setting")
        val axes = when (section) {
            10 -> listOf("sni" to "SNI", "fingerprint" to "Fingerprint", "fragment" to "Fragment")
            11 -> listOf("nat64" to "NAT64", "route" to "Country / route")
            12 -> listOf("opener" to "Opener", "route" to "Handshake helper")
            15 -> listOf("mtu" to "MTU")
            else -> listOf("route" to "Route")
        }
        if (section != 10 && axes.size > 1) Segmented(axes, axis, { choice ->
            selectedAxis = choice
            if (choice == "fragment" && transport.endsWith("-h3")) transport = transport.replace("-h3", "-h2")
        }, enabled = !busy)
        val methods = when (section) {
            10 -> if (axis == "fragment") listOf("masque-h2" to "H2", "gool-h2" to "Gool H2", "mim-h2" to "MiM H2")
                else listOf("masque-h2" to "H2", "masque-h3" to "H3", "gool-h2" to "Gool H2", "gool-h3" to "Gool H3",
                    "mim-h2" to "MiM H2", "mim-h3" to "MiM H3")
            11 -> listOf("gool-h2" to "Gool H2", "gool-h3" to "Gool H3")
            12 -> listOf("masque-h3" to "H3", "gool-h3" to "Gool H3")
            15 -> listOf("masque-h2" to "H2", "gool-h2" to "Gool H2")
            else -> listOf("auto" to "Auto", "masque-h2" to "H2", "masque-h3" to "H3", "wireguard" to "WG",
                "gool-h2" to "Gool H2", "gool-h3" to "Gool H3")
        }
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            methods.forEach { (value, label) ->
                FilterChip(selected = transport == value, onClick = { transport = value },
                    label = { Text(label) }, enabled = !busy)
            }
        }
        Segmented(listOf("quick" to "Quick", "deep" to "Deep"), depth,
            { depth = it }, enabled = !busy)
        Note(when {
            axis == "sni" && depth == "deep" -> if (transport.startsWith("gool-") || transport.startsWith("mim-"))
                "Up to 24 names · 45-minute limit · real HTTPS tunnel tests"
                else "Up to 24 names · 20-minute limit · real HTTPS tunnel tests"
            axis == "fingerprint" && transport.endsWith("-h3") -> "QUIC TLS 1.3 suite order and GREASE · no TCP fragmentation"
            axis == "fingerprint" && state.savedFingerprint != "auto" -> "Verifies your fixed fingerprint; select Auto to compare alternatives"
            axis == "sni" -> if (transport.startsWith("gool-") || transport.startsWith("mim-"))
                "Up to 2 names · 4-minute limit · real HTTPS tunnel tests"
                else "Up to 3 names · 2-minute limit · real HTTPS tunnel tests"
            axis == "nat64" && depth == "deep" -> "Up to 6 candidates · 12 minutes · verified tunnel comparison"
            transport.startsWith("gool-") && depth == "deep" -> "Up to 4 candidates · 8 minutes · HTTPS and transfer verification"
            transport.startsWith("gool-") -> "Up to 2 candidates · 4 minutes · HTTPS and transfer verification"
            depth == "deep" -> "Up to 8 candidates · 8 minutes · HTTPS and transfer verification"
            else -> "Up to 3 candidates · 2 minutes · HTTPS and transfer verification"
        })
        if (axis == "route" && depth == "deep" && transport in setOf("masque-h2", "gool-h2")) {
            Note("With MTU set to Auto and a compatible core, completed H2 routes may be compared at alternative tunnel MTUs. A manual MTU is kept unchanged.")
        }
        val canCompare = (!customTLS || axis == "route") && (section != 10 || savedAntiDPI != "off")
        if (section == 10 && savedAntiDPI == "off") Note("Enable Auto or Manual shaping to test these settings.", Tone.Warn)
        val testTitle = when (axis) {
            "fingerprint" -> "Test fingerprint"
            "sni" -> "Test SNI candidates"
            "fragment" -> "Test fragmentation"
            else -> "Find and save best route"
        }
        PrimaryButton(if (comparing) "Comparing routes…" else testTitle, {
            if (canStart() && !busy && !state.dirty && canCompare) {
                busy = true
                comparing = true
                state.cancelling = false
                progress = ""
                state.diagnosticMessage = true
                expandedResults = false
                error = ""
                message = ""
                scope.launch {
                    try {
                        message = withContext(Dispatchers.IO) {
                            Mobilebridge.setAetherTLSRouteOptions(state.savedFingerprint, state.savedSni, state.savedFragment,
                                state.savedHandshakeVia, state.savedNat64, state.savedOpener, state.savedGoolExitLoc, state.savedRoutes)
                            ProxyService.prepareUnderlyingNetwork(context)
                            Mobilebridge.compareAetherNativeAxis(context.applicationInfo.nativeLibraryDir, privateDir, transport, axis, depth == "deep")
                        }
                    } catch (e: CancellationException) {
                        Mobilebridge.cancelAetherNativeComparison()
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Native comparison failed"
                    } finally {
                        comparing = false
                        state.cancelling = false
                        busy = false
                    }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && !state.dirty && canCompare, busy = comparing)
        if (comparing) {
            TestActivity(if (state.cancelling) "Stopping comparison…" else "Route comparison running",
                if (state.cancelling) "Closing temporary core and requests" else progress.ifBlank { "Preparing candidates…" })
            SecondaryButton(if (state.cancelling) "Stopping…" else "Cancel comparison", {
                state.cancelTest(scope)
            }, Modifier.fillMaxWidth(), enabled = !state.cancelling)
        }
        Note("Only verified, completed tunnel samples are saved for compatible connections. Set the option to Auto to test alternatives; explicit values are not overridden. Existing identities only.")
        if (axis == "route" && section in 13..17) Note("Checks the saved route settings. Does not invent new peers, countries, TLS algorithms or proxy addresses.")
        if (section == 18) {
        SecondaryButton("Check core TLS capabilities", {
            if (!busy) {
                busy = true
                scope.launch {
                    try {
                        capabilities = withContext(Dispatchers.IO) { Mobilebridge.aetherTLSCapabilities(context.applicationInfo.nativeLibraryDir) }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Core inspection failed"
                    } finally { busy = false }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = !busy)
        if (capabilities.isNotBlank()) Text(capabilities, color = K.muted, fontSize = 12.sp, lineHeight = 18.sp)
        }
        if (!canMeasure) Note("Disconnect to measure: it must see this network, not the tunnel.", Tone.Warn)
        if (message.isNotBlank()) {
            if (!state.diagnosticMessage) Note(message, Tone.Good)
            else {
                val lines = message.lineSequence().filter { it.isNotBlank() }.toList()
                val winner = lines.lastOrNull { it.startsWith("Saved winner") }
                if (winner != null) {
                    Tag("Saved · next connection", K.mint)
                    Note(winner, Tone.Good)
                } else {
                    Note(lines.lastOrNull().orEmpty(), Tone.Warn)
                }
                val verified = lines.count { it.startsWith("VERIFIED ·") }
                val failed = lines.count { it.startsWith("FAILED ·") }
                if (verified + failed > 0) KeyValue("Verified / failed", "$verified / $failed")
                MenuDisclosureHeader("Scan results", expandedResults) { expandedResults = !expandedResults }
                MenuDisclosureBody(expandedResults) {
                    lines.filter { it != winner }.forEach { line ->
                        Note(line, when {
                            line.startsWith("VERIFIED ·") -> Tone.Good
                            line.startsWith("FAILED ·") -> Tone.Danger
                            line.startsWith("LIMITED ·") || line.contains("preliminary", ignoreCase = true) ||
                                line.contains("gateway replies", ignoreCase = true) -> Tone.Warn
                            else -> Tone.Info
                        })
                    }
                }
            }
        }
        SecondaryButton(if (showDetails) "Hide measurements" else "Show saved measurements", {
            if (showDetails) showDetails = false else {
                scope.launch {
                    try {
                        details = withContext(Dispatchers.IO) {
                            if (canMeasure) ProxyService.prepareUnderlyingNetwork(context)
                            Mobilebridge.aetherTLSResultsForRouteOptions(privateDir, state.savedFingerprint,
                                state.savedSni, state.savedFragment, state.savedHandshakeVia,
                                state.savedNat64, state.savedOpener, state.savedGoolExitLoc, state.savedRoutes)
                        }
                        showDetails = true
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Could not read saved measurements"
                    }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = !busy)
        MenuDisclosureBody(showDetails) {
            Text(details.ifBlank { "No fresh measurement for these settings and network." },
                color = K.muted, fontSize = 12.sp, lineHeight = 18.sp)
        }
        }
        if (section != 18 && message.isNotBlank() && !state.diagnosticMessage) Note(message, Tone.Good)
        if (error.isNotBlank()) Note(error, Tone.Danger)
    }
}
