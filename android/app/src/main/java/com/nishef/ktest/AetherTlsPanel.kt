package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal val aetherFingerprints = listOf("auto", "chrome", "firefox", "semi-python", "go")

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
    val dirty: Boolean get() = fingerprint != savedFingerprint || sni != savedSni || fragment != savedFragment ||
        handshakeVia != savedHandshakeVia || nat64 != savedNat64 || opener != savedOpener || goolExitLoc != savedGoolExitLoc || routes != savedRoutes
    var busy by mutableStateOf(false)
    var message by mutableStateOf("")
    var error by mutableStateOf("")
    var details by mutableStateOf("")
    var showDetails by mutableStateOf(false)
    var comparing by mutableStateOf(false)
    var capabilities by mutableStateOf("")
}

// F&F (Fragment + Fingerprint) and the MASQUE server name of Aether's
// handshakes. Auto, the default, is measured per network and saved; a fixed
// value is used as given. Read by ProxyService at each start.
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun AetherTlsPanel(state: AetherTlsState, scope: CoroutineScope, preferences: SharedPreferences, privateDir: String, canMeasure: Boolean, canStart: () -> Boolean) {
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

    // Validated by the same Go parser the connection uses.
    fun save(fp: String, name: String, frag: String): Boolean {
        if (!canStart() || busy) return false
        return try {
            Mobilebridge.validateAetherTLS(fp, name, frag)
            val helper = handshakeVia.trim().ifBlank { "off" }
            val nat = nat64.trim().ifBlank { "auto" }
            val opening = opener.trim().ifBlank { "auto" }
            val country = goolExitLoc.trim().ifBlank { "auto" }
            Mobilebridge.validateAetherTransportLocation(helper, nat, opening, country)
            Mobilebridge.validateAetherRouteOptions(state.routes)
            require(JSONObject(state.routes).optString("ech_mode").lowercase() != "on" || name == "auto") { "Required ECH needs Auto MASQUE SNI" }
            preferences.edit().putString("aether_fingerprint", fp).putString("masque_sni", name)
                .putString("aether_fragment", frag)
                .putString("aether_handshake_via", helper).putString("aether_nat64", nat)
                .putString("aether_h3_opener", opening).putString("aether_gool_exit_loc", country).putString("aether_route_options", state.routes).apply()
            state.savedRoutes = state.routes
            state.savedGoolExitLoc = country
            goolExitLoc = country
            state.savedHandshakeVia = helper
            state.savedNat64 = nat
            state.savedOpener = opening
            handshakeVia = helper
            nat64 = nat
            opener = opening
            state.savedFingerprint = fp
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

    Panel {
        SectionLabel("Aether connection settings")
        KeyValue("Packaged core", Mobilebridge.aetherCoreVersion())
        if (!modernCore) Note("Gool country selection, NAT64 and H3 extras require Aether 2.5 or newer. TLS settings remain available.", Tone.Warn)
        SectionLabel("TLS and MASQUE")
        Text("Fingerprint", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            aetherFingerprints.forEach { fp ->
                FilterChip(selected = fingerprint == fp, onClick = {
                    fingerprint = fp
                    message = ""
                    error = ""
                }, label = { Text(fp) }, enabled = canMeasure && !busy)
            }
        }
        OutlinedTextField(
            value = sni, onValueChange = { sni = it; message = ""; error = "" }, modifier = Modifier.fillMaxWidth(),
            label = { Text("MASQUE SNI: auto, a name, or names separated by commas") },
            singleLine = true, enabled = canMeasure && !busy, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri)
        )
        OutlinedTextField(
            value = fragment, onValueChange = { fragment = it; message = ""; error = "" }, modifier = Modifier.fillMaxWidth(),
            label = { Text("TLS fragmentation: auto, off, or size/delay (e.g. 8-16/2-10)") },
            singleLine = true, enabled = canMeasure && !busy, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii)
        )
        SectionLabel("Gool exit location")
        Text("Gool exit country", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto" to "Auto", "NL" to "Netherlands", "GB" to "UK", "FI" to "Finland", "US" to "USA").forEach { (value, label) ->
                FilterChip(selected = goolExitLoc.equals(value, ignoreCase = true), onClick = { goolExitLoc = value; message = ""; error = "" },
                    label = { Text(label) }, enabled = modernCore && canMeasure && !busy)
            }
        }
        OutlinedTextField(
            value = goolExitLoc, onValueChange = { goolExitLoc = it; message = ""; error = "" },
            modifier = Modifier.fillMaxWidth(), label = { Text("Auto, country codes or !IR") },
            singleLine = true, enabled = modernCore && canMeasure && !busy,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii)
        )
        Note("Select Gool H2 or H3 to require this country. Auto method may use another transport. Country availability and fixed IP are not guaranteed.")
        var advancedNat64 by remember { mutableStateOf(false) }
        SecondaryButton(if (advancedNat64) "Hide NAT64 routing" else "Advanced NAT64 routing · $nat64",
            { advancedNat64 = !advancedNat64 }, Modifier.fillMaxWidth())
        if (advancedNat64) {
        Note("Keep Auto unless you need a particular translator. This is a route setting, not a country guarantee.")
        Text("Gool NAT64 route", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto", "off", "NL", "GB", "FI", "US").forEach { value ->
                FilterChip(selected = nat64 == value, onClick = { nat64 = value; message = ""; error = "" },
                    label = { Text(value) }, enabled = modernCore && canMeasure && !busy)
            }
        }
        }
        SectionLabel("HTTP/3")
        Text("H3 handshake helper", color = K.text, fontSize = 14.sp)
        OutlinedTextField(
            value = handshakeVia, onValueChange = { handshakeVia = it; message = ""; error = "" },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Off or country code (e.g. DE)") },
            singleLine = true, enabled = modernCore && canMeasure && !busy,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii)
        )
        Note("Optional Psiphon helper for the IPv4 H3 handshake; the core then moves traffic back to the local line. Not for H2, IPv6, or existing chains.")
        Text("H3 opener", color = K.text, fontSize = 14.sp)
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto", "stun", "quic-v2", "off").forEach { value ->
                FilterChip(selected = opener == value, onClick = { opener = value; message = ""; error = "" },
                    label = { Text(value) }, enabled = modernCore && canMeasure && !busy)
            }
        }
        Note("Enter auto or up to 12 comma-separated server names. The current core uses measured preferences and retries other configured names when eligible. A fixed single name is never replaced. MASQUE SNI applies to H2/H3, Gool and MiM, including compatible WARP chains. A manual SNI excludes MASQUE ECH variants because ECH controls the outer name. WireGuard and standalone Psiphon/Tor have no MASQUE SNI.")
        Note("Manual TLS fragmentation (including off) takes priority over optional Fast/exit-node H2 shaping. It applies to TCP MASQUE H2 and Xray TLS routes (Balanced/Fast, Serverless A/B), not QUIC/H3. Serverless OOB and ByeDPI keep their independent strategies. The actual website TLS name is never rewritten.")
        var routeExpanded by remember { mutableStateOf(false) }
        SecondaryButton(if (routeExpanded) "Hide per-transport policies" else "Per-transport country and endpoint",
            { routeExpanded = !routeExpanded }, Modifier.fillMaxWidth())
        if (routeExpanded) {
            Note("Auto uses upstream defaults. Manual peers skip discovery; use a public IP and port. Country policy applies only to the named standalone transport.")
            val fields = listOf("masque_country" to "MASQUE country", "wg_country" to "WireGuard country",
                "mim_country" to "MiM country", "wiw_country" to "WARP-in-WARP country",
                "exit_seconds" to "Country recheck seconds (60–86400)", "masque_peer" to "MASQUE peer",
                "wg_peer" to "WireGuard peer", "gool_peer" to "Gool inner peer", "mim_peers" to "MiM peers", "wiw_peers" to "WARP-in-WARP peers",
                "masque_mtu" to "MASQUE outer MTU", "gool_mtu" to "Gool outer MTU", "mim_mtu" to "MiM outer MTU",
                "ech_mode" to "ECH (auto/on/off)", "ech_domain" to "ECH domain", "ech_dns" to "ECH DNS URL",
                "tls_verify" to "TLS verification (auto/on)", "tls_groups" to "TLS groups", "tls_key_shares" to "TLS key shares",
                "tls_sigalgs" to "TLS signature algorithms", "tls_compress" to "TLS certificate compression", "h2_upstream" to "H2 upstream proxy URL")
            val values = remember(state.routes) { runCatching { JSONObject(state.routes) }.getOrElse { JSONObject() } }
            fields.forEach { (key, label) ->
                OutlinedTextField(value = values.optString(key), onValueChange = { value ->
                    state.routes = JSONObject(values.toString()).put(key, value).toString()
                    message = ""; error = ""
                }, modifier = Modifier.fillMaxWidth(), label = { Text(label) }, placeholder = { Text("Auto") },
                    singleLine = true, enabled = canMeasure && !busy && (!key.endsWith("_mtu") || modernCore))
            }
            Note("MTU applies to MASQUE outer hops on Aether 2.5+. H3 is capped by the core. WireGuard inner MTU remains controlled by upstream.")
            Note("Custom TLS and required ECH bypass the normal TLS measurement. H2 upstream accepts a separate SOCKS5 or HTTP proxy without embedded credentials; it never applies to H3.")
        }
        var savedExpanded by remember { mutableStateOf(false) }
        SecondaryButton(if (savedExpanded) "Hide saved values" else "Show saved values",
            { savedExpanded = !savedExpanded }, Modifier.fillMaxWidth())
        if (savedExpanded) {
        KeyValue("Saved fingerprint", state.savedFingerprint)
        KeyValue("Saved SNI", state.savedSni, mono = true)
        KeyValue("Saved fragmentation", state.savedFragment, mono = true)
        KeyValue("Saved H3 helper", state.savedHandshakeVia, mono = true)
        KeyValue("Requested Gool exit country", state.savedGoolExitLoc, mono = true)
        KeyValue("Saved Gool NAT64", state.savedNat64, mono = true)
        KeyValue("Saved H3 opener", state.savedOpener, mono = true)
        }
        if (state.dirty) Note("Unsaved changes. Save before measuring or connecting with these values.", Tone.Warn)
        SecondaryButton("Save", {
            if (save(fingerprint, sni.trim().ifBlank { "auto" }, fragment.trim().ifBlank { "auto" })) message = "Saved · applies on the next connection"
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && state.dirty)
        SecondaryButton("Measure this network now", {
            if (canStart() && !busy && !state.dirty) {
                busy = true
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
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Measurement failed"
                    } finally {
                        busy = false
                    }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && !state.dirty, busy = busy && !comparing)
        SecondaryButton("Compare real MASQUE H2 tunnels", {
            if (canStart() && !busy && !state.dirty) {
                busy = true
                comparing = true
                message = ""
                scope.launch {
                    try {
                        message = withContext(Dispatchers.IO) {
                            Mobilebridge.setAetherTLSRouteOptions(state.savedFingerprint, state.savedSni, state.savedFragment,
                                state.savedHandshakeVia, state.savedNat64, state.savedOpener, state.savedGoolExitLoc, state.savedRoutes)
                            ProxyService.prepareUnderlyingNetwork(context)
                            Mobilebridge.compareAetherNative(context.applicationInfo.nativeLibraryDir, privateDir)
                        }
                    } catch (e: CancellationException) {
                        Mobilebridge.cancelAetherNativeComparison()
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: "Native comparison failed"
                    } finally {
                        comparing = false
                        busy = false
                    }
                }
            }
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !busy && !state.dirty, busy = comparing)
        if (comparing) SecondaryButton("Cancel comparison", {
            Mobilebridge.cancelAetherNativeComparison()
        }, Modifier.fillMaxWidth())
        Note("Compares up to three real H2 candidates offline with HTTPS and a small transfer. An existing MASQUE identity is required. The verified winner is reused in Auto or the H2 method when compatible.")
        SecondaryButton("Check core TLS capabilities", {
            scope.launch {
                runCatching {
                    withContext(Dispatchers.IO) { Mobilebridge.aetherTLSCapabilities(context.applicationInfo.nativeLibraryDir) }
                }.onSuccess { capabilities = it }.onFailure { error = it.message ?: "Core inspection failed" }
            }
        }, Modifier.fillMaxWidth(), enabled = !busy)
        if (capabilities.isNotBlank()) Text(capabilities, color = K.muted, fontSize = 12.sp, lineHeight = 18.sp)
        if (!canMeasure) Note("Disconnect to measure: it must see this network, not the tunnel.", Tone.Warn)
        if (message.isNotBlank()) Note(message, Tone.Good)
        SecondaryButton(if (showDetails) "Hide measurements" else "Show saved measurements", {
            if (showDetails) showDetails = false else {
                scope.launch {
                    try {
                        details = withContext(Dispatchers.IO) {
                            if (canMeasure) ProxyService.prepareUnderlyingNetwork(context)
                            Mobilebridge.aetherTLSResultsForOptions(privateDir, state.savedFingerprint,
                                state.savedSni, state.savedFragment)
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
        if (showDetails) Text(details.ifBlank { "No fresh measurement for these settings and network." },
            color = K.muted, fontSize = 12.sp, lineHeight = 18.sp)
        if (error.isNotBlank()) Note(error, Tone.Danger)
        Note("Off disables configurable Aether and Xray TLS fragmentation paths; independent ByeDPI and OOB strategies remain. " +
            "Auto uses a saved MASQUE measurement when available; use Measure this network now to refresh it.")
    }
}
