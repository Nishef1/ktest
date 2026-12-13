package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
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

internal val aetherFingerprints = listOf("auto", "chrome", "firefox", "semi-python", "go")

internal class AetherTlsState(preferences: SharedPreferences) {
    private val initial = ConnectionOptions.from(preferences.all)
    var fingerprint by mutableStateOf(initial.fingerprint)
    var sni by mutableStateOf(initial.sni)
    var fragment by mutableStateOf(initial.fragmentation)
    var savedFingerprint by mutableStateOf(fingerprint)
    var savedSni by mutableStateOf(sni)
    var savedFragment by mutableStateOf(fragment)
    val dirty: Boolean get() = fingerprint != savedFingerprint || sni != savedSni || fragment != savedFragment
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
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
internal fun AetherTlsPanel(state: AetherTlsState, scope: CoroutineScope, preferences: SharedPreferences, privateDir: String, canMeasure: Boolean, canStart: () -> Boolean) {
    val context = LocalContext.current.applicationContext
    var fingerprint by state::fingerprint
    var sni by state::sni
    var fragment by state::fragment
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
            preferences.edit().putString("aether_fingerprint", fp).putString("masque_sni", name)
                .putString("aether_fragment", frag).apply()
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
        SectionLabel("F&F and MASQUE SNI")
        Text("Fingerprint", color = K.text, fontSize = 14.sp)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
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
        Note("Enter auto or up to 12 comma-separated server names. The current core uses measured preferences and retries other configured names when eligible. A fixed single name is never replaced. MASQUE SNI applies to H2/H3, Gool and MiM, including compatible WARP chains. A manual SNI excludes MASQUE ECH variants because ECH controls the outer name. WireGuard and standalone Psiphon/Tor have no MASQUE SNI.")
        Note("Manual TLS fragmentation (including off) takes priority over optional Fast/exit-node H2 shaping. It applies to TCP MASQUE H2 and Xray TLS routes (Balanced/Fast, Serverless A/B), not QUIC/H3. Serverless OOB and ByeDPI keep their independent strategies. The actual website TLS name is never rewritten.")
        KeyValue("Saved fingerprint", state.savedFingerprint)
        KeyValue("Saved SNI", state.savedSni, mono = true)
        KeyValue("Saved fragmentation", state.savedFragment, mono = true)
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
                            Mobilebridge.setAetherTLS(state.savedFingerprint, state.savedSni, state.savedFragment)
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
        }, Modifier.fillMaxWidth(), enabled = canMeasure && !state.dirty, busy = busy)
        SecondaryButton("Compare real MASQUE H2 tunnels", {
            if (canStart() && !busy && !state.dirty) {
                busy = true
                comparing = true
                message = ""
                scope.launch {
                    try {
                        message = withContext(Dispatchers.IO) {
                            Mobilebridge.setAetherTLS(state.savedFingerprint, state.savedSni, state.savedFragment)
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
