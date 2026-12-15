package com.nishef.ktest

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AssistChip
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import mobilebridge.Mobilebridge

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AetherQuickEditor(
    method: String, state: AetherTlsState, enabled: Boolean, canEdit: () -> Boolean,
    onAdvanced: (String) -> Unit
) {
    val controls = aetherQuickControls(method)
    if (!controls.serverName) return

    val context = LocalContext.current
    val preferences = remember(context) {
        context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE)
    }
    val modern = remember { runCatching { Mobilebridge.aetherModernOptionsAvailable() }.getOrDefault(false) }
    val route = remember(state.savedRoutes) { aetherRouteValues(state.savedRoutes) }
    val shaping = route != null && route.optString("anti_dpi") != "off"
    val echRequired = route?.optString("ech_mode")?.equals("on", true) == true
    val editSni = enabled && shaping && !echRequired
    val editOpener = enabled && shaping && modern && controls.opener
    val saved = AetherQuickValues(state.savedSni, state.savedOpener)
    var sni by rememberSaveable(saved.sni) { mutableStateOf(saved.sni) }
    var opener by rememberSaveable(saved.opener) { mutableStateOf(saved.opener) }
    var error by rememberSaveable(method) { mutableStateOf("") }
    var savedHere by rememberSaveable(method) { mutableStateOf(false) }
    val desired = saved.withEdits(sni.takeIf { editSni }, opener.takeIf { editOpener })

    OutlinedTextField(
        value = sni, onValueChange = { sni = it; error = ""; savedHere = false },
        enabled = editSni, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text("MASQUE SNI") },
        supportingText = { Text(if (echRequired) "Required ECH uses Auto SNI" else "Auto or a hostname for the tunnel") }
    )
    if (controls.opener) {
        SectionLabel("HTTP/3 opener")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto" to "Auto", "stun" to "STUN", "quic-v2" to "QUIC v2", "off" to "Off").forEach { (value, label) ->
                FilterChip(selected = opener == value, onClick = { opener = value; error = ""; savedHere = false },
                    label = { Text(label) }, enabled = editOpener)
            }
        }
        if (!modern) Note("HTTP/3 opener requires Aether 2.5 or newer.", Tone.Warn)
    }
    if (!shaping) Note("Enable connection shaping in Aether Settings to edit these options.", Tone.Warn)
    if (error.isNotEmpty()) Note(error, Tone.Danger)
    else if (savedHere) Note("Saved · applies on the next connection.")
    if (desired != saved) {
        SecondaryButton("Save for next connection", save@{
            if (!canEdit()) return@save
            try {
                val current = ConnectionOptions.from(preferences.all)
                val sniChanged = desired.sni != saved.sni
                val openerChanged = desired.opener != saved.opener
                val nextSni = if (sniChanged) desired.sni else current.sni
                val nextOpener = if (openerChanged) desired.opener else current.h3Opener
                Mobilebridge.validateAetherTLS(current.fingerprint, nextSni, current.fragmentation)
                Mobilebridge.validateAetherTransportLocation(current.handshakeVia, current.nat64, nextOpener, current.goolExitLoc)
                Mobilebridge.normalizeAetherRouteSettings(current.aetherRoutes, nextSni, current.socksPort.toLong(), current.httpPort.toLong())
                preferences.edit().apply {
                    if (sniChanged) putString("masque_sni", nextSni)
                    if (openerChanged) putString("aether_h3_opener", nextOpener)
                }.apply()
                if (sniChanged) {
                    state.sni = refreshAetherQuickDraft(state.sni, state.savedSni, nextSni)
                    state.savedSni = nextSni
                    sni = nextSni
                }
                if (openerChanged) {
                    state.opener = refreshAetherQuickDraft(state.opener, state.savedOpener, nextOpener)
                    state.savedOpener = nextOpener
                    opener = nextOpener
                }
                state.showDetails = false
                state.details = ""
                state.message = ""
                state.diagnosticMessage = false
                error = ""
                savedHere = true
            } catch (e: Exception) {
                error = e.message ?: "Invalid Aether settings"
            }
        }, Modifier.fillMaxWidth(), enabled = enabled)
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        AssistChip(onClick = { onAdvanced("fingerprint") }, label = { Text("Fingerprint") }, enabled = enabled)
        if (!controls.opener) {
            AssistChip(onClick = { onAdvanced("fragment") }, label = { Text("Fragment") }, enabled = enabled)
        }
    }
}
