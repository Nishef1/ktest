package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AssistChip
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import mobilebridge.Mobilebridge

/** Whitelisted IPv4 multi-SNI defaults for masque-h2 (Aether v2.5.0+ comma list). */
internal const val DefaultMasqueMultiSni = "chatgpt.com,www.chess.com,cloudflareinsights.com"

internal fun AetherTlsState.quickValues(method: String): AetherQuickValues {
    val saved = AetherQuickValues(savedSni, savedOpener)
    if (quickSni == null && quickOpener == null) return saved
    val route = aetherRouteValues(savedRoutes)
    return pendingAetherQuickValues(saved, method, quickSni, quickOpener,
        route != null && route.optString("anti_dpi") != "off",
        route?.optString("ech_mode")?.equals("on", true) == true,
        quickOpener != null && runCatching { Mobilebridge.aetherModernOptionsAvailable() }.getOrDefault(false))
}

internal fun AetherTlsState.quickDirty(method: String): Boolean =
    quickValues(method) != AetherQuickValues(savedSni, savedOpener)

internal fun AetherTlsState.saveQuickOptions(preferences: SharedPreferences, method: String): Boolean {
    val desired = quickValues(method)
    val sniChanged = desired.sni != savedSni
    val openerChanged = desired.opener != savedOpener
    if (!sniChanged && !openerChanged) return true
    return try {
        val current = ConnectionOptions.from(preferences.all)
        val nextSni = if (sniChanged) desired.sni else current.sni
        val nextOpener = if (openerChanged) desired.opener else current.h3Opener
        Mobilebridge.validateAetherTLS(current.fingerprint, nextSni, current.fragmentation)
        if (nextSni.contains(",")) Mobilebridge.validateAetherMultiSNI(nextSni)
        Mobilebridge.validateAetherTransportLocation(current.handshakeVia, current.nat64, nextOpener, current.goolExitLoc)
        Mobilebridge.validateAetherTransportForMethod(method, current.handshakeVia, current.nat64, nextOpener)
        Mobilebridge.normalizeAetherRouteSettings(current.aetherRoutes, nextSni, current.socksPort.toLong(), current.httpPort.toLong())
        preferences.edit().apply {
            if (sniChanged) putString("masque_sni", nextSni)
            if (openerChanged) putString("aether_h3_opener", nextOpener)
        }.apply()
        if (sniChanged) {
            sni = refreshAetherQuickDraft(sni, savedSni, nextSni)
            savedSni = nextSni
            quickSni = null
        }
        if (openerChanged) {
            opener = refreshAetherQuickDraft(opener, savedOpener, nextOpener)
            savedOpener = nextOpener
            quickOpener = null
        }
        showDetails = false
        details = ""
        message = ""
        diagnosticMessage = false
        quickError = ""
        quickMessage = "Saved for the next connection."
        true
    } catch (e: Exception) {
        quickError = e.message ?: "Invalid Aether settings"
        false
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AetherQuickEditor(
    method: String, state: AetherTlsState, enabled: Boolean, onSave: () -> Unit,
    onAdvanced: (String) -> Unit
) {
    val controls = aetherQuickControls(method)
    if (!controls.serverName) return
    val modern = remember { runCatching { Mobilebridge.aetherModernOptionsAvailable() }.getOrDefault(false) }
    val route = remember(state.savedRoutes) { aetherRouteValues(state.savedRoutes) }
    val shaping = route != null && route.optString("anti_dpi") != "off"
    val echRequired = route?.optString("ech_mode")?.equals("on", true) == true
    val editSni = enabled && shaping && !echRequired
    val editOpener = enabled && shaping && modern
    fun clearFeedback() {
        state.quickError = ""
        state.quickMessage = ""
    }
    OutlinedTextField(
        value = if (shaping && !echRequired) state.quickSni ?: state.savedSni else state.savedSni,
        onValueChange = { state.quickSni = it; clearFeedback() },
        enabled = editSni, singleLine = true, modifier = Modifier.fillMaxWidth(),
        label = { Text("MASQUE SNI") },
        supportingText = { Text(if (echRequired) "Required ECH uses Auto SNI" else "Auto, hostname, or comma-separated list (e.g. $DefaultMasqueMultiSni)") }
    )
    MenuDisclosureBody(controls.opener) {
        SectionLabel("HTTP/3 opener")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto" to "Auto", "stun" to "STUN", "quic-v2" to "QUIC v2", "off" to "Off").forEach { (value, label) ->
                FilterChip(selected = (if (shaping && modern) state.quickOpener ?: state.savedOpener else state.savedOpener) == value,
                    onClick = { state.quickOpener = value; clearFeedback() },
                    label = { Text(label) }, enabled = editOpener && controls.opener)
            }
        }
        if (!modern) Note("Native Aether --opener requires 2.5+; KTest's built-in udp-stun exit-node still runs on H3.", Tone.Warn)
    }
    if (!shaping) Note("Enable connection shaping in Aether Settings to edit these options.", Tone.Warn)
    if (state.quickError.isNotEmpty()) Note(state.quickError, Tone.Danger)
    else if (state.quickMessage.isNotEmpty()) Note(state.quickMessage)
    MenuDisclosureBody(enabled && state.quickDirty(method)) {
        Note("Connect saves these changes before starting.")
        SecondaryButton("Save without connecting", onSave, Modifier.fillMaxWidth(), enabled = enabled)
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        AssistChip(onClick = { onAdvanced("fingerprint") }, label = { Text("Fingerprint") }, enabled = enabled)
        if (!controls.opener || method == "auto") {
            AssistChip(onClick = { onAdvanced("fragment") }, label = { Text("Fragment") }, enabled = enabled)
        }
    }
}
