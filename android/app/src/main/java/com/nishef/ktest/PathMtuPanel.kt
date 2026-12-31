package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.ui.Modifier
import kotlinx.coroutines.CoroutineScope
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal data class PathMtuFamily(val name: String, val mtu: Int, val reachable: Boolean, val stable: Boolean) {
    val text: String get() = when {
        !reachable -> "No answer"
        !stable -> "$mtu bytes, unstable"
        else -> "$mtu bytes"
    }
}

internal data class PathMtuReport(val families: List<PathMtuFamily>, val tunnel: Int, val http3Fits: Boolean) {
    companion object {
        fun parse(json: JSONObject): PathMtuReport {
            val rows = json.getJSONArray("families")
            return PathMtuReport(
                (0 until rows.length()).map { rows.getJSONObject(it) }.map {
                    PathMtuFamily(it.optString("family"), it.optInt("mtu"), it.optBoolean("reachable"), it.optBoolean("stable"))
                },
                json.optInt("tunnel_mtu"), json.optBoolean("http3_fits")
            )
        }
    }
}

internal class PathMtuState {
    var busy by mutableStateOf(false)
    var report by mutableStateOf<PathMtuReport?>(null)
    var error by mutableStateOf<String?>(null)
    var message by mutableStateOf<String?>(null)
}

internal val mtuMethods = listOf("auto", "masque-h2", "masque-h3", "gool-h2", "gool-h3", "mim-h2", "mim-h3")

private fun mtuKeys(method: String): List<String> =
    if (sharedMethod(method)) listOf("masque_mtu", "gool_mtu", "mim_mtu") else listOfNotNull(mtuKey(method))

internal fun savedTunnelMtu(preferences: SharedPreferences): String {
    val values = mtuMethods.flatMap { method ->
        val saved = loadProtocolValues(preferences, method)
        mtuKeys(method).map { saved.get(it) }
    }.distinct()
    return when {
        values.size > 1 -> "Different per protocol"
        values.single().isBlank() -> "Automatic"
        else -> "${values.single()} bytes"
    }
}

internal fun saveTunnelMtu(preferences: SharedPreferences, value: String) {
    val stored = mtuMethods.filter { sharedMethod(it) || preferences.contains(protocolPrefKey(it)) }
    for (method in stored) {
        var next = loadProtocolValues(preferences, method)
        for (key in mtuKeys("auto")) next = next.with(key, value)
        saveProtocolValues(preferences, method, next)
    }
}

@Composable
internal fun PathMtuPanel(
    s: PathMtuState, scope: CoroutineScope, preferences: SharedPreferences, editable: Boolean,
    canStart: () -> Boolean, onSaved: () -> Unit
) {
    var saved by remember { mutableStateOf(savedTunnelMtu(preferences)) }
    fun save(value: String, message: String) {
        if (!canStart()) return
        try {
            saveTunnelMtu(preferences, value)
            saved = savedTunnelMtu(preferences)
            s.error = null
            s.message = message
            onSaved()
        } catch (e: Exception) {
            s.message = null
            s.error = e.message ?: "The MTU could not be saved"
        }
    }
    Panel {
        SectionLabel("Largest packet on this network")
        Note("Sends test packets of different sizes to Cloudflare and Google and finds the largest one that gets through whole.")
        if (s.busy) TestActivity("Measuring", "Usually 5 to 15 seconds")
        else PrimaryButton(if (s.report == null) "Test MTU" else "Test again", {
            if (canStart()) {
                s.report = null
                s.message = null
                scope.runTool({ s.busy = it }, { s.error = it }, "The MTU could not be measured",
                    { Mobilebridge.measurePathMTU() }) { s.report = PathMtuReport.parse(it) }
            }
        }, enabled = editable)
        s.report?.let { report ->
            report.families.forEach { KeyValue(it.name, it.text) }
            if (!report.http3Fits) Note("WARP over HTTP/3 sends larger packets than this network carries and may stall. Prefer HTTP/2 here.", Tone.Warn)
        }
        s.error?.let { Note(it, Tone.Danger) }
    }
    Panel {
        SectionLabel("Tunnel MTU for WARP")
        KeyValue("Saved", saved)
        s.report?.let { report ->
            KeyValue("Suggested here", "${report.tunnel} bytes")
            if (saved != "${report.tunnel} bytes") SecondaryButton("Use ${report.tunnel} for WARP", {
                save(report.tunnel.toString(), "Saved for the next WARP connection on every network.")
            }, Modifier.fillMaxWidth(), enabled = editable)
        }
        if (saved != "Automatic") SecondaryButton("Back to Automatic", {
            save("", "Automatic is on again.")
        }, Modifier.fillMaxWidth(), enabled = editable)
        s.message?.let { Note(it, Tone.Good) }
        Note("Used by MASQUE, Gool and MASQUE-in-MASQUE. HTTP/3 uses at most 1300. Keep Automatic unless pages stall or load halfway.")
    }
}
