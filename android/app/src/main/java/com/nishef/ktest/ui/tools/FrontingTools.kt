package com.nishef.ktest

// Phase B2 modularization: this file lives under ui/ for organization but
// deliberately keeps package com.nishef.ktest. All declarations it uses
// (K, Panel, state classes, panels) are internal to the module, so keeping
// one package avoids import churn and visibility changes during the move;
// only moved declarations that are referenced from their original file were
// promoted from private to internal. Names and signatures are unchanged.

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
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
import java.io.File
import kotlin.math.roundToInt

@Composable
internal fun FrontTargetInput(s: ToolsState, enabled: Boolean, showUrl: Boolean = true) {
    Segmented(listOf("x" to "X", "youtube" to "YouTube", "custom" to "Custom URL"), s.frontTarget, {
        s.frontTarget = it
        when (it) {
            "x" -> s.frontUrl = "https://x.com/"
            "youtube" -> s.frontUrl = "https://www.youtube.com/"
        }
    }, enabled = enabled)
    if (showUrl && s.frontTarget == "custom") {
        KField(s.frontUrl, { s.frontUrl = it }, "Target HTTPS URL", enabled = enabled, keyboardType = KeyboardType.Uri)
    }
}

@Composable
internal fun LoadFrontingPreset(s: ToolsState) {
    val url = s.frontUrl.trim()
    LaunchedEffect(url) {
        if (s.frontPresetFor == url && s.frontPreset != null) return@LaunchedEffect
        s.frontPresetError = null
        s.frontPreset = null
        delay(250)
        try {
            val preset = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.frontingPreset(url)) }
            s.frontPreset = preset
            s.frontPresetFor = url
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            s.frontPresetError = e.message ?: "Could not resolve target preset"
        }
    }
}

@Composable
private fun ToolDetail(label: String, value: String, mono: Boolean = false) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(label, color = K.muted, fontSize = 12.sp)
        SelectionContainer {
            Text(value, modifier = Modifier.fillMaxWidth(), color = K.text, fontSize = 13.sp,
                fontFamily = if (mono) K.mono else null, lineHeight = 18.sp)
        }
    }
}

@Composable
internal fun FrontingTool(s: ToolsState, scope: CoroutineScope, allowed: Boolean, canStart: () -> Boolean) {
    val privateDir = LocalContext.current.filesDir.canonicalPath
    val busy = s.frontBusy
    val automatic = s.frontMode == "auto"
    FrontTargetInput(s, enabled = !busy, showUrl = automatic)
    Segmented(listOf("auto" to "Target preset", "manual" to "Manual SNI / Host"), s.frontMode,
        { s.frontMode = it }, enabled = !busy)
    LoadFrontingPreset(s)
    val preset = s.frontPreset.takeIf { s.frontPresetFor == s.frontUrl.trim() }
    if (automatic) {
        if (preset != null) {
            ToolDetail("Method", if (preset.optBoolean("uses_ech")) "Encrypted Client Hello (ECH)" else "Family fronting probe")
            ToolDetail("Family", preset.optString("family").ifBlank { "Unsupported" })
            ToolDetail(if (preset.optBoolean("uses_ech")) "Outer SNI · target name is encrypted" else "TLS SNI",
                preset.optString("sni").ifBlank { "No SNI" }, mono = true)
            ToolDetail("HTTP Host", preset.optString("http_host"), mono = true)
            preset.optString("note").takeIf { it.isNotBlank() }?.let { Note(it) }
            if (!preset.optBoolean("supported")) Note("No automatic family preset for this URL. Use manual mode for a controlled origin.", Tone.Warn)
        } else if (s.frontPresetError == null) {
            Note("Resolving the target's family and transport method…")
        }
        s.frontPresetError?.let { Note(it, Tone.Warn) }
        Note("Automatic tests use the Go family's real transport, including ECH when required. Setting a plain SNI to cloudflare-ech.com does not negotiate ECH.")
    } else {
        KField(s.frontUrl, { s.frontUrl = it; s.frontTarget = "custom" }, "Manual HTTPS URL", enabled = !busy,
            keyboardType = KeyboardType.Uri)
        KField(s.frontSni, { s.frontSni = it }, "TLS SNI (blank uses URL hostname)", enabled = !busy)
        KField(s.frontHost, { s.frontHost = it }, "HTTP Host (blank uses URL host)", enabled = !busy)
        Note("Manual mode sends the SNI and Host you specify without ECH. Use a controlled origin and its proof response to verify routing.", Tone.Warn)
    }
    KField(s.frontEdges, { s.frontEdges = it }, "Edge IPs (comma or newline separated)", enabled = !busy,
        singleLine = false, minLines = 2, mono = true, supporting = "Comparison batch: 1–12 numeric IPs. This is separate from the CDN scan budget.")
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Rounds per edge", color = K.muted, fontSize = 13.sp)
        Segmented(listOf("1" to "1", "2" to "2", "3" to "3"), s.frontRounds, { s.frontRounds = it }, enabled = !busy)
    }
    if (!automatic) Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Require origin proof", color = K.text, fontSize = 14.sp)
            Text("Only count edges that reach your controlled origin", color = K.muted, fontSize = 12.sp)
        }
        Switch(s.frontProof, { s.frontProof = it }, enabled = !busy,
            colors = SwitchDefaults.colors(checkedThumbColor = K.bg, checkedTrackColor = K.mint,
                uncheckedThumbColor = K.muted, uncheckedTrackColor = K.surfaceHigh, uncheckedBorderColor = K.strokeStrong))
    }
    PrimaryButton(if (busy) "Testing edges…" else "Compare edges", {
        if (!canStart()) return@PrimaryButton
        s.frontReport = null
        s.frontRunMode = s.frontMode
        s.frontRunPreset = preset
        s.frontRunUrl = s.frontUrl.trim()
        s.frontRunSni = s.frontSni.trim()
        s.frontRunHost = s.frontHost.trim()
        val url = s.frontRunUrl
        val edges = s.frontEdges.trim()
        val rounds = s.frontRounds.toLong()
        val sni = s.frontRunSni
        val host = s.frontRunHost
        val proof = s.frontProof
        scope.runTool({ s.frontBusy = it }, { s.frontError = it }, "Fronting test failed", {
            if (automatic) Mobilebridge.testTargetFronting(privateDir, url, edges, rounds)
            else Mobilebridge.testFronts(url, sni, host, edges, rounds, proof)
        }) { s.frontReport = it }
    }, enabled = allowed && s.frontEdges.isNotBlank() && s.frontUrl.isNotBlank() &&
        (!automatic || preset?.optBoolean("supported") == true), busy = busy)
    if (busy) TestActivity("Fronting comparison running", "Testing the selected edges and HTTPS target.")
    s.frontError?.let { Note(it, Tone.Danger) }
    s.frontReport?.let { r ->
        val autoResult = s.frontRunMode == "auto"
        ToolDetail("Tested URL", r.optString("url").ifBlank { s.frontRunUrl }, mono = true)
        ToolDetail("Method", r.optString("method").ifBlank {
            if (!autoResult) "Manual TLS / HTTP Host probe"
            else if (s.frontRunPreset?.optBoolean("uses_ech") == true) "Target family probe with ECH"
            else "Target family fronting probe"
        })
        val reportedSni = r.optString("tls_name").ifBlank { r.optString("sni") }
        ToolDetail(if (reportedSni.isBlank()) "Requested TLS / outer SNI" else "Reported TLS / outer SNI",
            reportedSni.ifBlank {
                if (autoResult) s.frontRunPreset?.optString("sni").orEmpty().ifBlank { "No SNI" }
                else s.frontRunSni.ifBlank { "URL hostname" }
            }, mono = true)
        ToolDetail("HTTP Host", r.optString("http_host").ifBlank {
            if (autoResult) s.frontRunPreset?.optString("http_host").orEmpty()
            else s.frontRunHost.ifBlank { "URL host" }
        }, mono = true)
        val candidates = r.optJSONArray("candidates")
        if (candidates != null) for (i in 0 until candidates.length()) {
            val c = candidates.optJSONObject(i) ?: continue
            val attempts = c.optInt("attempts")
            val assessment = c.optString("assessment")
            val verified = attempts > 0 && c.optInt("origin_verified") == attempts
            val color = if (verified) K.mint else if (c.optInt("tcp_connected") > 0 ||
                c.optInt("tls_verified") > 0 || c.optInt("http_2xx") > 0) K.amber else K.red
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(K.bg)
                .border(1.dp, K.stroke, RoundedCornerShape(16.dp)).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(c.optString("ip"), color = K.text, fontFamily = K.mono, fontSize = 14.sp)
                Text(if (verified) (if (autoResult) "Target proof verified" else "Controlled origin verified")
                    else "${assessment.ifBlank { "No proof" }.replace('_', ' ')} · target proof unverified",
                    color = color, fontSize = 12.sp)
                @OptIn(ExperimentalLayoutApi::class)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for ((label, key) in listOf("TCP" to "tcp_connected", "TLS" to "tls_verified",
                        "HTTP 2xx" to "http_2xx", (if (autoResult) "Target proof" else "Origin proof") to "origin_verified")) {
                        Column {
                            Text(label, color = K.faint, fontSize = 10.sp)
                            Text("${c.optInt(key)}/$attempts", color = if (c.optInt(key) > 0) K.text else K.faint,
                                fontSize = 13.sp, fontFamily = K.mono)
                        }
                    }
                    Column {
                        Text("Median elapsed", color = K.faint, fontSize = 10.sp)
                        Text("${c.optLong("median_elapsed_ms")} ms", color = K.text, fontSize = 13.sp, fontFamily = K.mono)
                    }
                }
                c.optInt("last_http_status").takeIf { it > 0 }?.let {
                    Text("Last HTTP status: $it", color = K.muted, fontSize = 12.sp)
                }
                for ((label, key) in listOf("Method" to "method", "SNI" to "sni", "HTTP Host" to "http_host", "Evidence" to "evidence")) {
                    c.optString(key).takeIf { it.isNotBlank() }?.let { ToolDetail(label, it) }
                }
                Text(if (verified) "Explicit ${if (autoResult) "target" else "origin"} proof passed in every round."
                    else "A response status, including HTTP 200, does not verify arbitrary fronting.",
                    color = if (verified) K.mint else K.muted, fontSize = 12.sp)
                c.optString("last_error").takeIf { it.isNotBlank() }?.let {
                    Text(it, color = K.amber, fontSize = 11.sp)
                }
            }
        }
        r.optString("note").takeIf { it.isNotBlank() }?.let { Note(it) }
    }
    Note("Use only an edge you are authorized to test. TLS or HTTP success alone does not prove origin routing.", Tone.Warn)
}

@Composable
internal fun EchTool(s: ToolsState, scope: CoroutineScope, allowed: Boolean, canStart: () -> Boolean) {
    Text("Checks whether Cloudflare returns a fresh, DNS-independent ECH retry configuration. No tunnel is opened.",
        color = K.muted, fontSize = 13.sp, lineHeight = 18.sp)
    SecondaryButton(if (s.echBusy) "Checking ECH…" else "Test ECH configuration", {
        if (!canStart()) return@SecondaryButton
        s.echReport = null
        scope.runTool({ s.echBusy = it }, { s.echError = it }, "ECH probe failed", { Mobilebridge.probeEch() }) { s.echReport = it }
    }, Modifier.fillMaxWidth(), enabled = allowed, busy = s.echBusy, icon = KIcons.Key)
    if (s.echBusy) TestActivity("ECH check running", "Requesting and validating the retry configuration.")
    s.echError?.let { Note(it, Tone.Danger) }
    s.echReport?.let { r ->
        KeyValue("Edge", r.optString("edge"), K.mint, mono = true)
        KeyValue("Config size", "${r.optInt("ech_config_bytes")} bytes", mono = true)
        KeyValue("Prefix", r.optString("config_prefix").take(16), K.muted, mono = true)
        Note(r.optString("note"))
    }
}
