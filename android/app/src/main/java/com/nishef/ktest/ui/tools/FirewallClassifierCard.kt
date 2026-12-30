package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.DesignTokens
import kotlinx.coroutines.CoroutineScope
import mobilebridge.Mobilebridge

/**
 * Noir-styled action card for the bounded (~3-5s) firewall auto-classifier.
 * Invokes [Mobilebridge.classifyFirewall] (mobilebridge/firewall_profile.go)
 * and renders concrete traits plus the ranked recommended mitigation plan.
 */
@Composable
internal fun FirewallClassifierTool(
    s: ToolsState,
    scope: CoroutineScope,
    allowed: Boolean,
    canStart: () -> Boolean
) {
    PrimaryButton(
        if (s.fwBusy) "Classifying…" else "Detect firewall profile",
        {
            if (!canStart()) return@PrimaryButton
            scope.runTool(
                { s.fwBusy = it },
                { s.fwError = it },
                "Firewall classification failed",
                { Mobilebridge.classifyFirewall() }
            ) { s.fwReport = it }
            s.fwReport = null
        },
        enabled = allowed && !s.fwBusy,
        busy = s.fwBusy
    )
    if (s.fwBusy) {
        TestActivity(
            "Firewall auto-classifier running",
            "Probing IPv6, IPv4 SNI whitelist, upload throttling and UDP drops."
        )
    }
    s.fwError?.let { Note(it, Tone.Danger) }
    s.fwReport?.let { r ->
        val label = r.optString("label", "Unknown")
        val durationMs = r.optLong("duration_ms")
        KeyValue("Detected profile", label)
        KeyValue("Duration", "$durationMs ms", mono = true)

        val v6 = r.optBoolean("ipv6_available")
        val whitelist = r.optBoolean("ipv4_whitelist_active")
        val throttle = r.optBoolean("upload_packet_throttle")
        val udpDrop = r.optBoolean("udp_15_packet_drop")
        val udpTested = r.optBoolean("udp_flow_tested")

        Column(verticalArrangement = Arrangement.spacedBy(DesignTokens.space6)) {
            Row(horizontalArrangement = Arrangement.spacedBy(DesignTokens.space6)) {
                Tag(if (v6) "IPv6 OK" else "No IPv6", if (v6) K.mint else K.muted)
                Tag(
                    if (whitelist) "IPv4 Whitelist" else "No Whitelist",
                    if (whitelist) K.amber else K.mint
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(DesignTokens.space6)) {
                Tag(
                    if (throttle) "Upload Throttle" else "Upload Clean",
                    if (throttle) K.red else K.mint
                )
                Tag(
                    if (udpDrop) "UDP 15-Pkt Drop" else if (udpTested) "UDP flow OK" else "UDP not tested",
                    if (udpDrop) K.amber else if (udpTested) K.mint else K.muted
                )
            }
        }

        val plan = r.optJSONArray("recommended_plan")
        if (plan != null && plan.length() > 0) {
            SectionLabel("Recommended plan")
            Column(
                Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(K.surfaceHigh)
                    .border(1.dp, K.stroke, RoundedCornerShape(14.dp))
                    .padding(DesignTokens.space12),
                verticalArrangement = Arrangement.spacedBy(DesignTokens.space8)
            ) {
                for (i in 0 until plan.length()) {
                    val item = plan.optJSONObject(i) ?: continue
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                "${i + 1}. ${item.optString("name")}",
                                color = K.text,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f)
                            )
                            item.optString("transport").takeIf { it.isNotBlank() }?.let { t ->
                                Text(t, color = K.cyan, fontFamily = K.mono, fontSize = 11.sp)
                            }
                        }
                        val meta = listOfNotNull(
                            item.optString("fingerprint").takeIf { it.isNotBlank() }?.let { "fp: $it" },
                            item.optString("sni").takeIf { it.isNotBlank() }?.let { "sni: $it" }
                        ).joinToString(" · ")
                        if (meta.isNotBlank()) {
                            Text(meta, color = K.faint, fontFamily = K.mono, fontSize = 11.sp)
                        }
                        item.optString("reason").takeIf { it.isNotBlank() }?.let { reason ->
                            Text(reason, color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
                        }
                    }
                    if (i < plan.length() - 1) Hairline()
                }
            }
        }
    }
    Note("Fast non-blocking heuristic based on live traits rather than SIM/ISP branding.")
}
