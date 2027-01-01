package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.Motion
import kotlinx.coroutines.delay
import mobilebridge.Mobilebridge
import org.json.JSONObject
import java.util.Locale
import kotlin.math.ln

internal fun speedText(value: Double): String = when {
    value <= 0.0 -> "0.00"
    value < 10.0 -> String.format(Locale.US, "%.2f", value)
    value < 100.0 -> String.format(Locale.US, "%.1f", value)
    else -> String.format(Locale.US, "%.0f", value)
}

internal fun speedShare(value: Double): Float = (ln(1.0 + value.coerceAtLeast(0.0)) / ln(1001.0)).coerceIn(0.0, 1.0).toFloat()

@Composable
internal fun SpeedPage(preferences: SharedPreferences, connected: Boolean) {
    val colors = LocalNoirColors.current
    var report by remember { mutableStateOf(JSONObject(Mobilebridge.speedTestStatus())) }
    var problem by remember { mutableStateOf<String?>(null) }
    var saveData by remember { mutableStateOf(preferences.getBoolean("speed_save_data", true)) }
    val running = report.optBoolean("running")
    WhileVisible {
        while (true) {
            report = JSONObject(Mobilebridge.speedTestStatus())
            delay(if (report.optBoolean("running")) 250L else 1_000L)
        }
    }
    DisposableEffect(Unit) { onDispose { Mobilebridge.stopSpeedTest() } }
    val phase = report.optString("phase")
    val upload = phase == "upload" || (!running && report.optDouble("upload", 0.0) > 0.0)
    val tint = if (upload && running) colors.connected else colors.accent
    val shown = when {
        running -> report.optDouble("now", 0.0)
        else -> report.optDouble("download", 0.0)
    }
    val share by animateFloatAsState(speedShare(shown), Motion.smooth(0.4f), label = "speed")
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Row(Modifier.glassCard(CircleShape).padding(horizontal = 14.dp, vertical = 9.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.size(8.dp).background(if (connected) colors.connected else colors.probing, CircleShape))
            Text(if (connected) "Through KTest" else "Without KTest", color = colors.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
        }
        problem?.let { Banner(it, Tone.Danger) { problem = null } }
        report.optString("error").takeIf { it.isNotBlank() && !running }?.let { Banner(it.replaceFirstChar(Char::uppercase) + ".", Tone.Danger) }
        Box(Modifier.fillMaxWidth().glassCard().padding(24.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.widthIn(max = 260.dp).fillMaxWidth().aspectRatio(1f), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) {
                    val width = 18.dp.toPx()
                    val area = Size(size.width - width, size.height - width)
                    val corner = Offset(width / 2f, width / 2f)
                    drawArc(colors.textSecondary.copy(alpha = 0.28f), 135f, 270f, false, corner, area, style = Stroke(width, cap = StrokeCap.Round))
                    if (share > 0.005f) drawArc(tint, 135f, 270f * share, false, corner, area, style = Stroke(width, cap = StrokeCap.Round))
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(if (running && phase == "ping") "Ping" else if (running && upload) "Upload" else "Download", color = tint, fontSize = 16.sp,
                        fontWeight = FontWeight.Medium)
                    Text(speedText(shown), color = colors.textPrimary, fontSize = 50.sp, lineHeight = 56.sp, fontWeight = FontWeight.SemiBold)
                    Text("Mbps", color = colors.textSecondary, fontSize = 17.sp)
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            val ping = report.optLong("ping")
            SpeedValue("Ping", if (ping > 0L) "$ping ms" else "", Modifier.weight(1f))
            SpeedValue("Download", report.optDouble("download", 0.0).takeIf { it > 0.0 }?.let(::speedText).orEmpty(), Modifier.weight(1f))
            SpeedValue("Upload", report.optDouble("upload", 0.0).takeIf { it > 0.0 }?.let(::speedText).orEmpty(), Modifier.weight(1f))
        }
        RowGroup {
            SwitchRow("Save data", "Stop once the test has used about 150 MB", saveData, enabled = !running) {
                saveData = it
                preferences.edit().putBoolean("speed_save_data", it).apply()
            }
        }
        PrimaryButton(if (running) "Stop" else "Start", {
            if (running) Mobilebridge.stopSpeedTest()
            else try {
                problem = null
                Mobilebridge.startSpeedTest(if (saveData) 150L else 0L)
                report = JSONObject(Mobilebridge.speedTestStatus())
            } catch (e: Exception) {
                problem = e.message ?: "The speed test could not start"
            }
        }, Modifier.fillMaxWidth())
        val used = report.optLong("used")
        Text(if (used > 0L) "Used ${formatBytes(used)}. The test uses Cloudflare's speed servers."
            else "The test uses Cloudflare's speed servers. Faster connections use more data.",
            color = colors.textSecondary, fontSize = 14.sp, lineHeight = 20.sp, modifier = Modifier.padding(horizontal = 16.dp))
    }
}

@Composable
private fun SpeedValue(label: String, value: String, modifier: Modifier) {
    val colors = LocalNoirColors.current
    Column(modifier.glassCard(CircleShape).heightIn(min = 54.dp).padding(vertical = 8.dp), verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, color = colors.textSecondary, fontSize = if (value.isBlank()) 15.sp else 12.sp, maxLines = 1)
        if (value.isNotBlank()) Text(value, color = colors.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}
