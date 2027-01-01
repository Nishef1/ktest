package com.nishef.ktest

import android.provider.Settings
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import java.util.Locale
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

internal const val FLAG_COLS = 24
internal const val FLAG_ROWS = 13
private const val FLAG_FRAME_MS = 33L

internal enum class HomeLook(val id: String, val title: String) {
    Flag("flag", "Flag with a Connect button"),
    Mark("mark", "K mark"),
    MarkOverFlag("mark_flag", "K mark over the flag");

    companion object {
        const val PREFERENCE = "home_look"
        fun of(id: String?): HomeLook = entries.firstOrNull { it.id == id } ?: Flag
    }
}

@Composable
internal fun DotFlag(
    countryCode: String,
    connected: Boolean,
    busy: Boolean,
    failed: Boolean,
    accent: Color,
    connectedColor: Color,
    errorColor: Color,
    isLight: Boolean,
    modifier: Modifier = Modifier
) {
    var time by remember { mutableDoubleStateOf(0.0) }
    val cur = remember { FloatArray(FLAG_COLS * FLAG_ROWS * 3) }
    val scramble = remember { FloatArray(FLAG_COLS * FLAG_ROWS * 3) }
    var lastScramble by remember { mutableDoubleStateOf(-1.0) }
    var rngSeed by remember { mutableIntStateOf(17) }

    val context = LocalContext.current
    val still = remember(context) {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }
    if (!still) {
        WhileVisible {
            while (isActive) {
                delay(FLAG_FRAME_MS)
                time += FLAG_FRAME_MS / 1000.0
            }
        }
    }
    val blend = if (still) 1f else 0.26f

    val normalizedCode = countryCode.trim().uppercase(Locale.US)
    val flagGrid = remember(normalizedCode) { buildFlagMatrix(normalizedCode, FLAG_COLS, FLAG_ROWS) }

    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val padX = 8.dp.toPx()
        val padY = 6.dp.toPx()
        val pitch = min((w - padX * 2f) / FLAG_COLS, (h - padY * 2f) / FLAG_ROWS)
        if (pitch <= 0f) return@Canvas
        val gx = (w - pitch * FLAG_COLS) / 2f + pitch / 2f
        val gy = (h - pitch * FLAG_ROWS) / 2f + pitch / 2f
        val rest = if (isLight) 0.78f else 0.14f
        val t = time.toFloat()

        if (busy && time - lastScramble > 0.09) {
            lastScramble = time
            for (i in 0 until FLAG_COLS * FLAG_ROWS) {
                rngSeed = ((rngSeed.toLong() * 16807L) % 2147483647L).toInt()
                val v = rngSeed / 2147483647f
                val hi = v > 0.84f
                scramble[i * 3] = if (hi) accent.red else (if (isLight) 0.45f else 0.10f) + v * 0.34f
                scramble[i * 3 + 1] = if (hi) accent.green else (if (isLight) 0.45f else 0.10f) + v * 0.34f
                scramble[i * 3 + 2] = if (hi) accent.blue else (if (isLight) 0.45f else 0.10f) + v * 0.34f
            }
        }

        val amp = when {
            connected -> pitch * 0.30f
            busy -> pitch * 0.18f
            else -> pitch * 0.20f
        }

        for (j in 0 until FLAG_ROWS) {
            for (i in 0 until FLAG_COLS) {
                val idx = j * FLAG_COLS + i
                val dx = i - (FLAG_COLS - 1) / 2f
                val dy = (j - (FLAG_ROWS - 1) / 2f) * 1.35f
                val dist = hypot(dx, dy)

                val tr: Float
                val tg: Float
                val tb: Float
                when {
                    connected && flagGrid != null -> {
                        val c = flagGrid[idx]
                        tr = max(c.red, 0.16f)
                        tg = max(c.green, 0.16f)
                        tb = max(c.blue, 0.16f)
                    }
                    connected -> {
                        val f = 0.52f + 0.48f * ((i + j) % 2)
                        tr = connectedColor.red * f
                        tg = connectedColor.green * f
                        tb = connectedColor.blue * f
                    }
                    busy -> {
                        tr = scramble[idx * 3]
                        tg = scramble[idx * 3 + 1]
                        tb = scramble[idx * 3 + 2]
                    }
                    failed -> {
                        val pulse = max(0f, cos(dist * 0.6f - t * 2.2f)) * 0.55f
                        tr = rest + (errorColor.red - rest) * pulse
                        tg = rest + (errorColor.green - rest) * pulse
                        tb = rest + (errorColor.blue - rest) * pulse
                    }
                    else -> {
                        val rip = max(0f, cos(dist * 0.55f - t * 1.35f)) * 0.16f
                        tr = if (isLight) rest - rip else rest + rip
                        tg = tr
                        tb = tr
                    }
                }
                cur[idx * 3] += (tr - cur[idx * 3]) * blend
                cur[idx * 3 + 1] += (tg - cur[idx * 3 + 1]) * blend
                cur[idx * 3 + 2] += (tb - cur[idx * 3 + 2]) * blend

                val ph = i * 0.42f + j * 0.10f - t * 2.25f
                val wave = sin(ph)
                val shade = if (connected) 0.78f + 0.22f * cos(ph) else 1f
                val x = gx + i * pitch
                val y = gy + j * pitch + wave * amp
                val rad = pitch * 0.35f * (if (connected) 0.90f + 0.10f * cos(ph) else 1f)

                drawCircle(
                    color = Color(
                        red = (cur[idx * 3] * shade).coerceIn(0f, 1f),
                        green = (cur[idx * 3 + 1] * shade).coerceIn(0f, 1f),
                        blue = (cur[idx * 3 + 2] * shade).coerceIn(0f, 1f)
                    ),
                    radius = rad,
                    center = Offset(x, y)
                )
            }
        }
    }
}

internal fun buildFlagMatrix(code: String, cols: Int, rows: Int): Array<Color>? {
    val black = Color(0xFF222226)
    val red = Color(0xFFEF3B39)
    val gold = Color(0xFFFFCA28)
    val yellow = Color(0xFFF6D32D)
    val white = Color(0xFFF2F2F5)
    val blue = Color(0xFF1E5ED6)
    val navy = Color(0xFF17367A)
    val sky = Color(0xFF47A1FF)
    val green = Color(0xFF1BA956)
    val orange = Color(0xFFFF7A21)

    fun h3(c1: Color, c2: Color, c3: Color): Array<Color> = Array(cols * rows) { idx ->
        val r = idx / cols
        when {
            r < rows / 3 -> c1
            r < (rows * 2) / 3 -> c2
            else -> c3
        }
    }

    fun v3(c1: Color, c2: Color, c3: Color): Array<Color> = Array(cols * rows) { idx ->
        val c = idx % cols
        when {
            c < cols / 3 -> c1
            c < (cols * 2) / 3 -> c2
            else -> c3
        }
    }

    fun cross(bg: Color, fg: Color, xOff: Int = cols / 3): Array<Color> = Array(cols * rows) { idx ->
        val x = idx % cols
        val y = idx / cols
        if (abs(x - xOff) <= 1 || abs(y - rows / 2) <= 1) fg else bg
    }

    return when (code) {
        "DE" -> h3(black, red, gold)
        "NL" -> h3(Color(0xFFCE2B37), white, Color(0xFF21468B))
        "AT" -> h3(red, white, red)
        "RU" -> h3(white, blue, red)
        "HU" -> h3(red, white, green)
        "BG" -> h3(white, green, red)
        "EE" -> h3(sky, black, white)
        "LT" -> h3(gold, green, red)
        "LU" -> h3(red, white, sky)
        "IR" -> h3(green, white, red)
        "UA" -> Array(cols * rows) { idx -> if (idx / cols < rows / 2) Color(0xFF1F75FE) else yellow }
        "PL" -> Array(cols * rows) { idx -> if (idx / cols < rows / 2) white else red }
        "ID" -> Array(cols * rows) { idx -> if (idx / cols < rows / 2) red else white }
        "SG" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            when {
                y < rows / 2 && x in 2..6 && y in 1..4 && (x == 3 || y == 1 || y == 4) -> white
                y < rows / 2 -> red
                else -> white
            }
        }
        "BE" -> v3(black, yellow, red)
        "FR" -> v3(navy, white, red)
        "IT" -> v3(green, white, red)
        "IE" -> v3(green, white, orange)
        "RO" -> v3(navy, yellow, red)
        "SE" -> cross(Color(0xFF006AA7), Color(0xFFFECC00))
        "FI" -> cross(white, Color(0xFF003580))
        "DK" -> cross(Color(0xFFC60C30), white)
        "NO" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            when {
                x == cols / 3 || y == rows / 2 -> navy
                abs(x - cols / 3) == 1 || abs(y - rows / 2) == 1 -> white
                else -> Color(0xFFBA0C2F)
            }
        }
        "CH" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            val cx = cols / 2
            val cy = rows / 2
            if ((abs(x - cx) <= 1 && abs(y - cy) <= 3) || (abs(y - cy) <= 1 && abs(x - cx) <= 3)) white else Color(0xFFD52B1E)
        }
        "GB" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            val cx = cols / 2
            val cy = rows / 2
            when {
                abs(x - cx) <= 1 || abs(y - cy) <= 1 -> red
                abs(x - cx) == 2 || abs(y - cy) == 2 -> white
                abs(x * rows - y * cols) < cols || abs((cols - 1 - x) * rows - y * cols) < cols -> white
                else -> navy
            }
        }
        "US" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            when {
                y < 7 && x < 10 -> if ((x + y) % 2 == 0) white else navy
                y % 2 == 0 -> red
                else -> white
            }
        }
        "CA" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            when {
                x < cols / 4 || x >= (cols * 3) / 4 -> red
                abs(x - cols / 2) <= 2 && abs(y - rows / 2) <= 2 -> red
                else -> white
            }
        }
        "JP" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            val d = hypot((x - (cols - 1) / 2f), (y - (rows - 1) / 2f) * 1.15f)
            if (d <= 3.1f) Color(0xFFBC002D) else white
        }
        "KR" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            val d = hypot((x - (cols - 1) / 2f), (y - (rows - 1) / 2f) * 1.15f)
            when {
                d <= 2.9f && y <= rows / 2 -> Color(0xFFCD2E3A)
                d <= 2.9f -> Color(0xFF0047A0)
                else -> white
            }
        }
        "TR" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val y = idx / cols
            val outer = hypot((x - 9f), (y - (rows - 1) / 2f) * 1.15f)
            val inner = hypot((x - 10.2f), (y - (rows - 1) / 2f) * 1.15f)
            val star = hypot((x - 13.5f), (y - (rows - 1) / 2f) * 1.15f)
            if ((outer <= 3.2f && inner > 2.4f) || star <= 1.2f) white else Color(0xFFE30A17)
        }
        "AE" -> Array(cols * rows) { idx ->
            val x = idx % cols
            val r = idx / cols
            when {
                x < cols / 4 -> red
                r < rows / 3 -> green
                r < (rows * 2) / 3 -> white
                else -> black
            }
        }
        else -> null
    }
}
