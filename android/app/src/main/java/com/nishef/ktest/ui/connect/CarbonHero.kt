package com.nishef.ktest

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import java.text.Normalizer
import java.util.Locale
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random

private const val FLAG_COLS = 24
private const val FLAG_ROWS = 13
private const val FLAP_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
private val FlipEase = CubicBezierEasing(0.2f, 0.7f, 0.3f, 1f)
private val ShrinkEase = CubicBezierEasing(0.5f, 0f, 0.3f, 1f)

/**
 * Clean-room Carbon-inspired Connect Hero:
 * - Top-right signal bars + live RTT pill
 * - Animated waving dot-matrix country flag (or breathing/scrambling wave)
 * - 3D flipping airport split-flap exit city/country board
 * - One-row active server/protocol selector opening All Protocols ping sheet
 * - Iconic morphing Connect/Connected capsule with rolling odometer timer
 *
 * All frame animations run strictly inside [WhileVisible] so backgrounded or
 * screen-off state consumes zero CPU/GPU cycles.
 */
@Composable
internal fun CarbonHero(
    mode: ConnectionMode,
    nativeMethod: String,
    activeMethod: String,
    state: LinkState,
    countryCode: String,
    cityName: String,
    rttMs: Long,
    coverage: String,
    vpnActive: Boolean,
    exitConfirmed: Boolean,
    exitBusy: Boolean,
    exitError: String,
    failed: Boolean,
    connectBlocked: Boolean,
    manualTesting: Boolean,
    servicePhase: String,
    connectedAt: Long,
    aetherQuickDirty: Boolean,
    onPower: () -> Unit,
    onOpenProtocols: () -> Unit
) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val isLight = LocalAppTheme.current == AppTheme.Light
    val coverageHealthy = coverage == "proxy" || vpnActive
    val verifying = state == LinkState.Active && !exitConfirmed && exitBusy
    val verificationFailed = state == LinkState.Active && !exitConfirmed && !exitBusy && exitError.isNotBlank()
    val heroFailed = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) ||
        (state == LinkState.Active && !coverageHealthy)
    val connected = state == LinkState.Active && exitConfirmed && coverageHealthy
    val busy = state == LinkState.Connecting || state == LinkState.Disconnecting || verifying

    val boardText = remember(state, countryCode, cityName, heroFailed, manualTesting, servicePhase, mode.title) {
        when {
            connected -> formatBoardExit(cityName, countryCode)
            state == LinkState.Connecting -> if (servicePhase == "recovering") "RECOVERING" else "CONNECTING"
            state == LinkState.Disconnecting -> "STOPPING"
            verifying -> "VERIFYING"
            heroFailed -> "FAILED"
            state == LinkState.Unavailable -> "UNAVAILABLE"
            manualTesting -> "TESTING"
            else -> "READY"
        }
    }
    val boardTone = when {
        heroFailed -> colors.error
        connected -> colors.textPrimary
        busy -> colors.accent
        else -> colors.textPrimary
    }

    val stageTitle = when {
        connected -> if (coverage == "proxy") "Connected" else "VPN active"
        state == LinkState.Disconnecting -> "Stopping…"
        verifying -> "Verifying exit…"
        state == LinkState.Connecting -> when (servicePhase) {
            "recovering" -> "Recovering…"
            "verifying" -> "Verifying exit…"
            "activating_vpn" -> "Activating VPN…"
            else -> "Connecting…"
        }
        heroFailed -> "Connection failed"
        state == LinkState.Unavailable -> "Not available"
        manualTesting -> "Testing routes…"
        connectBlocked -> "Paused"
        aetherQuickDirty -> "Save & connect"
        else -> "Ready"
    }
    val stageStep = when {
        connected -> 3
        verifying || servicePhase == "verifying" || servicePhase == "activating_vpn" -> 2
        state == LinkState.Connecting -> 1
        else -> 0
    }

    var elapsedSeconds by remember(connectedAt) { mutableLongStateOf(0L) }
    if (connected && connectedAt > 0L) {
        WhileVisible {
            while (isActive) {
                elapsedSeconds = ((android.os.SystemClock.elapsedRealtime() - connectedAt) / 1000L).coerceAtLeast(0L)
                delay(1000L)
            }
        }
    } else {
        elapsedSeconds = 0L
    }

    val effectiveMethod = activeMethod.ifBlank { nativeMethod }.ifBlank { "auto" }

    Column(
        Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Minimal Carbon top status strip: mode label + signal/RTT pill.
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                when {
                    connected -> if (coverage == "proxy") "PROXY" else "VPN"
                    busy -> stageTitle.uppercase(Locale.US)
                    heroFailed -> "FAILED"
                    else -> mode.title.uppercase(Locale.US)
                },
                color = when {
                    heroFailed -> colors.error
                    connected -> colors.connected
                    busy -> colors.accent
                    else -> colors.textSecondary
                },
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.0.sp,
                modifier = Modifier.weight(1f)
            )
            CarbonSignalPill(rttMs = rttMs, active = connected, busy = busy)
        }

        // Centerpiece waving dot-matrix flag canvas (kept front & center).
        DotMatrixFlagStage(
            countryCode = countryCode,
            connected = connected,
            busy = busy,
            failed = heroFailed,
            accent = colors.accent,
            connectedColor = colors.connected,
            errorColor = colors.error,
            isLight = isLight,
            modifier = Modifier.fillMaxWidth().height(186.dp)
        )

        // Compact split-flap board centered below the flag.
        SplitFlapBoard(
            text = boardText,
            tone = boardTone,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp)
        )

        // Live 3-step connection progress indicator while connecting/verifying.
        if (busy && state != LinkState.Disconnecting) {
            CarbonStageSteps(
                activeStep = stageStep,
                label = stageTitle,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp)
            )
        }

        // Clean 1-row Carbon server/protocol selector opening All Protocols sheet.
        val rowShape = RoundedCornerShape(20.dp)
        val rowInteraction = remember { MutableInteractionSource() }
        Row(
            Modifier
                .fillMaxWidth()
                .pressSpring(rowInteraction, 0.98f)
                .clip(rowShape)
                .background(when { isGlass || isLight -> colors.card; else -> Color(0xFF0E0E10) })
                .then(
                    if (isGlass) Modifier
                        .background(DesignTokens.glassCardSheen)
                        .border(DesignTokens.hairline, DesignTokens.glassRimBrush, rowShape)
                    else Modifier.border(DesignTokens.hairline, colors.border, rowShape)
                )
                .clickable(
                    interactionSource = rowInteraction,
                    indication = null,
                    role = Role.Button,
                    onClick = onOpenProtocols
                )
                .padding(horizontal = 16.dp, vertical = 13.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (connected) colors.connected.copy(alpha = 0.16f) else colors.surface),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    KIcons.Bolt,
                    null,
                    tint = if (connected) colors.connected else colors.accent,
                    modifier = Modifier.size(18.dp)
                )
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    "${mode.title} · $effectiveMethod",
                    color = colors.textPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    if (connected && countryCode.isNotBlank()) "${flagOf(countryCode.uppercase(Locale.US))} ${countryLabel(countryCode)} · tap to switch"
                    else "Tap to ping & sort all protocols",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(KIcons.ChevronRight, "All protocols", tint = colors.textSecondary, modifier = Modifier.size(18.dp))
        }

        // Always-readable full-width Carbon Connect / Stage + Cancel / Connected bar.
        CarbonConnectBar(
            state = state,
            connected = connected,
            verifying = verifying,
            failed = heroFailed,
            connectBlocked = connectBlocked,
            aetherQuickDirty = aetherQuickDirty,
            stageTitle = stageTitle,
            elapsedSeconds = elapsedSeconds,
            onClick = onPower
        )
    }
}

@Composable
private fun CarbonStageSteps(activeStep: Int, label: String, modifier: Modifier = Modifier) {
    val colors = LocalNoirColors.current
    val steps = listOf("Connect", "Verify", "Ready")
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            steps.forEachIndexed { idx, stepName ->
                val done = activeStep > idx + 1
                val current = activeStep == idx + 1
                Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .height(3.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    done -> colors.connected
                                    current -> colors.accent
                                    else -> colors.border
                                }
                            )
                    )
                    Text(
                        stepName,
                        color = when {
                            done -> colors.connected
                            current -> colors.textPrimary
                            else -> colors.textSecondary
                        },
                        fontSize = 10.sp,
                        fontWeight = if (current || done) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1
                    )
                }
            }
        }
        Text(
            label,
            color = colors.textSecondary,
            fontSize = 11.sp,
            fontFamily = K.mono,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun CarbonSignalPill(rttMs: Long, active: Boolean, busy: Boolean) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val tone = when {
        active && rttMs in 1..250 -> colors.connected
        active && rttMs in 251..650 -> colors.probing
        active && rttMs > 650 -> colors.error
        busy -> colors.accent
        else -> colors.textSecondary
    }
    val filledBars = when {
        active && rttMs in 1..180 -> 4
        active && rttMs in 181..360 -> 3
        active && rttMs in 361..700 -> 2
        active -> 1
        busy -> 2
        else -> 0
    }
    Row(
        Modifier
            .clip(CircleShape)
            .background(if (isGlass) colors.card else colors.card)
            .border(DesignTokens.hairline, if (isGlass) Color(0x30FFFFFF) else colors.border, CircleShape)
            .padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(7.dp)
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.Bottom,
            modifier = Modifier.height(11.dp)
        ) {
            for (b in 1..4) {
                Box(
                    Modifier
                        .width(2.5.dp)
                        .height((3 + b * 2).dp)
                        .clip(RoundedCornerShape(1.dp))
                        .background(if (b <= filledBars) tone else colors.border)
                )
            }
        }
        Text(
            if (rttMs > 0L) "$rttMs ms" else if (busy) "…" else "—",
            color = if (rttMs > 0L) colors.textPrimary else colors.textSecondary,
            fontSize = 11.sp,
            fontFamily = K.mono,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun DotMatrixFlagStage(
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

    // Advance phase ONLY while app is visible (zero battery drain when backgrounded).
    WhileVisible {
        var lastNanos = 0L
        while (isActive) {
            withFrameNanos { nanos ->
                if (lastNanos != 0L) {
                    val dt = ((nanos - lastNanos) / 1_000_000_000.0).coerceIn(0.0, 0.08)
                    time += dt
                }
                lastNanos = nanos
            }
        }
    }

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
            else -> pitch * 0.06f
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

                // Smooth exponential interpolation toward target color.
                cur[idx * 3] += (tr - cur[idx * 3]) * 0.14f
                cur[idx * 3 + 1] += (tg - cur[idx * 3 + 1]) * 0.14f
                cur[idx * 3 + 2] += (tb - cur[idx * 3 + 2]) * 0.14f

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

/**
 * Clean-room procedural matrix flag generator for common VPN exit countries so
 * no external binary asset is needed. Returns null when country code is unknown.
 */
private fun buildFlagMatrix(code: String, cols: Int, rows: Int): Array<Color>? {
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

private fun formatBoardExit(cityName: String, countryCode: String): String {
    val cityClean = foldAscii(cityName.substringBefore('(').substringBefore(','))
    if (cityClean.isNotBlank()) return cityClean
    val cc = countryCode.trim().uppercase(Locale.US)
    val short = when (cc) {
        "US" -> "USA"
        "GB" -> "UK"
        "AE" -> "UAE"
        "HK" -> "HONG KONG"
        "ZA" -> "S AFRICA"
        "SA" -> "SAUDI"
        else -> ""
    }
    if (short.isNotBlank()) return short
    if (cc.length == 2 && cc.all { it in 'A'..'Z' }) {
        val name = runCatching {
            Locale.Builder().setRegion(cc).build().getDisplayCountry(Locale.ENGLISH)
        }.getOrDefault("")
        val folded = foldAscii(name)
        if (folded.isNotBlank()) return folded
    }
    return "ONLINE"
}

private fun foldAscii(raw: String): String {
    if (raw.isBlank()) return ""
    val normalized = Normalizer.normalize(raw.trim(), Normalizer.Form.NFD)
    val sb = StringBuilder()
    for (ch in normalized) {
        when {
            ch.category == CharCategory.NON_SPACING_MARK -> Unit
            ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' -> sb.append(ch)
            ch in 'a'..'z' -> sb.append(ch.uppercaseChar())
            ch == ' ' || ch == '_' || ch == '/' -> sb.append(' ')
        }
    }
    return sb.toString().trim().replace(Regex("\\s+"), " ")
}

@Composable
internal fun SplitFlapBoard(text: String, tone: Color, modifier: Modifier = Modifier) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val density = LocalDensity.current

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        BoxWithConstraints(modifier.fillMaxWidth()) {
            val gap = 4.dp
            val maxCells = ((maxWidth + gap) / (26.dp + gap)).toInt().coerceIn(8, 12)
            val target = text.take(maxCells).ifBlank { "READY" }
            val cellWidth = ((maxWidth - gap * (maxCells - 1)) / maxCells).coerceIn(22.dp, 32.dp)
            val cellHeight = (cellWidth * 1.32f).coerceIn(32.dp, 42.dp)
            val fontSize = with(density) { (cellWidth.toPx() * 0.58f).toSp() }

            var settled by remember { mutableStateOf(target) }
            var frame by remember { mutableIntStateOf(-1) }
            var salt by remember { mutableIntStateOf(0) }
            val totalFrames = max(16, 3 + target.length * 2)

            LaunchedEffect(target) {
                if (target == settled) return@LaunchedEffect
                settled = target
                salt = Random.nextInt(FLAP_LETTERS.length)
                for (f in 0..totalFrames) {
                    frame = f
                    delay(46L)
                }
                frame = -1
            }

            val topColor = if (isGlass) colors.surface else lerp(colors.surface, colors.card, 0.25f)
            val bottomColor = colors.card
            val splitColor = if (isGlass) Color(0x99000000) else Color.Black.copy(alpha = 0.65f)
            val shape = RoundedCornerShape(7.dp)

            Row(
                Modifier.align(Alignment.Center),
                horizontalArrangement = Arrangement.spacedBy(gap)
            ) {
                for (i in settled.indices) {
                    val f = frame
                    val ch = if (f >= 0 && f < 3 + i * 2 && settled[i] != ' ') {
                        FLAP_LETTERS[(f * 7 + i * 11 + salt) % FLAP_LETTERS.length]
                    } else {
                        settled[i]
                    }
                    FlapTile(
                        ch = ch,
                        tone = tone,
                        fontSize = fontSize,
                        width = cellWidth,
                        height = cellHeight,
                        shape = shape,
                        top = topColor,
                        bottom = bottomColor,
                        split = splitColor,
                        borderColor = if (isGlass) Color(0x28FFFFFF) else colors.border
                    )
                }
            }
        }
    }
}

@Composable
private fun FlapTile(
    ch: Char,
    tone: Color,
    fontSize: androidx.compose.ui.unit.TextUnit,
    width: Dp,
    height: Dp,
    shape: RoundedCornerShape,
    top: Color,
    bottom: Color,
    split: Color,
    borderColor: Color
) {
    val flip = remember { Animatable(0f) }
    var shown by remember { mutableStateOf(ch) }
    LaunchedEffect(ch) {
        if (ch == shown) return@LaunchedEffect
        shown = ch
        flip.snapTo(-82f)
        flip.animateTo(0f, tween(115, easing = FlipEase))
    }
    Box(
        Modifier
            .width(width)
            .height(height)
            .clip(shape)
            .border(DesignTokens.hairline, borderColor, shape)
            .drawWithContent {
                val half = size.height / 2f
                drawRect(top, size = Size(size.width, half))
                drawRect(bottom, topLeft = Offset(0f, half), size = Size(size.width, size.height - half))
                drawContent()
                val line = 1.dp.toPx()
                drawRect(split, topLeft = Offset(0f, half - line / 2f), size = Size(size.width, line))
            },
        contentAlignment = Alignment.Center
    ) {
        Text(
            if (shown == ' ') "" else shown.toString(),
            style = TextStyle(fontSize = fontSize, fontWeight = FontWeight.Bold, fontFamily = K.mono),
            color = tone,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.graphicsLayer {
                val r = flip.value
                rotationX = r
                alpha = 0.35f + 0.65f * (1f - min(1f, abs(r) / 82f))
                cameraDistance = 6f * density
            }
        )
    }
}

/** Smooth rolling digit odometer timer (e.g. "00:01:41"). */
@Composable
internal fun CarbonOdometer(text: String, color: Color, fontSize: androidx.compose.ui.unit.TextUnit = 19.sp) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        for (i in text.indices) {
            val ch = text[i]
            if (ch == ':') {
                Text(
                    ":",
                    color = color.copy(alpha = 0.65f),
                    fontSize = fontSize,
                    fontFamily = K.mono,
                    fontWeight = FontWeight.SemiBold
                )
            } else {
                AnimatedContent(
                    targetState = ch,
                    transitionSpec = {
                        (slideInVertically(tween(210)) { it / 2 } + fadeIn(tween(170))) togetherWith
                            (slideOutVertically(tween(180)) { -it / 2 } + fadeOut(tween(130)))
                    },
                    label = "odometer-$i"
                ) { digit ->
                    Text(
                        digit.toString(),
                        color = color,
                        fontSize = fontSize,
                        fontFamily = K.mono,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

/**
 * Iconic Carbon morphing Connect/Connected capsule:
 * - Idle: clean full-width bright white capsule (`Connect`)
 * - Connecting / Verifying / Disconnecting: smoothly morphs into a circular spinner pill
 * - Connected: crisp inverted white pill with status dot + `Connected` + rolling timer
 */
@Composable
internal fun CarbonConnectBar(
    state: LinkState,
    connected: Boolean,
    verifying: Boolean,
    failed: Boolean,
    connectBlocked: Boolean,
    aetherQuickDirty: Boolean,
    stageTitle: String,
    elapsedSeconds: Long,
    onClick: () -> Unit
) {
    val colors = LocalNoirColors.current
    val isLight = LocalAppTheme.current == AppTheme.Light
    val pillHeight = 62.dp
    val busy = state == LinkState.Connecting || state == LinkState.Disconnecting || verifying
    val canCancel = state == LinkState.Connecting || verifying
    val enabled = connected || canCancel ||
        (state != LinkState.Disconnecting && state != LinkState.Unavailable && !connectBlocked)
    val interaction = remember { MutableInteractionSource() }

    val bg by animateColorAsState(
        when {
            failed -> colors.error
            connected -> if (isLight) Color(0xFF14181E) else Color(0xFFF5F6FA)
            busy -> colors.surface
            else -> if (isLight) Color(0xFF14181E) else Color(0xFFF5F6FA)
        },
        tween(280),
        label = "carbon-bar-bg"
    )
    val fg by animateColorAsState(
        when {
            failed -> Color.White
            busy -> colors.textPrimary
            isLight -> Color.White
            else -> Color(0xFF0B0D12)
        },
        tween(280),
        label = "carbon-bar-fg"
    )
    val borderColor = if (busy) colors.accent.copy(alpha = 0.45f) else Color.Transparent

    val actionDesc = when {
        connected || (state == LinkState.Active && failed) -> "Disconnect"
        canCancel -> "Cancel connection"
        state == LinkState.Disconnecting -> "Stopping"
        state == LinkState.Unavailable -> "Mode unavailable"
        else -> "Connect"
    }

    Box(
        Modifier
            .fillMaxWidth()
            .height(pillHeight)
            .pressSpring(interaction, 0.975f)
            .clip(CircleShape)
            .background(bg)
            .border(DesignTokens.hairline, borderColor, CircleShape)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick
            )
            .semantics {
                contentDescription = actionDesc
                stateDescription = stageTitle
                liveRegion = LiveRegionMode.Polite
            }
            .padding(horizontal = 20.dp),
        contentAlignment = Alignment.Center
    ) {
        when {
            connected -> {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.size(9.dp).clip(CircleShape).background(colors.connected))
                    Spacer(Modifier.width(10.dp))
                    Text(
                        stageTitle,
                        color = fg,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    CarbonOdometer(formatDuration(elapsedSeconds), fg)
                }
            }
            busy -> {
                // Full-width readable stage label + unmistakable Cancel pill (never shrinks to blank circle).
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(22.dp),
                        color = colors.accent,
                        strokeWidth = 2.4.dp
                    )
                    Text(
                        stageTitle,
                        color = fg,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    if (canCancel) {
                        Box(
                            Modifier
                                .clip(CircleShape)
                                .background(colors.error.copy(alpha = 0.16f))
                                .border(DesignTokens.hairline, colors.error.copy(alpha = 0.45f), CircleShape)
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                "Cancel",
                                color = colors.error,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
            }
            else -> {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(KIcons.Power, null, tint = fg, modifier = Modifier.size(21.dp))
                    Text(
                        when {
                            state == LinkState.Active && failed -> "Disconnect"
                            failed -> "Retry"
                            state == LinkState.Unavailable -> "Unavailable"
                            connectBlocked -> "Wait…"
                            aetherQuickDirty -> "Save & connect"
                            else -> "Connect"
                        },
                        color = fg,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1
                    )
                }
            }
        }
    }
}
