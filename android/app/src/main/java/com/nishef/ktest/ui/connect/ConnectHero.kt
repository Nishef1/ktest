package com.nishef.ktest

import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import java.util.Locale
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

private const val FLAG_COLS = 24
private const val FLAG_ROWS = 13
private const val FLAG_FRAME_MS = 33L

private enum class PathNode(val label: String) { Core("Core"), Vpn("VPN"), Exit("Exit") }

/**
 * The Connect screen's first viewport, in a fixed order so nothing moves under
 * the thumb between states: status and selected route, the dot-matrix exit
 * flag behind glass, the real connection path, and one action button. That
 * button reads "Cancel connection" for the whole time a connection is being
 * set up, so it can be stopped midway.
 *
 * All frame animations run strictly inside [WhileVisible] or a transition that
 * only exists while busy, so an idle or backgrounded screen stays cheap.
 */
@Composable
internal fun ConnectHero(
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
    servicePhase: String,
    connectedAt: Long,
    aetherQuickDirty: Boolean,
    onPower: () -> Unit,
    onOpenProtocols: () -> Unit
) {
    val colors = LocalNoirColors.current
    val isLight = LocalAppTheme.current == AppTheme.Light
    val usesVpn = coverage != "proxy"
    val coverageHealthy = !usesVpn || vpnActive
    val verifying = state == LinkState.Active && !exitConfirmed && exitBusy
    val verificationFailed = state == LinkState.Active && !exitConfirmed && !exitBusy && exitError.isNotBlank()
    val heroFailed = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) ||
        (state == LinkState.Active && !coverageHealthy)
    val connected = state == LinkState.Active && exitConfirmed && coverageHealthy
    val busy = state == LinkState.Connecting || state == LinkState.Disconnecting || verifying

    val title = when {
        connected -> if (usesVpn) "VPN active" else "Connected"
        state == LinkState.Disconnecting -> "Stopping…"
        verifying -> "Verifying exit…"
        state == LinkState.Connecting -> when (servicePhase) {
            "recovering" -> "Recovering…"
            "verifying" -> "Verifying exit…"
            "activating_vpn" -> "Activating VPN…"
            else -> "Connecting…"
        }
        heroFailed -> "Connection failed"
        state == LinkState.Active -> "Exit not verified"
        state == LinkState.Unavailable -> "Not available"
        connectBlocked -> "Paused"
        else -> "Not connected"
    }

    // Only phases the service actually reports appear on the path.
    val nodes = if (usesVpn) listOf(PathNode.Core, PathNode.Vpn, PathNode.Exit)
        else listOf(PathNode.Core, PathNode.Exit)
    val liveNode: PathNode? = when {
        state == LinkState.Connecting -> when (servicePhase) {
            "activating_vpn" -> if (usesVpn) PathNode.Vpn else PathNode.Exit
            "verifying" -> PathNode.Exit
            else -> PathNode.Core
        }
        verifying -> PathNode.Exit
        else -> null
    }
    // Remember how far the last attempt got, so a failure marks that step.
    var reached by rememberSaveable { mutableStateOf(PathNode.Core.name) }
    LaunchedEffect(liveNode) { if (liveNode != null) reached = liveNode.name }
    val brokenNode: PathNode? = when {
        !heroFailed -> null
        verificationFailed -> PathNode.Exit
        state == LinkState.Active -> PathNode.Vpn
        else -> PathNode.valueOf(reached)
    }
    val pathNote = when {
        connected -> "Exit verified over HTTPS"
        liveNode == PathNode.Core -> "Starting the ${mode.title} core"
        liveNode == PathNode.Vpn -> "Handing traffic to Android VPN"
        liveNode == PathNode.Exit -> "Checking the exit over HTTPS"
        brokenNode == PathNode.Core -> "Stopped while starting the core"
        brokenNode == PathNode.Vpn -> "The VPN step did not complete"
        brokenNode == PathNode.Exit -> "The exit could not be verified"
        state == LinkState.Disconnecting -> "Closing the connection"
        else -> "These steps light up as you connect"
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
    val code = countryCode.trim().uppercase(Locale.US)

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Column(Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    color = if (heroFailed) colors.error else colors.textPrimary,
                    fontSize = 30.sp,
                    lineHeight = 36.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.6).sp,
                    maxLines = 2,
                    modifier = Modifier.weight(1f).semantics {
                        heading()
                        liveRegion = LiveRegionMode.Polite
                    }
                )
                if (connected) {
                    Spacer(Modifier.width(12.dp))
                    Odometer(formatDuration(elapsedSeconds), colors.textSecondary, 17.sp)
                }
            }
            Row(
                Modifier
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(role = Role.Button, onClickLabel = "Choose protocol", onClick = onOpenProtocols)
                    .heightIn(min = DesignTokens.touchTarget),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    "${mode.title} · $effectiveMethod",
                    color = colors.accent,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                Icon(KIcons.ChevronRight, null, tint = colors.accent, modifier = Modifier.size(18.dp))
            }
        }

        // The exit flag, behind a pane of glass.
        val stageShape = RoundedCornerShape(28.dp)
        Box(Modifier.fillMaxWidth().height(188.dp).glassPane(stageShape)) {
            DotMatrixFlagStage(
                countryCode = countryCode,
                connected = connected,
                busy = busy,
                failed = heroFailed,
                accent = colors.accent,
                connectedColor = colors.connected,
                errorColor = colors.error,
                isLight = isLight,
                modifier = Modifier.matchParentSize().padding(8.dp)
            )
            // Diagonal reflection that sits on top of the dots.
            Box(
                Modifier.matchParentSize().background(
                    Brush.linearGradient(
                        0.0f to Color.White.copy(alpha = 0.10f),
                        0.34f to Color.White.copy(alpha = 0.02f),
                        0.35f to Color.Transparent,
                        1.0f to Color.Transparent
                    )
                )
            )
            if (connected && code.isNotBlank()) {
                Text(
                    listOf(cityName.substringBefore('(').trim(), countryLabel(code))
                        .filter { it.isNotBlank() }.distinct().joinToString(", "),
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .align(Alignment.BottomStart)
                        .padding(12.dp)
                        .clip(CircleShape)
                        .background(colors.canvas.copy(alpha = 0.72f))
                        .border(DesignTokens.hairline, colors.border, CircleShape)
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                )
            }
            if (connected && rttMs > 0L) {
                Box(Modifier.align(Alignment.TopEnd).padding(12.dp)) {
                    SignalPill(rttMs = rttMs, active = true, busy = false)
                }
            }
        }

        ConnectionPath(nodes = nodes, live = liveNode, broken = brokenNode, done = connected, note = pathNote)

        ConnectButton(
            state = state,
            failed = heroFailed,
            verifying = verifying,
            connectBlocked = connectBlocked,
            aetherQuickDirty = aetherQuickDirty,
            title = title,
            onClick = onPower
        )
    }
}

/** Translucent pane with a specular rim in Glass; a plain bordered card elsewhere. */
@Composable
private fun Modifier.glassPane(shape: RoundedCornerShape): Modifier {
    val colors = LocalNoirColors.current
    val base = clip(shape).background(colors.card)
    return if (LocalAppTheme.current == AppTheme.Glass) {
        base.background(DesignTokens.glassCardSheen)
            .glassInnerLip(shape)
            .border(DesignTokens.hairline, DesignTokens.glassRimBrush, shape)
    } else {
        base.border(DesignTokens.hairline, colors.border, shape)
    }
}

/**
 * Core → VPN → Exit. Finished steps are filled, the running step pulses with a
 * light travelling toward it, and a failed step is marked with a cross.
 */
@Composable
private fun ConnectionPath(
    nodes: List<PathNode>,
    live: PathNode?,
    broken: PathNode?,
    done: Boolean,
    note: String
) {
    val colors = LocalNoirColors.current
    val liveIndex = nodes.indexOf(live)
    val brokenIndex = nodes.indexOf(broken)
    fun finished(i: Int) = done || (liveIndex >= 0 && i < liveIndex) || (brokenIndex >= 0 && i < brokenIndex)

    val phase = if (live != null) {
        rememberInfiniteTransition(label = "path").animateFloat(
            0f, 1f, infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart), label = "path-phase"
        )
    } else null

    Column(
        Modifier.fillMaxWidth().glassPane(RoundedCornerShape(24.dp))
            .padding(horizontal = 16.dp, vertical = 14.dp)
            .clearAndSetSemantics {
                val at = (live ?: broken)?.label
                contentDescription = "Connection path: " + (if (at != null) "$at. " else "") + note
            },
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            nodes.forEachIndexed { i, node ->
                if (i > 0) {
                    val filled = finished(i)
                    val running = i == liveIndex
                    Canvas(Modifier.weight(1f).height(30.dp).padding(horizontal = 6.dp)) {
                        val y = size.height / 2f
                        val w = 3.dp.toPx()
                        drawLine(
                            if (filled) colors.connected else colors.border,
                            Offset(0f, y), Offset(size.width, y), w
                        )
                        if (running && phase != null) {
                            val head = size.width * phase.value
                            drawLine(
                                Brush.horizontalGradient(
                                    listOf(Color.Transparent, colors.accent),
                                    startX = head - size.width * 0.45f, endX = head
                                ),
                                Offset((head - size.width * 0.45f).coerceAtLeast(0f), y), Offset(head, y), w
                            )
                        }
                    }
                }
                val tone = when {
                    i == brokenIndex -> colors.error
                    finished(i) -> colors.connected
                    i == liveIndex -> colors.accent
                    else -> colors.textSecondary.copy(alpha = 0.45f)
                }
                Box(Modifier.size(30.dp), contentAlignment = Alignment.Center) {
                    Box(
                        Modifier.size(30.dp).clip(CircleShape).background(tone.copy(alpha = 0.16f))
                            .border(DesignTokens.hairline, tone, CircleShape)
                    )
                    when {
                        i == brokenIndex -> Icon(KIcons.Close, null, tint = tone, modifier = Modifier.size(15.dp))
                        finished(i) -> Icon(KIcons.Check, null, tint = tone, modifier = Modifier.size(15.dp))
                        i == liveIndex -> CircularProgressIndicator(Modifier.size(30.dp), color = tone, strokeWidth = 2.dp)
                        else -> Box(Modifier.size(7.dp).clip(CircleShape).background(tone))
                    }
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            nodes.forEachIndexed { i, node ->
                Text(
                    node.label,
                    color = if (i == liveIndex || i == brokenIndex || finished(i)) colors.textPrimary else colors.textSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
        Text(note, color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
    }
}

/**
 * The one action on the screen. Blue starts a connection, solid red cancels
 * one that is still being set up, clear glass disconnects a live one.
 */
@Composable
private fun ConnectButton(
    state: LinkState,
    failed: Boolean,
    verifying: Boolean,
    connectBlocked: Boolean,
    aetherQuickDirty: Boolean,
    title: String,
    onClick: () -> Unit
) {
    val colors = LocalNoirColors.current
    val cancels = state == LinkState.Connecting || verifying
    val disconnects = !cancels && state == LinkState.Active
    val stopping = state == LinkState.Disconnecting
    val enabled = cancels || disconnects ||
        (!stopping && state != LinkState.Unavailable && !connectBlocked)

    val label = when {
        cancels -> "Cancel connection"
        disconnects -> "Disconnect"
        stopping -> "Stopping…"
        failed -> "Retry"
        state == LinkState.Unavailable -> "Unavailable"
        connectBlocked -> "Wait…"
        aetherQuickDirty -> "Save & connect"
        else -> "Connect"
    }
    val fill by animateColorAsState(
        when {
            cancels -> Color(0xFFD02F35)
            disconnects || !enabled -> colors.surface
            else -> Color(0xFF0A6CD6)
        },
        tween(220), label = "connect-fill"
    )
    val content = when {
        !enabled -> colors.textSecondary
        disconnects -> colors.textPrimary
        else -> Color.White
    }
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier
            .fillMaxWidth()
            .height(64.dp)
            .pressSpring(interaction, 0.975f)
            .clip(CircleShape)
            .background(fill)
            .background(Brush.verticalGradient(0f to Color.White.copy(alpha = 0.18f), 0.55f to Color.Transparent))
            .glassInnerLip(CircleShape)
            .border(DesignTokens.hairline, DesignTokens.glassRimBrush, CircleShape)
            .clickable(
                interactionSource = interaction, indication = null,
                enabled = enabled, role = Role.Button, onClick = onClick
            )
            .semantics(mergeDescendants = true) { stateDescription = title },
        horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (stopping) {
            CircularProgressIndicator(Modifier.size(20.dp), color = content, strokeWidth = 2.dp)
        } else {
            Icon(if (cancels) KIcons.Close else KIcons.Power, null, tint = content, modifier = Modifier.size(22.dp))
        }
        Text(label, color = content, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

@Composable
private fun SignalPill(rttMs: Long, active: Boolean, busy: Boolean) {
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

    // The wave advances only while the app is visible, at 30 fps rather than
    // the display rate, and stays still when the system removes animations.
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
    // Share of the remaining colour change applied per drawn frame.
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

/** Smooth rolling digit odometer timer (e.g. "00:01:41"). */
@Composable
private fun Odometer(text: String, color: Color, fontSize: androidx.compose.ui.unit.TextUnit = 19.sp) {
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
