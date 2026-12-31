package com.nishef.ktest

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.Motion
import com.nishef.ktest.ui.theme.glassSurface
import java.util.Locale
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.min
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

private const val FLAG_DOTS = 17

private enum class PathNode(val label: String) { Core("Start"), Vpn("VPN"), Exit("Check") }

internal data class ConnectLook(
    val title: String,
    val failed: Boolean,
    val verificationFailed: Boolean,
    val verifying: Boolean,
    val connected: Boolean
)

internal fun connectLook(
    state: LinkState, coverage: String, vpnActive: Boolean, exitConfirmed: Boolean, exitBusy: Boolean,
    exitError: String, failed: Boolean, servicePhase: String
): ConnectLook {
    val usesVpn = coverage != "proxy"
    val coverageHealthy = !usesVpn || vpnActive
    val active = state == LinkState.Active
    val verifying = active && !exitConfirmed && exitBusy
    val verificationFailed = active && !exitConfirmed && !exitBusy && exitError.isNotBlank()
    val broken = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) ||
        (active && !coverageHealthy)
    val connected = active && exitConfirmed && coverageHealthy
    val title = when {
        connected -> if (usesVpn) "VPN active" else "Connected"
        state == LinkState.Disconnecting -> "Stopping…"
        verifying -> "Checking…"
        state == LinkState.Connecting -> when (servicePhase) {
            "recovering" -> "Recovering…"
            "verifying" -> "Checking…"
            "activating_vpn" -> "Activating VPN…"
            else -> "Connecting…"
        }
        broken -> "Connection failed"
        active -> "Not confirmed"
        state == LinkState.Unavailable -> "Not available"
        else -> "Not connected"
    }
    return ConnectLook(title, broken, verificationFailed, verifying, connected)
}

@Composable
internal fun ConnectHero(
    mode: ConnectionMode,
    state: LinkState,
    look: ConnectLook,
    countryCode: String,
    cityName: String,
    rttMs: Long,
    coverage: String,
    servicePhase: String,
    connectedAt: Long,
    exitIp: String,
    connectBlocked: Boolean,
    minHeight: Dp,
    onPower: () -> Unit,
    controls: @Composable () -> Unit
) {
    val colors = LocalNoirColors.current
    val usesVpn = coverage != "proxy"
    val title = look.title
    val verifying = look.verifying
    val verificationFailed = look.verificationFailed
    val heroFailed = look.failed
    val connected = look.connected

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
    var reached by rememberSaveable { mutableStateOf(PathNode.Core.name) }
    LaunchedEffect(liveNode) { if (liveNode != null) reached = liveNode.name }
    val brokenNode: PathNode? = when {
        !heroFailed -> null
        verificationFailed -> PathNode.Exit
        state == LinkState.Active -> PathNode.Vpn
        else -> PathNode.valueOf(reached)
    }
    val pathNote = when {
        connected -> ""
        liveNode == PathNode.Core -> "Starting ${mode.title}"
        liveNode == PathNode.Vpn -> "Turning on the Android VPN"
        liveNode == PathNode.Exit -> "Loading a test page through it"
        brokenNode == PathNode.Core -> "It could not start"
        brokenNode == PathNode.Vpn -> "The Android VPN did not turn on"
        brokenNode == PathNode.Exit -> "No test page loaded through it"
        state == LinkState.Disconnecting -> "Closing the connection"
        state == LinkState.Idle -> "Traffic uses your normal network"
        else -> ""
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

    val code = countryCode.trim().uppercase(Locale.US)
    val step = nodes.indexOf(liveNode)
    val traffic by ProxyService.traffic.collectAsStateWithLifecycle()
    val subtitle = when {
        connected -> listOfNotNull(formatDuration(elapsedSeconds), "$rttMs ms".takeIf { rttMs > 0L },
            "↓ ${formatBytes(traffic.down)}", "↑ ${formatBytes(traffic.up)}").joinToString("   ")
        step >= 0 -> "Step ${step + 1} of ${nodes.size} · $pathNote"
        else -> pathNote
    }
    val place = listOf(cityName.substringBefore('(').trim(), if (code.isNotBlank()) countryLabel(code) else "")
        .filter { it.isNotBlank() }.distinct().joinToString(", ")
    val orb = if (minHeight >= 520.dp) 212.dp else 168.dp

    Column(Modifier.fillMaxWidth().heightIn(min = minHeight), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.weight(1f))
        Text(
            title,
            color = if (heroFailed) colors.error else colors.textPrimary,
            fontSize = 30.sp, lineHeight = 36.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.6).sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp).semantics {
                heading()
                liveRegion = LiveRegionMode.Polite
            }
        )
        Text(subtitle, color = colors.textSecondary, fontSize = 15.sp, lineHeight = 20.sp, minLines = 1,
            textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(top = 4.dp))
        Spacer(Modifier.height(24.dp))
        ConnectOrb(state, look, connectBlocked, nodes.size, step, nodes.indexOf(brokenNode), code, orb, onPower)
        Column(Modifier.fillMaxWidth().padding(top = 12.dp).heightIn(min = 44.dp),
            horizontalAlignment = Alignment.CenterHorizontally) {
            if (connected && place.isNotBlank()) {
                Text(place, color = colors.textPrimary, fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center, maxLines = 2,
                    overflow = TextOverflow.Ellipsis)
                if (exitIp.isNotBlank()) Text(exitIp, color = colors.textSecondary, fontSize = 13.sp,
                    fontFamily = K.mono, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 2.dp))
            }
        }
        Spacer(Modifier.weight(0.35f))
        Spacer(Modifier.height(12.dp))
        controls()
    }
}

@Composable
private fun ConnectOrb(
    state: LinkState,
    look: ConnectLook,
    connectBlocked: Boolean,
    steps: Int,
    live: Int,
    broken: Int,
    countryCode: String,
    diameter: Dp,
    onClick: () -> Unit
) {
    val colors = LocalNoirColors.current
    val cancels = state == LinkState.Connecting || look.verifying
    val disconnects = !cancels && state == LinkState.Active
    val stopping = state == LinkState.Disconnecting
    val enabled = cancels || disconnects ||
        (!stopping && state != LinkState.Unavailable && !connectBlocked)
    val label = when {
        cancels -> "Cancel"
        disconnects -> "Disconnect"
        stopping -> "Stopping"
        look.failed && enabled -> "Retry"
        state == LinkState.Unavailable -> "Unavailable"
        else -> "Connect"
    }
    val primary = enabled && !cancels && !disconnects
    val fill by animateColorAsState(if (primary) colors.accentGlass else colors.clearGlass, Motion.smooth(), label = "connect-fill")
    val content = when {
        !enabled -> colors.textSecondary
        primary -> colors.onAccent
        else -> colors.textPrimary
    }
    val labelSize = with(LocalDensity.current) {
        val wanted = if (look.connected) 15.sp else 19.sp
        val largest = diameter * if (look.connected) 0.09f else 0.14f
        if (wanted.toDp() > largest) largest.toSp() else wanted
    }
    val interaction = remember { MutableInteractionSource() }
    Box(Modifier.size(diameter + 32.dp).pressSpring(interaction, 0.95f), contentAlignment = Alignment.Center) {
        StepRing(steps, live, broken, look.connected, Modifier.fillMaxSize())
        Box(
            Modifier.size(diameter).glassSurface(fill, CircleShape).clip(CircleShape)
                .clickable(
                    interactionSource = interaction, indication = null,
                    enabled = enabled, role = Role.Button, onClick = onClick
                )
                .semantics(mergeDescendants = true) { stateDescription = look.title },
            contentAlignment = Alignment.Center
        ) {
            androidx.compose.animation.AnimatedVisibility(
                look.connected,
                enter = fadeIn(Motion.smooth()) + scaleIn(Motion.bouncy(0.5f), initialScale = 0.8f),
                exit = fadeOut(Motion.smooth(0.2f))
            ) {
                FlagDisc(countryCode, Modifier.fillMaxSize())
            }
            Column(
                if (look.connected) Modifier.size(diameter * 0.6f).clip(CircleShape).background(colors.canvas)
                else Modifier,
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterVertically)
            ) {
                Icon(if (cancels) KIcons.Close else KIcons.Power, null, tint = content,
                    modifier = Modifier.size(if (look.connected) 34.dp else 52.dp))
                Text(label, color = content, fontSize = labelSize,
                    fontWeight = FontWeight.SemiBold, maxLines = 1)
            }
        }
    }
}

@Composable
private fun StepRing(steps: Int, live: Int, broken: Int, done: Boolean, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val phase = if (live >= 0) {
        rememberInfiniteTransition(label = "ring").animateFloat(
            0f, 1f, infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart), label = "ring-phase"
        )
    } else null
    Canvas(modifier) {
        val width = 6.dp.toPx()
        val gap = 12f
        val sweep = 360f / steps - gap
        val corner = Offset(width / 2f, width / 2f)
        val area = Size(size.width - width, size.height - width)
        val stroke = Stroke(width, cap = StrokeCap.Round)
        repeat(steps) { i ->
            val start = -90f + gap / 2f + i * 360f / steps
            val color = when {
                i == broken -> colors.error
                done || i < live || i < broken -> colors.connected
                else -> colors.textSecondary.copy(alpha = 0.22f)
            }
            drawArc(color, start, sweep, false, corner, area, style = stroke)
            if (i == live && phase != null) {
                val from = (phase.value * 1.35f - 0.35f).coerceAtLeast(0f)
                val to = (phase.value * 1.35f).coerceAtMost(1f)
                drawArc(colors.accent, start + from * sweep, (to - from) * sweep, false, corner, area, style = stroke)
            }
        }
    }
}

@Composable
private fun FlagDisc(countryCode: String, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val flag = remember(countryCode) { buildFlagMatrix(countryCode, FLAG_DOTS, FLAG_DOTS) }
    val light = colors.canvas.luminance() > 0.5f
    Canvas(modifier) {
        val pitch = size.minDimension / FLAG_DOTS
        for (row in 0 until FLAG_DOTS) {
            for (column in 0 until FLAG_DOTS) {
                val at = Offset((column + 0.5f) * pitch, (row + 0.5f) * pitch)
                if (hypot(at.x - center.x, at.y - center.y) > size.minDimension / 2f - pitch * 0.75f) continue
                val color = flag?.get(row * FLAG_DOTS + column)
                    ?: colors.connected.copy(alpha = if ((row + column) % 2 == 0) 1f else 0.6f)
                val visible = when {
                    light && color.alpha == 1f && color.luminance() > 0.8f -> Color(0xFFCFCFD8)
                    !light && color.luminance() < 0.05f -> lerp(color, Color.White, 0.35f)
                    else -> color
                }
                drawCircle(visible, pitch * 0.34f, at)
            }
        }
    }
}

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
