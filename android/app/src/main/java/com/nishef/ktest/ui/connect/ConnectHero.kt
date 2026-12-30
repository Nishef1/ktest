package com.nishef.ktest

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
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
import com.nishef.ktest.ui.theme.Motion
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.glassSurface
import java.util.Locale
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.min

private const val FLAG_COLS = 24
private const val FLAG_ROWS = 13

private enum class PathNode(val label: String) { Core("Start"), Vpn("VPN"), Exit("Check") }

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
    onPower: () -> Unit,
    onOpenProtocols: () -> Unit
) {
    val colors = LocalNoirColors.current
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
        verifying -> "Checking…"
        state == LinkState.Connecting -> when (servicePhase) {
            "recovering" -> "Recovering…"
            "verifying" -> "Checking…"
            "activating_vpn" -> "Activating VPN…"
            else -> "Connecting…"
        }
        heroFailed -> "Connection failed"
        state == LinkState.Active -> "Not confirmed"
        state == LinkState.Unavailable -> "Not available"
        else -> "Not connected"
    }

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
        connected -> "Confirmed: a test page loaded through it"
        liveNode == PathNode.Core -> "Starting ${mode.title}"
        liveNode == PathNode.Vpn -> "Turning on the Android VPN"
        liveNode == PathNode.Exit -> "Loading a test page through it"
        brokenNode == PathNode.Core -> "It could not start"
        brokenNode == PathNode.Vpn -> "The Android VPN did not turn on"
        brokenNode == PathNode.Exit -> "No test page loaded through it"
        state == LinkState.Disconnecting -> "Closing the connection"
        else -> "Each step turns green as it works"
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

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                    Text(formatDuration(elapsedSeconds), color = colors.textSecondary, fontSize = 17.sp, fontFamily = K.mono)
                }
            }
            Row(
                Modifier
                    .padding(top = 4.dp)
                    .heightIn(min = 44.dp)
                    .glassCard(CircleShape)
                    .clickable(role = Role.Button, onClickLabel = "Choose protocol", onClick = onOpenProtocols)
                    .padding(start = 16.dp, end = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    protocolTitle(mode, effectiveMethod),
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

        Column(Modifier.fillMaxWidth().glassCard().padding(vertical = 12.dp)) {
        AnimatedVisibility(
            connected,
            enter = expandVertically(Motion.bouncy(0.5f), expandFrom = Alignment.Top) + fadeIn(Motion.smooth()),
            exit = shrinkVertically(Motion.smooth(), shrinkTowards = Alignment.Top) + fadeOut(Motion.smooth(0.2f))
        ) {
            Column(Modifier.fillMaxWidth()) {
                FlagStage(countryCode, Modifier.fillMaxWidth().height(136.dp).padding(horizontal = 10.dp).padding(top = 12.dp))
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        listOf(cityName.substringBefore('(').trim(), if (code.isNotBlank()) countryLabel(code) else "")
                            .filter { it.isNotBlank() }.distinct().joinToString(", "),
                        color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold,
                        maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                    )
                    if (rttMs > 0L) Text("$rttMs ms", color = colors.textSecondary, fontSize = 15.sp,
                        fontWeight = FontWeight.Medium)
                }
            }
        }

        ConnectionPath(nodes = nodes, live = liveNode, broken = brokenNode, done = connected, note = pathNote)
        }

        ConnectButton(
            state = state,
            failed = heroFailed,
            verifying = verifying,
            connectBlocked = connectBlocked,
            title = title,
            onClick = onPower
        )
    }
}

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
        Modifier.fillMaxWidth()
            .padding(horizontal = 16.dp)
            .clearAndSetSemantics {
                val at = (live ?: broken)?.label
                contentDescription = "Connection path: " + (if (at != null) "$at. " else "") + note
            },
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            nodes.forEachIndexed { i, node ->
                if (i > 0) {
                    val filled = finished(i)
                    val running = i == liveIndex
                    Canvas(Modifier.weight(1f).height(24.dp).padding(horizontal = 6.dp)) {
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
                Box(Modifier.size(24.dp), contentAlignment = Alignment.Center) {
                    Box(
                        Modifier.size(24.dp).clip(CircleShape).background(tone.copy(alpha = 0.16f))
                    )
                    when {
                        i == brokenIndex -> Icon(KIcons.Close, null, tint = tone, modifier = Modifier.size(15.dp))
                        finished(i) -> Icon(KIcons.Check, null, tint = tone, modifier = Modifier.size(15.dp))
                        i == liveIndex -> CircularProgressIndicator(Modifier.size(24.dp), color = tone, strokeWidth = 2.dp)
                        else -> Box(Modifier.size(7.dp).clip(CircleShape).background(tone))
                    }
                }
            }
        }
        Row(Modifier.fillMaxWidth()) {
            nodes.forEachIndexed { i, node ->
                Text(
                    node.label,
                    color = if (i == liveIndex || i == brokenIndex || finished(i)) colors.textPrimary else colors.textSecondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = when (i) {
                        0 -> TextAlign.Start
                        nodes.lastIndex -> TextAlign.End
                        else -> TextAlign.Center
                    },
                    modifier = Modifier.weight(1f)
                )
            }
        }
        Text(note, color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
    }
}

@Composable
private fun ConnectButton(
    state: LinkState,
    failed: Boolean,
    verifying: Boolean,
    connectBlocked: Boolean,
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
        else -> "Connect"
    }
    val fill by animateColorAsState(
        when {
            cancels -> colors.error.copy(alpha = 0.72f)
            disconnects || !enabled -> colors.clearGlass
            else -> colors.accentGlass
        },
        Motion.smooth(), label = "connect-fill"
    )
    val content = when {
        !enabled -> colors.textSecondary
        disconnects -> colors.error
        else -> colors.onAccent
    }
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier
            .fillMaxWidth()
            .height(58.dp)
            .pressSpring(interaction, 0.975f)
            .glassSurface(fill, CircleShape)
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
private fun FlagStage(countryCode: String, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val code = countryCode.trim().uppercase(Locale.US)
    val flag = remember(code) { buildFlagMatrix(code, FLAG_COLS, FLAG_ROWS) }
    val paleDot = if (colors.canvas.luminance() > 0.5f) Color(0xFFCFCFD8) else null
    Canvas(modifier) {
        val pitch = min(size.width / FLAG_COLS, size.height / FLAG_ROWS)
        if (pitch <= 0f) return@Canvas
        val startX = (size.width - pitch * FLAG_COLS) / 2f + pitch / 2f
        val startY = (size.height - pitch * FLAG_ROWS) / 2f + pitch / 2f
        for (row in 0 until FLAG_ROWS) {
            for (column in 0 until FLAG_COLS) {
                val color = flag?.get(row * FLAG_COLS + column)
                    ?: colors.connected.copy(alpha = if ((row + column) % 2 == 0) 1f else 0.6f)
                drawCircle(if (paleDot != null && color.alpha == 1f && color.luminance() > 0.8f) paleDot else color, pitch * 0.34f, Offset(startX + column * pitch, startY + row * pitch))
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
