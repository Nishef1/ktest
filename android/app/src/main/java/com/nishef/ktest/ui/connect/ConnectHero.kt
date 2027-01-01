package com.nishef.ktest

import android.graphics.BlurMaskFilter
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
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
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asAndroidPath
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.Motion
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

internal data class ConnectLook(
    val title: String,
    val failed: Boolean,
    val verificationFailed: Boolean,
    val verifying: Boolean,
    val connected: Boolean
)

internal fun connectLook(
    state: LinkState, coverage: String, vpnActive: Boolean, exitConfirmed: Boolean, exitBusy: Boolean,
    exitError: String, failed: Boolean, servicePhase: String, silent: Boolean = false
): ConnectLook {
    val usesVpn = coverage != "proxy"
    val coverageHealthy = !usesVpn || vpnActive
    val active = state == LinkState.Active
    val verifying = active && !exitConfirmed && exitBusy
    val verificationFailed = active && !exitConfirmed && !exitBusy && exitError.isNotBlank()
    val broken = verificationFailed || (failed && state in setOf(LinkState.Idle, LinkState.Unavailable)) ||
        (active && (!coverageHealthy || silent))
    val connected = active && exitConfirmed && coverageHealthy && !silent
    val title = when {
        connected -> if (usesVpn) "VPN active" else "Connected"
        state == LinkState.Disconnecting -> "Stopping…"
        active && silent -> "Not responding"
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

internal data class ConnectSteps(val names: List<String>, val current: Int)

private const val PREPARING = "Preparing connection"

internal fun startupText(detail: String): String = detail.trim().takeIf { it.isNotEmpty() && it != PREPARING && it != "Stopped" }.orEmpty()

internal fun connectSteps(state: LinkState, look: ConnectLook, usesVpn: Boolean, servicePhase: String, detail: String): ConnectSteps? {
    if (state != LinkState.Connecting && !look.verifying) return null
    val names = if (usesVpn) listOf("Prepare", "Connect", "VPN", "Check") else listOf("Prepare", "Connect", "Check")
    val current = when {
        look.verifying || servicePhase == "verifying" -> names.lastIndex
        servicePhase == "activating_vpn" && usesVpn -> 2
        startupText(detail).isNotEmpty() || servicePhase == "recovering" -> 1
        else -> 0
    }
    return ConnectSteps(names, current)
}

private const val MARK_WIDTH = 100f
private const val MARK_HEIGHT = 118f

private val markCorners = listOf(
    0f to 15f, 15f to 0f, 29f to 0f, 29f to 44f, 69f to 0f, 100f to 0f, 50f to 56f,
    100f to 118f, 68f to 118f, 29f to 70f, 29f to 118f, 0f to 118f
)

private fun markPath(size: Size): Path = Path().apply {
    markCorners.forEachIndexed { index, (x, y) ->
        val px = x / MARK_WIDTH * size.width
        val py = y / MARK_HEIGHT * size.height
        if (index == 0) moveTo(px, py) else lineTo(px, py)
    }
    close()
}

@Composable
internal fun AppMark(size: Dp = 38.dp) {
    val dark = LocalNoirColors.current.canvas == Color.Black
    val ink = Color(0xFF101114)
    Box(Modifier.size(size).clip(RoundedCornerShape(size * 0.3f)).background(if (dark) Color.White else ink),
        contentAlignment = Alignment.Center) {
        Canvas(Modifier.height(size * 0.52f).aspectRatio(MARK_WIDTH / MARK_HEIGHT)) {
            drawPath(markPath(this.size), if (dark) ink else Color.White)
        }
    }
}

@Composable
internal fun ConnectHero(
    style: HomeLook,
    country: String,
    mode: String,
    state: LinkState,
    look: ConnectLook,
    usesVpn: Boolean,
    servicePhase: String,
    startupDetail: String,
    connectedAt: Long,
    connectBlocked: Boolean,
    markHeight: Dp,
    onPower: () -> Unit
) {
    val colors = LocalNoirColors.current
    val cancels = state == LinkState.Connecting
    val action = when {
        cancels -> "Cancel"
        state == LinkState.Active -> "Disconnect"
        look.failed && style == HomeLook.Flag -> "Try again"
        else -> "Connect"
    }
    val note = when {
        look.connected -> ""
        look.verificationFailed -> "No test page loaded through it"
        state == LinkState.Active && look.failed -> "The Android VPN did not turn on"
        look.verifying -> "Loading a test page through it"
        state == LinkState.Connecting -> when (servicePhase) {
            "activating_vpn" -> "Turning on the Android VPN"
            "verifying" -> "Loading a test page through it"
            "recovering" -> "The connection dropped. Starting $mode again"
            else -> startupText(startupDetail).ifEmpty { "Starting $mode" }
        }
        state == LinkState.Disconnecting -> "Closing the connection"
        style == HomeLook.Flag -> ""
        look.failed -> "Tap to try again"
        state == LinkState.Idle -> if (usesVpn) "Tap to connect" else "Tap to start the local proxy"
        else -> ""
    }
    var seconds by remember(connectedAt) { mutableLongStateOf(0L) }
    if (look.connected && connectedAt > 0L) {
        WhileVisible {
            while (isActive) {
                seconds = ((android.os.SystemClock.elapsedRealtime() - connectedAt) / 1000L).coerceAtLeast(0L)
                delay(1000L)
            }
        }
    }
    val enabled = state != LinkState.Disconnecting && state != LinkState.Unavailable &&
        (!connectBlocked || state == LinkState.Active || cancels)
    val interaction = remember { MutableInteractionSource() }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        val busy = state == LinkState.Connecting || state == LinkState.Disconnecting || look.verifying
        val flag: @Composable (Modifier) -> Unit = { modifier ->
            DotFlag(country, look.connected, busy, look.failed, colors.accent, colors.connected, colors.error,
                colors.canvas != Color.Black, modifier)
        }
        if (style == HomeLook.Flag) flag(Modifier.fillMaxWidth().height(markHeight))
        else Box(contentAlignment = Alignment.Center) {
            if (style == HomeLook.MarkOverFlag) flag(Modifier.fillMaxWidth().height(markHeight).graphicsLayer { alpha = 0.6f })
            Box(
                Modifier.height(if (style == HomeLook.MarkOverFlag) markHeight * 0.72f else markHeight).aspectRatio(MARK_WIDTH / MARK_HEIGHT).pressSpring(interaction, 0.94f)
                    .clickable(interactionSource = interaction, indication = null, enabled = enabled, role = Role.Button,
                        onClickLabel = action, onClick = onPower)
                    .semantics {
                        contentDescription = action
                        stateDescription = look.title
                    }
            ) { GlassMark(look, state, Modifier.fillMaxSize()) }
        }
        Spacer(Modifier.height(if (style == HomeLook.Flag) 14.dp else 24.dp))
        if (look.connected) {
            Text(formatDuration(seconds), color = colors.textPrimary, fontSize = 18.sp, lineHeight = 24.sp,
                fontWeight = FontWeight.Medium, letterSpacing = 2.sp)
        } else {
            Text(look.title, color = if (look.failed) colors.error else colors.textPrimary, fontSize = 18.sp,
                lineHeight = 24.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            if (note.isNotBlank()) Text(note, color = colors.textSecondary, fontSize = 14.sp, lineHeight = 19.sp,
                textAlign = TextAlign.Center, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(horizontal = 24.dp))
            connectSteps(state, look, usesVpn, servicePhase, startupDetail)?.let { StepTrack(it) }
        }
        if (style == HomeLook.Flag) {
            Spacer(Modifier.height(16.dp))
            val wide = Modifier.widthIn(max = 420.dp)
            if (state == LinkState.Active || cancels) SecondaryButton(action, onPower, wide, enabled = enabled)
            else PrimaryButton(action, onPower, wide, enabled = enabled)
        }
    }
}

@Composable
private fun StepTrack(steps: ConnectSteps) {
    val colors = LocalNoirColors.current
    val beat by rememberInfiniteTransition(label = "steps").animateFloat(0.35f, 1f,
        infiniteRepeatable(tween(700, easing = LinearEasing), RepeatMode.Reverse), label = "step-beat")
    Row(
        Modifier.fillMaxWidth().padding(top = 14.dp, start = 28.dp, end = 28.dp)
            .clearAndSetSemantics { contentDescription = "Step ${steps.current + 1} of ${steps.names.size}: ${steps.names[steps.current]}" },
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        steps.names.forEachIndexed { index, name ->
            val tone by animateColorAsState(when {
                index < steps.current -> colors.connected
                index == steps.current -> colors.accent
                else -> colors.textSecondary.copy(alpha = 0.3f)
            }, Motion.smooth(0.4f), label = "step-tone")
            Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                Box(Modifier.fillMaxWidth().height(4.dp).graphicsLayer { alpha = if (index == steps.current) beat else 1f }
                    .background(tone, CircleShape))
                Spacer(Modifier.height(6.dp))
                Text(name, color = if (index == steps.current) colors.textPrimary else colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp,
                    fontWeight = if (index == steps.current) FontWeight.SemiBold else FontWeight.Normal, maxLines = 1)
            }
        }
    }
}

@Composable
private fun GlassMark(look: ConnectLook, state: LinkState, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val working = state == LinkState.Connecting || state == LinkState.Disconnecting || look.verifying
    val lit by animateFloatAsState(if (look.connected) 1f else if (working) 0.55f else 0f, Motion.smooth(0.7f), label = "mark-lit")
    val warm by animateColorAsState(if (look.failed) Color(0xFFFF6A61) else Color(0xFFD06A92), Motion.smooth(0.5f), label = "mark-warm")
    val cool by animateColorAsState(if (look.failed) Color(0xFFE0574F) else Color(0xFFB767C4), Motion.smooth(0.5f), label = "mark-cool")
    val tinted by animateFloatAsState(if (look.failed) 0.7f else 0f, Motion.smooth(0.5f), label = "mark-failed")
    val pulse = if (working) {
        rememberInfiniteTransition(label = "mark").animateFloat(0f, 1f,
            infiniteRepeatable(tween(1300, easing = LinearEasing), RepeatMode.Restart), label = "mark-sweep")
    } else null
    val glow = remember { android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG) }
    val dark = colors.canvas == Color.Black
    Canvas(modifier) {
        val path = markPath(size)
        val strength = maxOf(lit, tinted)
        if (strength > 0.01f) drawIntoCanvas { canvas ->
            for ((radius, alpha) in listOf(30.dp to 0.5f, 12.dp to 0.75f)) {
                glow.maskFilter = BlurMaskFilter(radius.toPx(), BlurMaskFilter.Blur.NORMAL)
                glow.color = cool.copy(alpha = alpha * strength).toArgb()
                canvas.nativeCanvas.drawPath(path.asAndroidPath(), glow)
            }
        }
        drawPath(path, if (dark) Color(0xFF202126) else Color(0xFFD5D7DF))
        drawPath(path, Brush.linearGradient(
            listOf(Color.White.copy(alpha = 0.26f), Color.White.copy(alpha = 0.05f), Color.White.copy(alpha = 0.12f)),
            Offset.Zero, Offset(size.width, size.height)
        ))
        if (strength > 0.01f) drawPath(path, Brush.linearGradient(
            0f to Color(0xFFDFD0EC), 0.5f to cool, 1f to warm,
            start = Offset(size.width * 0.15f, 0f), end = Offset(size.width * 0.75f, size.height)
        ), alpha = strength)
        clipPath(path) {
            drawPath(path, Brush.linearGradient(
                0f to Color.White.copy(alpha = 0.55f), 0.45f to Color.White.copy(alpha = 0.06f),
                0.7f to Color.Black.copy(alpha = 0.10f), 1f to Color.White.copy(alpha = 0.30f),
                start = Offset.Zero, end = Offset(size.width, size.height)
            ), style = Stroke(11.dp.toPx()))
            if (pulse != null) {
                val center = size.height * (1.3f - 1.6f * pulse.value)
                drawRect(Brush.verticalGradient(
                    listOf(Color.Transparent, Color.White.copy(alpha = 0.55f), Color.Transparent),
                    center - size.height * 0.2f, center + size.height * 0.2f
                ))
            }
        }
        drawPath(path, Color.White.copy(alpha = if (dark) 0.5f + 0.35f * strength else 0.95f), style = Stroke(1.3.dp.toPx()))
    }
}

@Composable
internal fun ServerCard(title: String, subtitle: String, pingMs: Long, locked: Boolean, onChange: () -> Unit) {
    val colors = LocalNoirColors.current
    Column {
        Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Server", color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f))
            Text("Change server", color = colors.accent, fontSize = 15.sp, fontWeight = FontWeight.Medium,
                modifier = Modifier.clip(CircleShape).clickable(role = Role.Button, onClick = onChange)
                    .padding(horizontal = 4.dp, vertical = 10.dp))
        }
        val interaction = remember { MutableInteractionSource() }
        Row(
            Modifier.pressSpring(interaction).fillMaxWidth().heightIn(min = 64.dp).glassCard()
                .clickable(interactionSource = interaction, indication = null, role = Role.Button,
                    onClickLabel = if (locked) "See the servers" else "Change server", onClick = onChange)
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            AppMark(40.dp)
            Spacer(Modifier.width(13.dp))
            Column(Modifier.weight(1f)) {
                Text(title, color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(subtitle, color = colors.textSecondary, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (pingMs != 0L) {
                val tone = pingTone(pingMs, colors)
                Spacer(Modifier.width(8.dp))
                Text(if (pingMs > 0L) "$pingMs ms" else "Timeout", color = tone, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1,
                    modifier = Modifier.clip(RoundedCornerShape(10.dp)).background(tone.copy(alpha = 0.17f))
                        .padding(horizontal = 10.dp, vertical = 5.dp))
            }
            Spacer(Modifier.width(8.dp))
            Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(22.dp))
        }
    }
}

@Composable
internal fun TrafficCards(traffic: TrafficSample) {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        val colors = LocalNoirColors.current
        TrafficCard("Download", KIcons.ArrowDown, colors.accent, traffic.down, traffic.downRate, Modifier.weight(1f))
        TrafficCard("Upload", KIcons.ArrowUp, colors.connected, traffic.up, traffic.upRate, Modifier.weight(1f))
    }
}

@Composable
private fun TrafficCard(label: String, icon: ImageVector, color: Color, total: Long, rate: Long, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val amount = formatBytes(total)
    Column(modifier.glassCard().padding(horizontal = 14.dp, vertical = 12.dp).semantics(mergeDescendants = true) {}) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(26.dp).background(color, CircleShape), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = Color.White, modifier = Modifier.size(16.dp))
            }
            Spacer(Modifier.width(8.dp))
            Text(label, color = colors.textSecondary, fontSize = 15.sp, fontWeight = FontWeight.Medium, maxLines = 1)
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.Bottom) {
            Text(amount.substringBefore(' '), color = colors.textPrimary, fontSize = 28.sp, lineHeight = 32.sp,
                fontWeight = FontWeight.SemiBold, letterSpacing = (-1).sp, maxLines = 1)
            Spacer(Modifier.width(6.dp))
            Text(amount.substringAfter(' '), color = colors.textSecondary, fontSize = 15.sp, lineHeight = 24.sp)
        }
        Text("${formatBytes(rate)}/s", color = color, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}
