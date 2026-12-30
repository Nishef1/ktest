package com.nishef.ktest

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalNoirColors

internal object K {
    val bg: Color @Composable get() = LocalNoirColors.current.canvas
    val surface: Color @Composable get() = LocalNoirColors.current.card
    val surfaceHigh: Color @Composable get() = LocalNoirColors.current.surface
    val stroke: Color @Composable get() = LocalNoirColors.current.border
    val strokeStrong: Color @Composable get() = LocalNoirColors.current.border
    val text: Color @Composable get() = LocalNoirColors.current.textPrimary
    val muted: Color @Composable get() = LocalNoirColors.current.textSecondary
    val faint: Color @Composable get() = LocalNoirColors.current.textSecondary.copy(alpha = 0.85f)
    val mint: Color @Composable get() = LocalNoirColors.current.connected
    val cyan: Color @Composable get() = LocalNoirColors.current.accent
    val amber: Color @Composable get() = LocalNoirColors.current.probing
    val red: Color @Composable get() = LocalNoirColors.current.error
    val mono = DesignTokens.monoFontFamily
}

@Composable
internal fun Modifier.pressSpring(
    interactionSource: MutableInteractionSource,
    pressedScale: Float = 0.97f
): Modifier {
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = spring(dampingRatio = 0.8f, stiffness = 600f),
        label = "press"
    )
    return graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

@Composable
internal fun Panel(
    modifier: Modifier = Modifier,
    padding: Dp = DesignTokens.space16,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = LocalNoirColors.current
    val shape = RoundedCornerShape(DesignTokens.radius16)
    Column(
        modifier.fillMaxWidth().clip(shape).background(colors.card)
            .border(DesignTokens.hairline, colors.cardBorder, shape)
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(DesignTokens.space12),
        content = content
    )
}

@Composable
internal fun SectionLabel(text: String, color: Color = Color.Unspecified) {
    val colors = LocalNoirColors.current
    Text(text, color = if (color == Color.Unspecified) colors.textSecondary else color,
        fontSize = DesignTokens.textBodySmall,
        fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics { heading() })
}

@Composable
internal fun ScreenTitle(title: String, subtitle: String) {
    val colors = LocalNoirColors.current
    Column(verticalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
        Text(title, color = colors.textPrimary, fontSize = DesignTokens.textTitle,
            fontWeight = FontWeight.SemiBold, letterSpacing = DesignTokens.trackingTitle,
            modifier = Modifier.semantics { heading() })
        Text(subtitle, color = colors.textSecondary, fontSize = DesignTokens.textBodySmall,
            lineHeight = DesignTokens.lineMedium)
    }
}

@Composable
internal fun IconTile(icon: ImageVector, tint: Color = Color.Unspecified, size: Dp = DesignTokens.iconTileSize) {
    val colors = LocalNoirColors.current
    val resolvedTint = if (tint == Color.Unspecified) colors.accent else tint
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.32f))
            .background(resolvedTint.copy(alpha = .12f)),
        contentAlignment = Alignment.Center
    ) { Icon(icon, null, tint = resolvedTint, modifier = Modifier.size(size * 0.52f)) }
}

@Composable
internal fun StatusPill(text: String, color: Color, modifier: Modifier = Modifier) {
    Row(
        modifier.clip(CircleShape).background(color.copy(alpha = .12f))
            .padding(horizontal = DesignTokens.space12, vertical = DesignTokens.space6),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(7.dp).background(color, CircleShape))
        Spacer(Modifier.width(DesignTokens.space8))
        Text(text, color = color, fontSize = DesignTokens.textSmall,
            fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun Tag(text: String, color: Color = Color.Unspecified) {
    val colors = LocalNoirColors.current
    val resolvedColor = if (color == Color.Unspecified) colors.textSecondary else color
    Text(text, color = resolvedColor, fontSize = DesignTokens.textCaption,
        fontWeight = FontWeight.Medium,
        modifier = Modifier.clip(RoundedCornerShape(DesignTokens.radius8))
            .background(resolvedColor.copy(alpha = .1f))
            .padding(horizontal = DesignTokens.space8, vertical = DesignTokens.space4))
}

@Composable
internal fun PrimaryButton(
    text: String, onClick: () -> Unit, modifier: Modifier = Modifier,
    enabled: Boolean = true, busy: Boolean = false
) {
    val colors = LocalNoirColors.current
    val active = enabled && !busy
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier.pressSpring(interaction).fillMaxWidth().heightIn(min = DesignTokens.buttonHeight)
            .clip(RoundedCornerShape(DesignTokens.radius14))
            .background(if (active) colors.accent else colors.surface)
            .clickable(interactionSource = interaction, indication = null, enabled = active, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Row(Modifier.padding(horizontal = DesignTokens.space12, vertical = DesignTokens.space8),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center) {
            if (busy) {
                CircularProgressIndicator(Modifier.size(DesignTokens.iconSm),
                    color = colors.accent, strokeWidth = 2.dp)
                Spacer(Modifier.width(DesignTokens.space10))
            }
            Text(text, color = if (active) colors.canvas else colors.textSecondary,
                fontWeight = FontWeight.SemiBold, fontSize = DesignTokens.textButton,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
    }
}

@Composable
internal fun SecondaryButton(
    text: String, onClick: () -> Unit, modifier: Modifier = Modifier,
    enabled: Boolean = true, icon: ImageVector? = null, busy: Boolean = false,
    tint: Color = Color.Unspecified
) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    Button(
        onClick = onClick, enabled = enabled && !busy,
        interactionSource = interaction,
        modifier = modifier.pressSpring(interaction).heightIn(min = DesignTokens.touchTarget),
        shape = RoundedCornerShape(DesignTokens.radius14),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.surface,
            contentColor = if (tint == Color.Unspecified) colors.textPrimary else tint,
            disabledContainerColor = colors.surface.copy(alpha = .5f),
            disabledContentColor = colors.textSecondary.copy(alpha = .6f))
    ) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(15.dp), color = colors.accent, strokeWidth = 2.dp)
            Spacer(Modifier.width(DesignTokens.space8))
        } else if (icon != null) {
            Icon(icon, null, Modifier.size(17.dp))
            Spacer(Modifier.width(DesignTokens.space8))
        }
        Text(text, fontWeight = FontWeight.Medium, fontSize = DesignTokens.textBody,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    }
}

@Composable
internal fun KField(
    value: String, onValueChange: (String) -> Unit, label: String,
    modifier: Modifier = Modifier, enabled: Boolean = true, singleLine: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text, mono: Boolean = false,
    supporting: String? = null, minLines: Int = 1
) {
    val colors = LocalNoirColors.current
    OutlinedTextField(
        value = value, onValueChange = onValueChange, enabled = enabled,
        singleLine = singleLine, minLines = minLines,
        label = { Text(label) }, modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(DesignTokens.radius12),
        textStyle = TextStyle(fontSize = DesignTokens.textBody,
            fontFamily = if (mono) K.mono else FontFamily.Default),
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType, autoCorrectEnabled = false),
        supportingText = supporting?.let {
            { Text(it, fontSize = DesignTokens.textSmall, lineHeight = DesignTokens.lineSmall) }
        },
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.accent, unfocusedBorderColor = colors.border,
            disabledBorderColor = colors.border, focusedLabelColor = colors.accent,
            unfocusedLabelColor = colors.textSecondary, focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary, disabledTextColor = colors.textSecondary,
            cursorColor = colors.accent,
            focusedContainerColor = colors.canvas, unfocusedContainerColor = colors.canvas,
            disabledContainerColor = colors.canvas
        )
    )
}

@Composable
internal fun Segmented(
    options: List<Pair<String, String>>, selected: String, onSelect: (String) -> Unit,
    enabled: Boolean = true
) {
    val colors = LocalNoirColors.current
    val itemShape = RoundedCornerShape(DesignTokens.radius10)
    BoxWithConstraints(
        Modifier.fillMaxWidth().selectableGroup().clip(RoundedCornerShape(DesignTokens.radius14))
            .background(colors.canvas)
            .padding(DesignTokens.space4)
    ) {
        val rows = when {
            (maxWidth < 244.dp || androidx.compose.ui.platform.LocalDensity.current.fontScale >= 1.5f) && options.size > 2 -> options.chunked(1)
            maxWidth < 440.dp && options.size == 4 -> options.chunked(2)
            else -> listOf(options)
        }
        Column(verticalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
        for (row in rows) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
                for ((value, label) in row) {
                    val active = value == selected
                    val bg by animateColorAsState(if (active) colors.accent.copy(alpha = .16f) else Color.Transparent, label = "seg")
                    Box(
                        Modifier.weight(1f).heightIn(min = DesignTokens.touchTarget)
                            .clip(itemShape).background(bg)
                            .selectable(selected = active, enabled = enabled, role = Role.RadioButton) { onSelect(value) }
                            .padding(horizontal = DesignTokens.space4, vertical = DesignTokens.space8),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(label, fontSize = DesignTokens.textBodySmall,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            color = when {
                                !enabled -> colors.textSecondary.copy(alpha = .6f)
                                active -> colors.accent
                                else -> colors.textSecondary
                            })
                    }
                }
            }
        }
        }
    }
}

internal enum class Tone { Info, Warn, Danger, Good }

@Composable
internal fun Note(text: String, tone: Tone = Tone.Info, modifier: Modifier = Modifier) {
    val colors = LocalNoirColors.current
    val color = when (tone) {
        Tone.Info -> colors.textSecondary
        Tone.Warn -> colors.probing
        Tone.Danger -> colors.error
        Tone.Good -> colors.connected
    }
    val icon = when (tone) { Tone.Info -> KIcons.Info; Tone.Warn, Tone.Danger -> KIcons.Warning; Tone.Good -> KIcons.Check }
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = color, modifier = Modifier.padding(top = DesignTokens.space2).size(14.dp))
        Spacer(Modifier.width(DesignTokens.space8))
        Text(text, color = color, fontSize = DesignTokens.textBodySmall,
            lineHeight = DesignTokens.lineBodySmall)
    }
}

@Composable
internal fun Banner(text: String, tone: Tone, onDismiss: (() -> Unit)? = null) {
    val colors = LocalNoirColors.current
    val color = when (tone) {
        Tone.Danger -> colors.error
        Tone.Warn -> colors.probing
        Tone.Good -> colors.connected
        Tone.Info -> colors.accent
    }
    val icon = when (tone) {
        Tone.Warn, Tone.Danger -> KIcons.Warning
        Tone.Good -> KIcons.Check
        Tone.Info -> KIcons.Info
    }
    val shape = RoundedCornerShape(DesignTokens.radius14)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(color.copy(alpha = .09f))
            .padding(start = DesignTokens.space14, top = DesignTokens.space12,
                bottom = DesignTokens.space12, end = DesignTokens.space6),
        verticalAlignment = Alignment.Top
    ) {
        Icon(icon, null, tint = color,
            modifier = Modifier.padding(top = DesignTokens.space2).size(DesignTokens.iconMd))
        Spacer(Modifier.width(DesignTokens.space10))
        Text(text, color = colors.textPrimary, fontSize = DesignTokens.textBodySmall,
            lineHeight = DesignTokens.lineMedium,
            modifier = Modifier.weight(1f).padding(top = DesignTokens.space2)
                .semantics { liveRegion = LiveRegionMode.Polite })
        if (onDismiss != null) IconButton(onClick = onDismiss, modifier = Modifier.size(DesignTokens.touchTarget)) {
            Icon(KIcons.Close, "Dismiss", tint = colors.textSecondary,
                modifier = Modifier.size(DesignTokens.iconSm))
        }
    }
}

@Composable
internal fun KeyValue(label: String, value: String, valueColor: Color = Color.Unspecified, mono: Boolean = false) {
    val colors = LocalNoirColors.current
    val resolvedValueColor = if (valueColor == Color.Unspecified) colors.textPrimary else valueColor
    val fontScale = androidx.compose.ui.platform.LocalDensity.current.fontScale
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if (maxWidth < 280.dp || fontScale >= 1.3f || value.length > 48 || value.contains('\n')) {
            Column(verticalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
                Text(label, color = colors.textSecondary, fontSize = DesignTokens.textBodySmall)
                Text(value, color = resolvedValueColor, fontSize = DesignTokens.textBody,
                    lineHeight = DesignTokens.lineBody, fontWeight = FontWeight.Medium,
                    fontFamily = if (mono) K.mono else FontFamily.Default)
            }
        } else {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(label, color = colors.textSecondary, fontSize = DesignTokens.textBodySmall,
                    modifier = Modifier.weight(1f).padding(end = DesignTokens.space12))
                Text(value, color = resolvedValueColor, fontSize = DesignTokens.textBody,
                    fontWeight = FontWeight.Medium,
                    textAlign = androidx.compose.ui.text.style.TextAlign.End,
                    modifier = Modifier.weight(1.35f),
                    fontFamily = if (mono) K.mono else FontFamily.Default)
            }
        }
    }
}

@Composable
internal fun ResultBadge(ok: Boolean?, text: String) {
    val colors = LocalNoirColors.current
    val color = when (ok) { true -> colors.connected; false -> colors.probing; null -> colors.textSecondary }
    Tag(text, color)
}

@Composable
internal fun HairlineDivider(modifier: Modifier = Modifier) {
    HorizontalDivider(modifier = modifier, color = LocalNoirColors.current.border,
        thickness = DesignTokens.hairline)
}

@Composable
internal fun Hairline() = HairlineDivider()

@Composable
internal fun TestActivity(label: String, detail: String) {
    val colors = LocalNoirColors.current
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(DesignTokens.space8)) {
        Row(verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(DesignTokens.space8)) {
            CircularProgressIndicator(Modifier.size(DesignTokens.iconSm),
                color = colors.accent, strokeWidth = 2.dp)
            Text(label, color = colors.textPrimary, fontSize = DesignTokens.textBodySmall,
                fontWeight = FontWeight.SemiBold)
        }
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(3.dp),
            color = colors.accent, trackColor = colors.border)
        Text(detail, color = colors.textSecondary, fontSize = DesignTokens.textSmall,
            lineHeight = DesignTokens.lineSmall)
    }
}

internal fun formatDuration(seconds: Long): String {
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%02d:%02d".format(m, s)
}

@Composable
internal fun WhileVisible(block: suspend CoroutineScope.() -> Unit) {
    val owner = LocalLifecycleOwner.current
    val latestBlock by rememberUpdatedState(block)
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { latestBlock() }
    }
}
