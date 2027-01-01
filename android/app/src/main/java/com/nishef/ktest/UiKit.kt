package com.nishef.ktest

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateRectAsState
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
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
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onPlaced
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.IntOffset
import androidx.compose.runtime.mutableStateMapOf
import kotlin.math.roundToInt
import com.nishef.ktest.ui.theme.Motion
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Shape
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
import com.nishef.ktest.ui.theme.glassRim
import com.nishef.ktest.ui.theme.glassSurface

internal object K {
    val bg: Color @Composable get() = LocalNoirColors.current.canvas
    val glass: Color @Composable get() = LocalNoirColors.current.card
    val surface: Color @Composable get() = LocalNoirColors.current.sheet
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
        animationSpec = Motion.bouncy(0.34f),
        label = "press"
    )
    return graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

@Composable
internal fun Modifier.glassCard(shape: Shape = RoundedCornerShape(DesignTokens.radiusCard)): Modifier =
    clip(shape).background(LocalNoirColors.current.card).glassRim(shape)

@Composable
internal fun Panel(
    modifier: Modifier = Modifier,
    padding: Dp = DesignTokens.space14,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val interaction = remember { MutableInteractionSource() }
    Column(
        modifier.then(if (onClick != null) Modifier.pressSpring(interaction) else Modifier).fillMaxWidth().glassCard()
            .then(if (onClick != null) Modifier.clickable(interaction, LocalIndication.current, role = Role.Button, onClick = onClick) else Modifier)
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(DesignTokens.space10),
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
internal fun RoundGlassButton(icon: ImageVector, label: String, onClick: () -> Unit, flip: Boolean = false) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    Box(
        Modifier.size(DesignTokens.touchTarget).pressSpring(interaction, 0.9f).glassSurface(colors.clearGlass, CircleShape)
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClickLabel = label, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, label, tint = colors.textPrimary,
            modifier = Modifier.size(26.dp).graphicsLayer { rotationZ = if (flip) 180f else 0f })
    }
}

@Composable
internal fun PageTitle(title: String, subtitle: String, parent: String, onBack: () -> Unit) {
    val colors = LocalNoirColors.current
    Row(Modifier.padding(bottom = DesignTokens.space8), verticalAlignment = Alignment.CenterVertically) {
        RoundGlassButton(KIcons.ChevronRight, "Back to $parent", onBack, flip = true)
        Column(Modifier.weight(1f).padding(horizontal = DesignTokens.space8), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, color = colors.textPrimary, fontSize = DesignTokens.textButton, maxLines = 2,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics { heading() })
            if (subtitle.isNotBlank()) Text(subtitle, color = colors.textSecondary, fontSize = DesignTokens.textBodySmall,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
        Spacer(Modifier.width(DesignTokens.touchTarget))
    }
}

@Composable
internal fun ScreenTitle(title: String, subtitle: String) {
    val colors = LocalNoirColors.current
    Column {
        Text(title, color = colors.textPrimary, fontSize = DesignTokens.textTitle, lineHeight = DesignTokens.lineTitle,
            fontWeight = FontWeight.Bold, letterSpacing = DesignTokens.trackingTitle,
            modifier = Modifier.semantics { heading() })
        if (subtitle.isNotBlank()) Text(subtitle, color = colors.textSecondary, fontSize = DesignTokens.textBody,
            lineHeight = DesignTokens.lineBody)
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
            .glassSurface(if (active) colors.accentGlass else colors.clearGlass, CircleShape)
            .clickable(interactionSource = interaction, indication = null, enabled = active, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Row(Modifier.padding(horizontal = DesignTokens.space16, vertical = DesignTokens.space8),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center) {
            if (busy) {
                CircularProgressIndicator(Modifier.size(DesignTokens.iconSm),
                    color = colors.accent, strokeWidth = 2.dp)
                Spacer(Modifier.width(DesignTokens.space10))
            }
            Text(text, color = if (active) colors.onAccent else colors.textSecondary,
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
    val active = enabled && !busy
    val content = when {
        !active -> colors.textSecondary.copy(alpha = .7f)
        tint == Color.Unspecified -> colors.accent
        else -> tint
    }
    Row(
        modifier.pressSpring(interaction).heightIn(min = DesignTokens.touchTarget)
            .glassSurface(colors.clearGlass, CircleShape)
            .clickable(interactionSource = interaction, indication = null, enabled = active, role = Role.Button, onClick = onClick)
            .padding(horizontal = DesignTokens.space16, vertical = DesignTokens.space10),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(15.dp), color = colors.accent, strokeWidth = 2.dp)
            Spacer(Modifier.width(DesignTokens.space8))
        } else if (icon != null) {
            Icon(icon, null, Modifier.size(17.dp), tint = content)
            Spacer(Modifier.width(DesignTokens.space8))
        }
        Text(text, color = content, fontWeight = FontWeight.SemiBold, fontSize = DesignTokens.textButtonSmall,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center)
    }
}

@Composable
internal fun IosSwitch(checked: Boolean, onChange: ((Boolean) -> Unit)?, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val width by animateDpAsState(if (pressed && enabled) 42.dp else 37.dp, Motion.bouncy(0.3f), label = "switch-width")
    val travel by animateFloatAsState(if (checked) 1f else 0f, Motion.bouncy(0.36f), label = "switch-thumb")
    val track by animateColorAsState(if (checked) colors.toggle else colors.surface, Motion.smooth(), label = "switch-track")
    Box(
        (if (onChange == null) modifier else modifier.minimumInteractiveComponentSize())
            .size(width = 63.dp, height = 28.dp)
            .graphicsLayer { alpha = if (enabled) 1f else 0.45f }
            .clip(CircleShape).background(track)
            .then(if (onChange == null) Modifier else Modifier.toggleable(value = checked, interactionSource = interaction,
                indication = null, enabled = enabled, role = Role.Switch, onValueChange = onChange))
    ) {
        Box(Modifier.offset { IntOffset((2.dp + (59.dp - width) * travel).roundToPx(), 2.dp.roundToPx()) }
            .size(width = width, height = 24.dp).shadow(3.dp, CircleShape).background(Color.White, CircleShape))
    }
}

@Composable
internal fun Chip(label: String, selected: Boolean, onClick: () -> Unit, enabled: Boolean = true) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    val fill by animateColorAsState(if (selected) colors.accentGlass else colors.clearGlass, Motion.smooth(), label = "chip")
    Box(
        Modifier.minimumInteractiveComponentSize().pressSpring(interaction, 0.93f).heightIn(min = 36.dp)
            .glassSurface(fill, CircleShape)
            .selectable(selected = selected, interactionSource = interaction, indication = LocalIndication.current,
                enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .graphicsLayer { alpha = if (enabled) 1f else 0.55f }
            .padding(horizontal = DesignTokens.space14, vertical = DesignTokens.space8),
        contentAlignment = Alignment.Center
    ) {
        Text(label, color = if (selected) colors.onAccent else colors.textPrimary, fontSize = DesignTokens.textBody,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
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
    TextField(
        value = value, onValueChange = onValueChange, enabled = enabled,
        singleLine = singleLine, minLines = minLines,
        label = { Text(label) }, modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(DesignTokens.radius12),
        textStyle = TextStyle(fontSize = DesignTokens.textBody,
            fontFamily = if (mono) K.mono else FontFamily.Default),
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType, autoCorrectEnabled = false),
        visualTransformation = if (keyboardType == KeyboardType.Password) androidx.compose.ui.text.input.PasswordVisualTransformation()
            else androidx.compose.ui.text.input.VisualTransformation.None,
        supportingText = supporting?.let {
            { Text(it, fontSize = DesignTokens.textSmall, lineHeight = DesignTokens.lineSmall) }
        },
        colors = TextFieldDefaults.colors(
            focusedIndicatorColor = colors.accent, unfocusedIndicatorColor = Color.Transparent,
            disabledIndicatorColor = Color.Transparent, focusedLabelColor = colors.accent,
            unfocusedLabelColor = colors.textSecondary, focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary, disabledTextColor = colors.textSecondary,
            cursorColor = colors.accent,
            focusedContainerColor = colors.surface, unfocusedContainerColor = colors.surface,
            disabledContainerColor = colors.surface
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
        Modifier.fillMaxWidth().selectableGroup().clip(RoundedCornerShape(DesignTokens.radius12))
            .background(colors.surface)
            .padding(DesignTokens.space2)
    ) {
        val rows = when {
            (maxWidth < 244.dp || androidx.compose.ui.platform.LocalDensity.current.fontScale >= 1.5f) && options.size > 2 -> options.chunked(1)
            maxWidth < 440.dp && options.size == 4 -> options.chunked(2)
            else -> listOf(options)
        }
        val places = remember { mutableStateMapOf<String, Rect>() }
        val frame = remember { arrayOfNulls<LayoutCoordinates>(1) }
        places[selected]?.let { target ->
            val thumb by animateRectAsState(target, Motion.bouncy(), label = "segment")
            Box(Modifier.layout { measurable, _ ->
                val placeable = measurable.measure(Constraints.fixed(
                    thumb.width.roundToInt().coerceAtLeast(0), thumb.height.roundToInt().coerceAtLeast(0)))
                layout(0, 0) { placeable.place(thumb.left.roundToInt(), thumb.top.roundToInt()) }
            }.glassSurface(colors.thumb, itemShape))
        }
        Column(Modifier.onPlaced { frame[0] = it }, verticalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
        for (row in rows) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(DesignTokens.space4)) {
                for ((value, label) in row) {
                    val active = value == selected
                    Box(
                        Modifier.weight(1f).heightIn(min = 40.dp)
                            .onPlaced { item -> frame[0]?.let { places[value] = it.localBoundingBoxOf(item) } }
                            .clip(itemShape)
                            .selectable(selected = active, enabled = enabled, role = Role.RadioButton) { onSelect(value) }
                            .padding(horizontal = DesignTokens.space4, vertical = DesignTokens.space8),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(label, fontSize = DesignTokens.textBodySmall,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            color = when {
                                !enabled && active -> colors.textPrimary.copy(alpha = .8f)
                                !enabled -> colors.textSecondary.copy(alpha = .6f)
                                else -> colors.textPrimary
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
        Modifier.fillMaxWidth().clip(shape).background(color.copy(alpha = .14f))
            .heightIn(min = DesignTokens.touchTarget)
            .padding(start = DesignTokens.space14, end = if (onDismiss == null) DesignTokens.space14 else 0.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, null, tint = color,
            modifier = Modifier.size(DesignTokens.iconMd))
        Spacer(Modifier.width(DesignTokens.space10))
        Text(text, color = colors.textPrimary, fontSize = DesignTokens.textBodySmall,
            lineHeight = DesignTokens.lineMedium,
            modifier = Modifier.weight(1f).padding(vertical = DesignTokens.space10)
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
internal fun RowSeparator(inset: Dp) {
    HorizontalDivider(Modifier.padding(start = inset), thickness = 0.6.dp, color = LocalNoirColors.current.border)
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
