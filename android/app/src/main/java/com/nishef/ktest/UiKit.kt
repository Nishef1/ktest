package com.nishef.ktest

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.ClipOp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.addOutline
import androidx.compose.ui.graphics.drawscope.clipPath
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
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.NoirTheme

/**
 * Legacy static palette, kept so screens that still reference `K.*` compile
 * unchanged and instantly render in Noir. Values are the Noir design tokens;
 * new code should read [LocalNoirColors] instead so it follows the selected
 * theme. Note `mint`/`cyan` were the old primary/secondary accents and now
 * both map to the Noir frost accent — use `LocalNoirColors.current.connected`
 * where the green "connected/good" meaning is intended.
 */
/**
 * Live theme-aware palette facade: every color property delegates to
 * [LocalNoirColors.current] inside composition, so all screens (`Connect`,
 * `Routes`, `Tools`, `Settings` and dialogs) follow [AppTheme.Glass],
 * [AppTheme.Noir], [AppTheme.Dark] and [AppTheme.Light] automatically.
 * [mono] stays a plain non-composable token.
 */
internal object K {
    val bg: Color @Composable get() = LocalNoirColors.current.canvas
    val bgGlow: Color @Composable get() = LocalNoirColors.current.card
    val surface: Color @Composable get() = LocalNoirColors.current.card
    val surfaceHigh: Color @Composable get() = LocalNoirColors.current.surface
    val stroke: Color @Composable get() = LocalNoirColors.current.border
    val strokeStrong: Color @Composable get() =
        if (LocalAppTheme.current == AppTheme.Glass) Color(0x45FFFFFF) else LocalNoirColors.current.border
    val text: Color @Composable get() = LocalNoirColors.current.textPrimary
    val muted: Color @Composable get() = LocalNoirColors.current.textSecondary
    val faint: Color @Composable get() = LocalNoirColors.current.textSecondary.copy(alpha = 0.85f)
    val mint: Color @Composable get() = LocalNoirColors.current.connected
    val cyan: Color @Composable get() = LocalNoirColors.current.accent
    val amber: Color @Composable get() = LocalNoirColors.current.probing
    val red: Color @Composable get() = LocalNoirColors.current.error
    val accentBrush: Brush @Composable get() =
        Brush.linearGradient(listOf(LocalNoirColors.current.accent, LocalNoirColors.current.connected))
    val mono = DesignTokens.monoFontFamily
}

/**
 * Elastic macOS/iOS Liquid-Glass touch wobble: width and height oscillate on
 * distinct underdamped springs so surfaces swell and rebound like a real
 * liquid droplet on press and release. Non-Glass themes use a crisp subtle scale.
 */
@Composable
internal fun Modifier.pressSpring(
    interactionSource: MutableInteractionSource,
    pressedScale: Float = 0.96f
): Modifier {
    val pressed by interactionSource.collectIsPressedAsState()
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    if (isGlass) {
        // Elastic expand-and-wobble (distinct X/Y underdamped springs).
        val target = if (pressed) (if (pressedScale < 1f) 1.035f else pressedScale) else 1f
        val scaleX by animateFloatAsState(
            targetValue = target,
            animationSpec = spring(dampingRatio = 0.42f, stiffness = 578f),
            label = "glassElasticX"
        )
        val scaleY by animateFloatAsState(
            targetValue = target,
            animationSpec = spring(dampingRatio = 0.34f, stiffness = 288f),
            label = "glassElasticY"
        )
        return graphicsLayer {
            this.scaleX = scaleX
            this.scaleY = scaleY
        }
    }
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = spring(dampingRatio = 0.72f, stiffness = 520f),
        label = "pressSpring"
    )
    return graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

/** Crisp 1dp inner top-edge refraction lip that gives Liquid-Glass panes physical thickness. */
internal fun Modifier.glassInnerLip(
    shape: Shape,
    color: Color = DesignTokens.glassInnerHighlight,
    thickness: Dp = 1.dp
): Modifier = drawWithCache {
    val outline = shape.createOutline(size, layoutDirection, this)
    val outer = Path().apply { addOutline(outline) }
    val shifted = Path().apply {
        addOutline(outline)
        translate(Offset(0f, thickness.toPx()))
    }
    onDrawWithContent {
        clipPath(outer) {
            clipPath(shifted, ClipOp.Difference) { drawRect(color) }
        }
        drawContent()
    }
}

/** Legacy entry point; delegates to [NoirTheme] with the default Glass theme. */
@Composable
internal fun KTheme(content: @Composable () -> Unit) {
    NoirTheme(AppTheme.Glass, content)
}

@Composable
internal fun Panel(
    modifier: Modifier = Modifier,
    padding: Dp = DesignTokens.space18,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val shape = RoundedCornerShape(if (isGlass) 26.dp else DesignTokens.radius24)
    val interaction = remember { MutableInteractionSource() }
    val scaleMod = if (onClick != null) modifier.pressSpring(interaction, 0.975f) else modifier
    val baseMod = scaleMod.fillMaxWidth().clip(shape).background(colors.card)
    val styledMod = if (isGlass) {
        baseMod
            .background(DesignTokens.glassCardSheen)
            .glassInnerLip(shape)
            .border(DesignTokens.hairline, DesignTokens.glassRimBrush, shape)
    } else {
        baseMod.border(DesignTokens.hairline, colors.border, shape)
    }
    Column(
        styledMod
            .then(
                if (onClick != null) Modifier.clickable(
                    interactionSource = interaction,
                    indication = null,
                    role = Role.Button,
                    onClick = onClick
                ) else Modifier
            )
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(DesignTokens.space12),
        content = content
    )
}

/** Card container for new code; same visuals as [Panel], named for the token role. */
@Composable
internal fun NoirCard(
    modifier: Modifier = Modifier,
    padding: Dp = DesignTokens.space18,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    Panel(modifier = modifier, padding = padding, onClick = onClick, content = content)
}

@Composable
internal fun SectionLabel(text: String, color: Color = Color.Unspecified) {
    val colors = LocalNoirColors.current
    Text(text, color = if (color == Color.Unspecified) colors.accent else color,
        fontSize = DesignTokens.textBodySmall, letterSpacing = DesignTokens.trackingLabel,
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
            .border(DesignTokens.hairline, color.copy(alpha = .25f), CircleShape)
            .padding(horizontal = DesignTokens.space12, vertical = DesignTokens.space6),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(7.dp).background(color, CircleShape))
        Spacer(Modifier.width(DesignTokens.space8))
        Text(text, color = color, fontSize = DesignTokens.textSmall,
            fontWeight = FontWeight.SemiBold, letterSpacing = DesignTokens.trackingPill)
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

/** Monospace technical badge for protocol names, addresses, versions and the like. */
@Composable
internal fun MonoBadge(text: String, color: Color = Color.Unspecified, dot: Boolean = false) {
    val colors = LocalNoirColors.current
    val resolvedColor = if (color == Color.Unspecified) colors.accent else color
    Row(
        Modifier.clip(RoundedCornerShape(DesignTokens.radius8))
            .background(resolvedColor.copy(alpha = .1f))
            .border(DesignTokens.hairline, resolvedColor.copy(alpha = .25f),
                RoundedCornerShape(DesignTokens.radius8))
            .padding(horizontal = DesignTokens.space8, vertical = DesignTokens.space4),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (dot) {
            Box(Modifier.size(6.dp).background(resolvedColor, CircleShape))
            Spacer(Modifier.width(DesignTokens.space6))
        }
        Text(text, color = resolvedColor, fontSize = DesignTokens.textCaption,
            fontFamily = K.mono, fontWeight = FontWeight.SemiBold,
            letterSpacing = DesignTokens.trackingPill)
    }
}

@Composable
internal fun PrimaryButton(
    text: String, onClick: () -> Unit, modifier: Modifier = Modifier,
    enabled: Boolean = true, busy: Boolean = false
) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val shape = if (isGlass) CircleShape else RoundedCornerShape(DesignTokens.radius16)
    val active = enabled && !busy
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier.pressSpring(interaction, 0.96f).fillMaxWidth().heightIn(min = DesignTokens.buttonHeight).clip(shape)
            .background(
                if (active) Brush.linearGradient(listOf(colors.accent, colors.connected))
                else Brush.linearGradient(listOf(colors.surface, colors.surface))
            )
            .then(if (isGlass && active) Modifier.glassInnerLip(shape, Color(0x70FFFFFF)).border(DesignTokens.hairline, DesignTokens.glassRimBrush, shape) else Modifier)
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
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val interaction = remember { MutableInteractionSource() }
    OutlinedButton(
        onClick = onClick, enabled = enabled && !busy,
        interactionSource = interaction,
        modifier = modifier.pressSpring(interaction, 0.97f).heightIn(min = DesignTokens.touchTarget),
        shape = if (isGlass) CircleShape else RoundedCornerShape(DesignTokens.radius14),
        border = BorderStroke(DesignTokens.hairline, if (isGlass) Color(0x38FFFFFF) else colors.border),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = if (isGlass) colors.surface else colors.surface,
            contentColor = if (tint == Color.Unspecified) colors.textPrimary else tint,
            disabledContainerColor = colors.card,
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
        shape = RoundedCornerShape(DesignTokens.radius14),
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

/** Compact single-choice control for 2–4 short options. */
@Composable
internal fun Segmented(
    options: List<Pair<String, String>>, selected: String, onSelect: (String) -> Unit,
    enabled: Boolean = true
) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val shape = if (isGlass) CircleShape else RoundedCornerShape(DesignTokens.radius14)
    val itemShape = if (isGlass) CircleShape else RoundedCornerShape(DesignTokens.radius10)
    BoxWithConstraints(
        Modifier.fillMaxWidth().selectableGroup().clip(shape)
            .background(if (isGlass) colors.surface else colors.canvas)
            .then(if (isGlass) Modifier.glassInnerLip(shape) else Modifier)
            .border(DesignTokens.hairline, if (isGlass) DesignTokens.glassRimBrush else Brush.verticalGradient(listOf(colors.border, colors.border)), shape)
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
                    val bg by animateColorAsState(if (active) colors.surface else Color.Transparent, label = "seg")
                    Box(
                        Modifier.weight(1f).heightIn(min = DesignTokens.touchTarget)
                            .clip(itemShape).background(bg)
                            .then(if (active) Modifier.border(DesignTokens.hairline, if (isGlass) Color(0x3DFFFFFF) else colors.border, itemShape) else Modifier)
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

/** Pill-shaped single-choice control for 2–4 short options; see [Segmented] for the boxed variant. */
@Composable
internal fun SegmentedPills(
    options: List<Pair<String, String>>, selected: String, onSelect: (String) -> Unit,
    enabled: Boolean = true, modifier: Modifier = Modifier
) {
    val colors = LocalNoirColors.current
    Row(
        modifier.fillMaxWidth().selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(DesignTokens.space8)
    ) {
        for ((value, label) in options) {
            val active = value == selected
            val bg by animateColorAsState(
                if (active) colors.accent.copy(alpha = .14f) else Color.Transparent, label = "pill")
            Box(
                Modifier.weight(1f).heightIn(min = DesignTokens.touchTarget)
                    .clip(CircleShape).background(bg)
                    .border(DesignTokens.hairline,
                        if (active) colors.accent.copy(alpha = .45f) else colors.border, CircleShape)
                    .selectable(selected = active, enabled = enabled, role = Role.RadioButton) { onSelect(value) }
                    .padding(horizontal = DesignTokens.space8, vertical = DesignTokens.space8),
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

/**
 * Modal bottom-sheet single-choice selector. The caller owns visibility:
 * compose this only while the sheet should be shown, and hide it from
 * [onSelect]/[onDismiss]. Options are value-to-label pairs, as in [Segmented].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun BottomSheetSelector(
    title: String,
    options: List<Pair<String, String>>,
    selected: String,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
    subtitle: String? = null,
    enabled: Boolean = true
) {
    val colors = LocalNoirColors.current
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = colors.card,
        contentColor = colors.textPrimary,
        scrimColor = DesignTokens.scrim
    ) {
        Column(
            Modifier.fillMaxWidth().heightIn(max = 620.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = DesignTokens.space18)
                .padding(bottom = DesignTokens.space24),
            verticalArrangement = Arrangement.spacedBy(DesignTokens.space8)
        ) {
            Text(title, color = colors.textPrimary, fontSize = DesignTokens.textSheetTitle,
                fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics { heading() })
            if (subtitle != null) {
                Text(subtitle, color = colors.textSecondary,
                    fontSize = DesignTokens.textBodySmall, lineHeight = DesignTokens.lineMedium)
            }
            Spacer(Modifier.height(DesignTokens.space4))
            for ((value, label) in options) {
                val isSelected = value == selected
                val shape = RoundedCornerShape(DesignTokens.radius18)
                Row(
                    Modifier.fillMaxWidth().clip(shape)
                        .background(if (isSelected) colors.accent.copy(alpha = .08f) else colors.canvas)
                        .border(DesignTokens.hairline,
                            if (isSelected) colors.accent.copy(alpha = .45f) else colors.border, shape)
                        .clickable(enabled = enabled, role = Role.RadioButton) { onSelect(value) }
                        .semantics { this.selected = isSelected }
                        .heightIn(min = DesignTokens.touchTarget)
                        .padding(DesignTokens.space14),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        Modifier.size(DesignTokens.iconMd).clip(CircleShape)
                            .border(2.dp, if (isSelected) colors.accent else colors.border, CircleShape),
                        contentAlignment = Alignment.Center
                    ) {
                        if (isSelected) Box(Modifier.size(8.dp).background(colors.accent, CircleShape))
                    }
                    Spacer(Modifier.width(DesignTokens.space12))
                    Text(label, fontSize = DesignTokens.textButton,
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (enabled) colors.textPrimary
                            else colors.textSecondary.copy(alpha = .6f),
                        modifier = Modifier.weight(1f))
                    if (isSelected) Tag("Selected", colors.accent)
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
    val shape = RoundedCornerShape(DesignTokens.radius18)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(color.copy(alpha = .09f))
            .border(DesignTokens.hairline, color.copy(alpha = .28f), shape)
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

/** Ok/fail/neutral result badge for diagnostic stages. */
@Composable
internal fun ResultBadge(ok: Boolean?, text: String) {
    val colors = LocalNoirColors.current
    val color = when (ok) { true -> colors.connected; false -> colors.probing; null -> colors.textSecondary }
    Tag(text, color)
}

/** Hairline divider in the active theme's border color. */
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

/**
 * Runs [block] only while the activity is at least STARTED and cancels it when
 * the app goes to the background, restarting it on return. Polling loops that
 * only feed on-screen state must use this so they do not keep waking the CPU
 * (and the Go bridge) while the screen is off or the app is not visible.
 */
@Composable
internal fun WhileVisible(block: suspend CoroutineScope.() -> Unit) {
    val owner = LocalLifecycleOwner.current
    val latestBlock by rememberUpdatedState(block)
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { latestBlock() }
    }
}
