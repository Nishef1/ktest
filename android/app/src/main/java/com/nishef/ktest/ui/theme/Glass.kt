package com.nishef.ktest.ui.theme

import android.os.Build
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlurEffect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.TileMode
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.layer.GraphicsLayer
import androidx.compose.ui.graphics.layer.drawLayer
import androidx.compose.ui.graphics.rememberGraphicsLayer
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.unit.dp

@Composable
fun rimBrush(): Brush {
    val colors = LocalNoirColors.current
    return Brush.linearGradient(
        0f to colors.rimTop, 0.28f to colors.rimBottom, 0.72f to colors.rimBottom,
        1f to colors.rimTop.copy(alpha = colors.rimTop.alpha * 0.6f)
    )
}

@Composable
fun Modifier.glassRim(shape: Shape): Modifier = border(1.dp, rimBrush(), shape)

@Composable
fun Modifier.glassSurface(tint: Color, shape: Shape): Modifier = clip(shape).background(tint).border(1.dp, rimBrush(), shape)

@Composable
fun Modifier.groupedRow(first: Boolean, last: Boolean, radius: Dp = DesignTokens.radiusCard): Modifier {
    val colors = LocalNoirColors.current
    return drawWithCache {
        val corner = radius.toPx()
        val line = 1.dp.toPx()
        val top = if (first) 0f else -2f * corner
        val bottom = size.height + if (last) 0f else 2f * corner
        val rim = Brush.verticalGradient(
            listOf(if (first) colors.rimTop else colors.rimBottom, colors.rimBottom), 0f, size.height
        )
        onDrawBehind {
            clipRect {
                drawRoundRect(colors.card, Offset(0f, top), Size(size.width, bottom - top), CornerRadius(corner))
                drawRoundRect(rim, Offset(line / 2f, top + line / 2f), Size(size.width - line, bottom - top - line),
                    CornerRadius(corner - line / 2f), style = Stroke(line))
            }
        }
    }.clip(RoundedCornerShape(
        topStart = if (first) radius else 0.dp, topEnd = if (first) radius else 0.dp,
        bottomStart = if (last) radius else 0.dp, bottomEnd = if (last) radius else 0.dp
    ))
}

@Composable
fun Modifier.ambientBackground(): Modifier {
    val colors = LocalNoirColors.current
    return drawBehind { drawRect(Brush.verticalGradient(0f to colors.canvasTop, 0.75f to colors.canvas)) }
}

fun Modifier.captureBackdrop(layer: GraphicsLayer): Modifier = drawWithContent {
    layer.record { this@drawWithContent.drawContent() }
    drawLayer(layer)
}

@Composable
fun Modifier.frostedGlass(source: GraphicsLayer, shape: Shape): Modifier {
    val colors = LocalNoirColors.current
    val blurred = rememberGraphicsLayer()
    var origin by remember { mutableStateOf(Offset.Zero) }
    val blurs = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
    val tint = if (blurs) colors.barTint else colors.barSolid
    val vivid = remember { ColorFilter.colorMatrix(ColorMatrix().apply { setToSaturation(1.9f) }) }
    return onGloballyPositioned { origin = it.positionInRoot() }
        .clip(shape)
        .drawWithCache {
            val sheen = Brush.verticalGradient(0f to colors.sheen, 0.6f to Color.Transparent)
            onDrawBehind {
                if (blurs) {
                    blurred.renderEffect = BlurEffect(44f, 44f, TileMode.Clamp)
                    blurred.colorFilter = vivid
                    blurred.record { translate(-origin.x, -origin.y) { drawLayer(source) } }
                    drawLayer(blurred)
                }
                drawRect(tint)
                drawRect(sheen)
            }
        }
        .glassRim(shape)
}
