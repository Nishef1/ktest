package com.nishef.ktest.ui.theme

import android.os.Build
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
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.BlurEffect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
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
fun Modifier.glassRim(shape: Shape): Modifier {
    val colors = LocalNoirColors.current
    return border(1.dp, Brush.verticalGradient(listOf(colors.rimTop, colors.rimBottom)), shape)
}

@Composable
fun Modifier.glassSurface(tint: Color, shape: Shape): Modifier {
    val colors = LocalNoirColors.current
    val sheen = Brush.verticalGradient(
        0f to Color.White.copy(alpha = 0.18f), 0.5f to Color.White.copy(alpha = 0.02f), 1f to Color.White.copy(alpha = 0.07f)
    )
    return clip(shape)
        .background(tint)
        .background(sheen)
        .border(1.dp, Brush.verticalGradient(listOf(colors.rimTop, colors.rimBottom, colors.rimTop.copy(alpha = colors.rimTop.alpha * 0.5f))), shape)
}

@Composable
fun Modifier.ambientBackground(): Modifier {
    val colors = LocalNoirColors.current
    return drawWithCache {
        val glows = listOf(
            Triple(colors.glowTop, Offset(size.width * 0.1f, size.height * 0.06f), size.width * 0.95f),
            Triple(colors.glowSide, Offset(size.width, size.height * 0.4f), size.width * 0.85f),
            Triple(colors.glowBottom, Offset(size.width * 0.1f, size.height * 0.9f), size.width * 0.95f)
        ).map { (color, center, radius) ->
            Brush.radialGradient(listOf(color, Color.Transparent), center, radius.coerceAtLeast(1f))
        }
        onDrawBehind {
            drawRect(colors.canvas)
            glows.forEach { drawRect(it) }
        }
    }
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
    return onGloballyPositioned { origin = it.positionInRoot() }
        .clip(shape)
        .drawBehind {
            if (blurs) {
                blurred.renderEffect = BlurEffect(36f, 36f, TileMode.Clamp)
                blurred.record { translate(-origin.x, -origin.y) { drawLayer(source) } }
                drawLayer(blurred)
            }
            drawRect(tint)
        }
        .glassRim(shape)
}
