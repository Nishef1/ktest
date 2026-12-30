package com.nishef.ktest.ui.theme

import androidx.compose.animation.ContentTransform
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.ui.unit.IntOffset
import kotlin.math.PI

internal data class ScreenPlace(val tab: Int, val page: String) {
    val key: String get() = "$tab/$page"
}

internal fun springStiffness(response: Float): Float {
    val frequency = 2.0 * PI / response
    return (frequency * frequency).toFloat()
}

internal fun transitionDirection(from: ScreenPlace, to: ScreenPlace): Int = when {
    from.tab != to.tab -> if (to.tab > from.tab) 1 else -1
    from.page.isEmpty() && to.page.isNotEmpty() -> 1
    from.page.isNotEmpty() && to.page.isEmpty() -> -1
    else -> 1
}

internal object Motion {
    fun <T> smooth(response: Float = 0.32f): FiniteAnimationSpec<T> = spring(1f, springStiffness(response))
    fun <T> snappy(response: Float = 0.36f): FiniteAnimationSpec<T> = spring(0.8f, springStiffness(response))
    fun <T> bouncy(response: Float = 0.42f): FiniteAnimationSpec<T> = spring(0.66f, springStiffness(response))

    fun screen(from: ScreenPlace, to: ScreenPlace): ContentTransform {
        val direction = transitionDirection(from, to)
        val deeper = from.tab == to.tab
        val travel = if (deeper) 2 else 4
        val slide = bouncy<IntOffset>(if (deeper) 0.42f else 0.4f)
        val enter = slideInHorizontally(slide) { direction * it / travel } +
            fadeIn(smooth(0.26f)) + scaleIn(bouncy(), initialScale = 0.96f)
        val exit = slideOutHorizontally(smooth(0.34f)) { -direction * it / (travel * 2) } +
            fadeOut(smooth(0.16f)) + scaleOut(smooth(0.34f), targetScale = 0.96f)
        return ContentTransform(enter, exit, sizeTransform = SizeTransform(clip = false))
    }
}
