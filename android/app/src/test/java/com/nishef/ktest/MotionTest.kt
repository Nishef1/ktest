package com.nishef.ktest

import com.nishef.ktest.ui.theme.ScreenPlace
import com.nishef.ktest.ui.theme.springStiffness
import com.nishef.ktest.ui.theme.transitionDirection
import org.junit.Assert.assertEquals
import org.junit.Test

class MotionTest {
    @Test
    fun screensMoveTowardsWhereTheyLive() {
        assertEquals(1, transitionDirection(ScreenPlace(0, ""), ScreenPlace(2, "")))
        assertEquals(-1, transitionDirection(ScreenPlace(2, "dns"), ScreenPlace(1, "")))
        assertEquals(1, transitionDirection(ScreenPlace(1, ""), ScreenPlace(1, "tor/auto")))
        assertEquals(-1, transitionDirection(ScreenPlace(1, "tor/auto"), ScreenPlace(1, "")))
    }

    @Test
    fun aShorterResponseIsAStifferSpring() {
        assertEquals(157.9f, springStiffness(0.5f), 0.1f)
    }
}
