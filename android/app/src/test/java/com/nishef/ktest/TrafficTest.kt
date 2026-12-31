package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Test

class TrafficTest {
    @Test
    fun bytesReadNaturally() {
        assertEquals("0 KB", formatBytes(0))
        assertEquals("999 KB", formatBytes(999_000))
        assertEquals("1.0 MB", formatBytes(1_000_000))
        assertEquals("12.4 MB", formatBytes(12_400_000))
        assertEquals("240 MB", formatBytes(240_000_000))
        assertEquals("1.5 GB", formatBytes(1_500_000_000))
    }

    @Test
    fun speedComesFromTheTimeBetweenSamples() {
        val first = nextTraffic(null, 5_000, 1_000, 0)
        assertEquals(TrafficSample(5_000, 1_000), first)
        assertEquals(TrafficSample(9_000, 2_000, 2_000, 500), nextTraffic(first, 9_000, 2_000, 2_000))
        assertEquals(TrafficSample(10, 5), nextTraffic(first, 10, 5, 2_000))
    }
}
