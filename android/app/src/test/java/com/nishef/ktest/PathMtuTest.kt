package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class PathMtuTest {
    @Test
    fun everyMethodThatTakesAnMtuIsCovered() {
        assertEquals(mtuMethods.drop(1),
            listOf("masque-h2", "masque-h3", "wireguard", "gool-h2", "gool-h3", "wiw", "mim-h2", "mim-h3", "psiphon")
                .filter { mtuKey(it) != null })
        mtuMethods.drop(1).forEach { assert(mtuKey(it) in protocolFieldKeys(it)) }
    }

    @Test
    fun familyTextSaysWhatWasMeasured() {
        assertEquals("1436 bytes", PathMtuFamily("IPv4", 1436, true, true).text)
        assertEquals("1436 bytes, unstable", PathMtuFamily("IPv4", 1436, true, false).text)
        assertEquals("No answer", PathMtuFamily("IPv6", 0, false, false).text)
        assertFalse(PathMtuReport(emptyList(), 1280, false).http3Fits)
    }
}
