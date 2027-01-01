package com.nishef.ktest

import org.junit.Assert.assertEquals
import org.junit.Test

class ShareLinkTest {
    @Test fun anOpenShareIsAServerLinkAndNotAWebAddress() {
        assertEquals("socks://Og==@192.168.1.5:10880#KTest", shareProxyLink(CoreOptions(), "192.168.1.5"))
    }

    @Test fun thePasswordTravelsInTheLink() {
        val core = CoreOptions(lanAuth = true, lanUser = "a", lanPassword = "???", lanPort = 2000)
        assertEquals("socks://YTo%2FPz8=@10.0.0.1:2000#KTest", shareProxyLink(core, "10.0.0.1"))
    }
}
