package com.nishef.ktest

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class ServiceSnapshotsTest {
    @Test fun proxyErrorIsObservableAndLateCollectorsReadLatest() = runBlocking {
        val previous = ProxyService.lastError
        try {
            ProxyService.lastError = null
            val update = async(start = CoroutineStart.UNDISPATCHED) {
                withTimeout(1000) { ProxyService.snapshot.first { it.lastError == "test failure" } }
            }
            ProxyService.lastError = "test failure"
            assertEquals("test failure", update.await().lastError)
            assertEquals("test failure", ProxyService.snapshot.first().lastError)
            assertEquals(ProxyService.connectionState, ProxyService.snapshot.value.connectionState)
        } finally {
            ProxyService.lastError = previous
        }
    }
}
