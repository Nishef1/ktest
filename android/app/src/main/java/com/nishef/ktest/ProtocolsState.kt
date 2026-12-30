package com.nishef.ktest

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal data class ProtocolItem(val mode: String, val method: String, val title: String, val detail: String, val group: String) {
    val id: String get() = "$mode/$method"
}

internal data class PingResult(
    val id: String, val mode: String, val method: String, val label: String,
    val status: String, val rttMs: Long, val detail: String
)

internal const val GROUP_SMART = "Smart routing"
internal const val GROUP_WARP = "WARP transports"
internal const val GROUP_OTHER = "Other networks"

private val warpDetails = mapOf(
    "auto" to ("Automatic" to "Picks the transport that works on this network"),
    "masque-h2" to ("MASQUE HTTP/2" to "TLS over TCP"),
    "masque-h3" to ("MASQUE HTTP/3" to "QUIC over UDP"),
    "wireguard" to ("WireGuard" to "Fast UDP tunnel"),
    "gool-h2" to ("Gool over H2" to "WireGuard inside MASQUE; choose exit country"),
    "gool-h3" to ("Gool over H3" to "WireGuard inside MASQUE; choose exit country"),
    "wiw" to ("WARP in WARP" to "WireGuard inside WireGuard"),
    "mim-h2" to ("MASQUE in MASQUE H2" to "Two MASQUE hops over TCP"),
    "mim-h3" to ("MASQUE in MASQUE H3" to "Two MASQUE hops over QUIC")
)

internal fun protocolItems(available: List<ConnectionMode>, warpMethods: List<String>): List<ProtocolItem> {
    val byId = available.filter { it.available }.associateBy { it.id }
    val smart = listOf("balanced", "fast").mapNotNull { id ->
        byId[id]?.let { ProtocolItem(id, "auto", it.title, it.subtitle, GROUP_SMART) }
    }
    val warp = if ("aether" in byId) warpMethods.mapNotNull { method ->
        warpDetails[method]?.let { ProtocolItem("aether", method, it.first, it.second, GROUP_WARP) }
    } else emptyList()
    val other = listOf(
        "psiphon" to "Psiphon CDN fronting, optionally through WARP",
        "tor" to "Tor with pluggable transports",
        "lantern" to "Lantern proxy pools",
        "mozilla" to "Mozilla VPN account",
        "sni-spoof" to "Local TCP helper, keeps your IP"
    ).mapNotNull { (id, detail) ->
        byId[id]?.let { ProtocolItem(id, if (id == "sni-spoof") "" else "auto", it.title, detail, GROUP_OTHER) }
    }
    return smart + warp + other
}

internal fun protocolTitle(mode: ConnectionMode, method: String): String = when {
    mode.id == "aether" -> "WARP · " + (warpDetails[method]?.first ?: method)
    mode.id in setOf("lantern", "mozilla") && method.length == 2 -> "${mode.title} · ${countryLabel(method)}"
    else -> mode.title
}

internal fun bestPing(results: List<PingResult>, item: ProtocolItem): PingResult? {
    val own = results.filter { it.mode == item.mode && (it.method == item.method || item.mode != "aether") }
    return own.filter { it.rttMs >= 0L }.minByOrNull { it.rttMs } ?: own.firstOrNull { it.status != "idle" }
}

internal fun parsePingResults(raw: String): Triple<Boolean, Pair<Int, Int>, List<PingResult>> {
    val json = runCatching { JSONObject(raw) }.getOrNull() ?: return Triple(false, 0 to 0, emptyList())
    val entries = json.optJSONArray("results")
    val results = (0 until (entries?.length() ?: 0)).map { index ->
        val item = entries!!.getJSONObject(index)
        PingResult(
            item.optString("id"), item.optString("mode"), item.optString("method"), item.optString("label"),
            item.optString("status", "unreachable"), if (item.has("rtt_ms")) item.optLong("rtt_ms", -1L) else -1L,
            item.optString("detail")
        )
    }
    return Triple(json.optBoolean("running"), json.optInt("done") to json.optInt("total"), results)
}

internal class ProtocolsState {
    var pinging by mutableStateOf(false)
    var pingDone by mutableIntStateOf(0)
    var pingTotal by mutableIntStateOf(0)
    var results by mutableStateOf<List<PingResult>>(emptyList())
    var verifyingId by mutableStateOf("")
    var optimizing by mutableStateOf("")
    var optimizeProgress by mutableStateOf("")
    var message by mutableStateOf("")
    var error by mutableStateOf("")
    var report by mutableStateOf("")
    var messageFor by mutableStateOf("")
    var revision by mutableIntStateOf(0)
    val busy: Boolean get() = pinging || verifyingId.isNotBlank() || optimizing.isNotBlank()

    fun clearFeedback(id: String) {
        if (messageFor != id) {
            message = ""
            error = ""
            report = ""
            messageFor = id
        }
    }

    private fun apply(raw: String) {
        val (running, progress, parsed) = parsePingResults(raw)
        pinging = running
        pingDone = progress.first
        pingTotal = progress.second
        if (parsed.isNotEmpty()) results = parsed
    }

    fun pingAll(scope: CoroutineScope) {
        if (busy) return
        pinging = true
        pingDone = 0
        error = ""
        messageFor = ""
        scope.launch {
            val progress = launch {
                while (true) {
                    delay(500)
                    val raw = withContext(Dispatchers.IO) { Mobilebridge.protocolPingStatus() }
                    apply(raw)
                }
            }
            try {
                val raw = withContext(Dispatchers.IO) { Mobilebridge.pingAllProtocols() }
                progress.cancel()
                apply(raw)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: "Test failed"
            } finally {
                progress.cancel()
                pinging = false
            }
        }
    }

    fun stop() {
        Mobilebridge.cancelProtocolPing()
        Mobilebridge.cancelAetherNativeComparison()
    }

    fun verify(scope: CoroutineScope, context: Context, result: PingResult) {
        if (busy) return
        verifyingId = result.id
        message = ""
        error = ""
        val app = context.applicationContext
        scope.launch {
            try {
                val outcome = withContext(Dispatchers.IO) {
                    ConnectionOptions.read(app, result.mode, result.method).applyToBridge("both")
                    ProxyService.prepareUnderlyingNetwork(app)
                    JSONObject(Mobilebridge.verifyProtocolReal(result.id, app.applicationInfo.nativeLibraryDir,
                        app.filesDir.canonicalPath))
                }
                if (outcome.optBoolean("verified")) message = "${result.label}: real HTTPS passed."
                else error = "${result.label}: ${outcome.optString("detail")}"
                apply(withContext(Dispatchers.IO) { Mobilebridge.protocolPingStatus() })
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: "Verification failed"
            } finally {
                verifyingId = ""
            }
        }
    }

    fun optimize(scope: CoroutineScope, context: Context, preferences: SharedPreferences, method: String) {
        if (busy) return
        optimizing = method
        optimizeProgress = "Preparing"
        message = ""
        error = ""
        report = ""
        val app = context.applicationContext
        val before = loadProtocolValues(preferences, method)
        scope.launch {
            val progress = launch {
                while (true) {
                    delay(500)
                    val status = withContext(Dispatchers.IO) { Mobilebridge.aetherNativeComparisonStatus() }
                    if (status.isNotBlank()) optimizeProgress = status
                }
            }
            try {
                val outcome = withContext(Dispatchers.IO) {
                    ConnectionOptions.read(app).withProtocolValues(before.cleared(method)).applyToBridge("both")
                    ProxyService.prepareUnderlyingNetwork(app)
                    JSONObject(Mobilebridge.optimizeAetherProtocol(app.applicationInfo.nativeLibraryDir,
                        app.filesDir.canonicalPath, method, true))
                }
                progress.cancel()
                report = outcome.optString("report")
                val values = outcome.optJSONObject("values")
                if (outcome.optBoolean("found") && values != null) {
                    var next = before.cleared(method)
                    for (key in listOf("sni", "fingerprint", "fragment", "opener")) {
                        if (key in protocolFieldKeys(method)) next = next.with(key, values.optString(key, coreDefault(key)))
                    }
                    mtuKey(method)?.let { next = next.with(it, values.optString("mtu")) }
                    saveProtocolValues(preferences, method, next)
                    revision++
                    message = "Best on this network: ${outcome.optString("route")} · ${outcome.optLong("latencyMs")} ms · " +
                        "${outcome.optInt("downKiBs")} KiB/s down, ${outcome.optInt("upKiBs")} KiB/s up. Values saved."
                } else {
                    error = report.lines().lastOrNull { it.isNotBlank() } ?: "No setting passed on this network"
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: "Optimization failed"
            } finally {
                progress.cancel()
                optimizing = ""
                optimizeProgress = ""
            }
        }
    }
}
