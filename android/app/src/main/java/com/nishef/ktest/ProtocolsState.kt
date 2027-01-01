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

internal data class TestResult(
    val ok: Boolean, val latencyMs: Long, val region: String, val detail: String,
    val timedOut: Boolean = false, val skipped: Boolean = false, val media: List<MediaPlatform> = emptyList()
) {
    val closed: List<String> get() = media.filter { it.blocked }.map { it.name }
    val badge: String
        get() = when {
            skipped -> "Skipped"
            timedOut -> "No answer"
            !ok -> "Failed"
            latencyMs >= 0L -> "$latencyMs ms"
            else -> "Works"
        }
    val summary: String
        get() = listOfNotNull(
            if (skipped) "Skipped" else if (timedOut) "No answer in time" else if (ok) "Works" else "Failed",
            latencyMs.takeIf { ok && it >= 0L }?.let { "$it ms" },
            region.takeIf { ok && it.isNotBlank() }?.let { "exit $it" },
            closed.takeIf { ok && it.isNotEmpty() }?.let { "not fully open: ${it.joinToString(", ")}" }
        ).joinToString(" · ")
}

internal const val GROUP_SMART = "Smart routing"
internal const val GROUP_WARP = "WARP transports"
internal const val GROUP_OTHER = "Other networks"

private val warpDetails = mapOf(
    "auto" to ("WARP Automatic" to "Tries each WARP method and keeps one that works"),
    "masque-h2" to ("MASQUE HTTP/2" to "Uses TCP. Try it when UDP is blocked"),
    "masque-h3" to ("MASQUE HTTP/3" to "Uses UDP. Usually quicker than HTTP/2"),
    "wireguard" to ("WireGuard" to "A light tunnel over UDP"),
    "gool-h2" to ("Gool over H2" to "Two layers, and you can choose the country"),
    "gool-h3" to ("Gool over H3" to "Two layers, and you can choose the country"),
    "wiw" to ("WARP in WARP" to "Two WireGuard layers"),
    "mim-h2" to ("MASQUE in MASQUE H2" to "Two MASQUE layers over TCP"),
    "mim-h3" to ("MASQUE in MASQUE H3" to "Two MASQUE layers over UDP")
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
        "psiphon" to "The Psiphon network, hidden inside CDN traffic",
        "tor" to "The Tor network through bridges. Slower",
        "lantern" to "Shared proxy servers run by Lantern",
        "mozilla" to "Mozilla VPN's servers. Needs a free Firefox account",
        "sni-spoof" to "Unblocks some sites. Your IP stays the same"
    ).mapNotNull { (id, detail) ->
        byId[id]?.let { ProtocolItem(id, if (id == "sni-spoof") "" else "auto", it.title, detail, GROUP_OTHER) }
    }
    return smart + warp + other
}

internal fun protocolTitle(mode: ConnectionMode, method: String): String = when {
    mode.id == "aether" -> warpDetails[method]?.first ?: method
    mode.id in setOf("lantern", "mozilla") && method.length == 2 -> "${mode.title} · ${countryLabel(method)}"
    else -> mode.title
}

internal fun protocolSubtitle(mode: ConnectionMode, method: String): String = when (mode.id) {
    "aether" -> "WARP"
    "mozilla", "lantern" -> if (method.length == 2) "Exit country chosen" else "Auto pick"
    else -> mode.subtitle
}

internal fun testMethod(item: ProtocolItem, saved: String?): String = when (item.mode) {
    "aether" -> item.method
    "balanced", "fast" -> "auto"
    "sni-spoof" -> saved.orEmpty().takeUnless { it == "auto" }.orEmpty()
    else -> saved?.takeIf { it.isNotBlank() } ?: "auto"
}

internal fun parseTestResult(raw: String): TestResult {
    val json = runCatching { JSONObject(raw) }.getOrNull()
        ?: return TestResult(false, -1L, "", "The test returned no result")
    return TestResult(
        json.optBoolean("ok"), json.optLong("latency_ms", -1L), json.optString("region"), json.optString("detail"),
        timedOut = json.optBoolean("timed_out"), media = parseMedia(json.optJSONArray("media"))
    )
}

private val outerMethods = mapOf(
    "gool-h2" to "masque-h2", "mim-h2" to "masque-h2",
    "gool-h3" to "masque-h3", "mim-h3" to "masque-h3", "wiw" to "wireguard"
)

internal fun resultWithoutTesting(item: ProtocolItem, finished: Map<String, TestResult>): TestResult? {
    if (item.mode == "fast") return finished["balanced/auto"]?.takeUnless { it.skipped }
    val outer = outerMethods[item.method]?.takeIf { item.mode == "aether" } ?: return null
    val result = finished["aether/$outer"] ?: return null
    if (result.ok || result.skipped) return null
    return TestResult(false, -1L, "", "It runs over ${warpDetails[outer]?.first}, which did not connect just now. " +
        "Test it here to try it on its own.", skipped = true)
}

private const val CLEANUP_WAIT_MS = 15_000L

internal class ProtocolsState {
    var results by mutableStateOf<Map<String, TestResult>>(emptyMap())
    var testingId by mutableStateOf("")
    var testingTitle by mutableStateOf("")
    var elapsed by mutableIntStateOf(0)
    var skipping by mutableStateOf(false)
    var testingAll by mutableStateOf(false)
    var testDone by mutableIntStateOf(0)
    var testTotal by mutableIntStateOf(0)
    var optimizing by mutableStateOf("")
    var optimizeProgress by mutableStateOf("")
    var optimizeSeconds by mutableIntStateOf(0)
    var stopping by mutableStateOf(false)
    var optimized by mutableStateOf<Map<String, OptimizeOutcome>>(emptyMap())
    var revision by mutableIntStateOf(0)
    private var stopRequested = false
    val busy: Boolean get() = testingAll || testingId.isNotBlank() || optimizing.isNotBlank()

    fun forget(id: String) {
        results = results - id
    }

    fun test(scope: CoroutineScope, context: Context, preferences: SharedPreferences, items: List<ProtocolItem>) {
        if (busy || items.isEmpty()) return
        val app = context.applicationContext
        stopRequested = false
        testingAll = items.size > 1
        testDone = 0
        testTotal = items.size
        testingId = items.first().id
        results = results - items.map { it.id }.toSet()
        scope.launch {
            try {
                val finished = mutableMapOf<String, TestResult>()
                for (item in items) {
                    if (stopRequested) break
                    testingId = item.id
                    testingTitle = item.title
                    elapsed = 0
                    skipping = false
                    val known = resultWithoutTesting(item, finished)
                    if (known != null) {
                        finished[item.id] = known
                        results = results + (item.id to known)
                        testDone++
                        continue
                    }
                    val clock = launch {
                        while (true) {
                            delay(1_000)
                            elapsed++
                        }
                    }
                    val method = testMethod(item, preferences.getString("method_${item.mode}", null))
                    val upstream = connectionUpstream(item.mode,
                        preferences.getString("upstream_${item.mode}", "").orEmpty())
                    val result = try {
                        withContext(Dispatchers.IO) {
                            check(Mobilebridge.awaitRouteVerification(CLEANUP_WAIT_MS)) {
                                "The previous core is still closing. Try this one again in a moment."
                            }
                            val options = ConnectionOptions.read(app, item.mode, method)
                            options.applyToBridge(
                                preferences.getString("destination_family", "both") ?: "both", false, item.mode)
                            ProxyService.prepareUnderlyingNetwork(app)
                            if (stopRequested) throw CancellationException("Test stopped")
                            check(!skipping) { "Skipped" }
                            val libraries = app.applicationInfo.nativeLibraryDir
                            val files = app.filesDir.canonicalPath
                            parseTestResult(
                                if (testingAll) Mobilebridge.verifyRouteQuick(item.mode, method, upstream,
                                    options.viaFast(item.mode), libraries, files)
                                else Mobilebridge.verifyRoute(item.mode, method, upstream,
                                    options.viaFast(item.mode), libraries, files))
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (skipping) TestResult(false, -1L, "", "You skipped this one.", skipped = true)
                        else TestResult(false, -1L, "", e.message ?: "Test failed")
                    } finally {
                        clock.cancel()
                    }
                    if (stopRequested) break
                    finished[item.id] = result
                    results = results + (item.id to result)
                    testDone++
                }
            } finally {
                testingId = ""
                testingTitle = ""
                testingAll = false
                skipping = false
            }
        }
    }

    fun skip() {
        if (!testingAll) return
        skipping = true
        Mobilebridge.cancelRouteVerification()
    }

    fun stop() {
        stopRequested = true
        stopping = optimizing.isNotBlank()
        Mobilebridge.cancelRouteVerification()
        Mobilebridge.cancelAetherNativeComparison()
    }

    fun optimize(scope: CoroutineScope, context: Context, preferences: SharedPreferences, method: String) {
        if (busy) return
        stopRequested = false
        stopping = false
        optimizing = method
        optimizeProgress = "Preparing"
        optimizeSeconds = 0
        optimized = optimized - method
        val app = context.applicationContext
        val automatic = loadProtocolValues(preferences, method).cleared(method)
        scope.launch {
            val started = android.os.SystemClock.elapsedRealtime()
            val progress = launch {
                while (true) {
                    delay(500)
                    optimizeSeconds = ((android.os.SystemClock.elapsedRealtime() - started) / 1000L).toInt()
                    val status = withContext(Dispatchers.IO) {
                        if (stopRequested) Mobilebridge.cancelAetherNativeComparison()
                        Mobilebridge.aetherNativeComparisonStatus()
                    }
                    if (status.isNotBlank()) optimizeProgress = status
                }
            }
            val outcome = try {
                val raw = withContext(Dispatchers.IO) {
                    check(Mobilebridge.awaitRouteVerification(CLEANUP_WAIT_MS)) {
                        "The previous core is still closing. Try again in a moment."
                    }
                    ConnectionOptions.read(app).withProtocolValues(automatic).applyToBridge("both")
                    ProxyService.prepareUnderlyingNetwork(app)
                    if (stopRequested) null
                    else Mobilebridge.optimizeAetherProtocol(app.applicationInfo.nativeLibraryDir,
                        app.filesDir.canonicalPath, method, true)
                }
                if (raw == null) OptimizeOutcome(stopped = true) else parseOptimizeOutcome(raw, stopRequested)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                OptimizeOutcome(problem = e.message ?: "The test could not run", stopped = stopRequested)
            } finally {
                progress.cancel()
                optimizing = ""
                optimizeProgress = ""
                stopping = false
            }
            optimized = optimized + (method to if (!outcome.found) outcome else try {
                saveProtocolValues(preferences, method, automatic)
                settingsChanged(method)
                outcome
            } catch (e: Exception) {
                outcome.copy(found = false, problem = e.message ?: "The result could not be saved")
            })
        }
    }

    fun pin(preferences: SharedPreferences, method: String) {
        val outcome = optimized[method]?.takeIf { it.pinnable && !it.pinned } ?: return
        optimized = optimized + (method to try {
            saveProtocolValues(preferences, method, pinnedValues(loadProtocolValues(preferences, method), method, outcome))
            settingsChanged(method)
            outcome.copy(pinned = true)
        } catch (e: Exception) {
            outcome.copy(problem = e.message ?: "The values could not be saved")
        })
    }

    private fun settingsChanged(method: String) {
        forgetResults(method)
        revision++
    }

    fun valuesChanged(methods: List<String>) {
        methods.forEach { forgetResults(it) }
        revision++
    }

    fun forgetResults(method: String) {
        results = when {
            method == "psiphon" -> results.filterKeys { !it.startsWith("psiphon") }
            sharedMethod(method) -> results - setOf("balanced/auto", "fast/auto", "aether/auto")
            else -> results - "aether/$method"
        }
    }
}

internal data class OptimizeOutcome(
    val found: Boolean = false,
    val stopped: Boolean = false,
    val pinnable: Boolean = false,
    val pinned: Boolean = false,
    val route: String = "",
    val method: String = "",
    val settings: String = "",
    val latencyMs: Long = 0L,
    val downKiBs: Int = 0,
    val upKiBs: Int = 0,
    val values: Map<String, String> = emptyMap(),
    val report: String = "",
    val problem: String = ""
) {
    val summary: String get() = listOf(route, settings, "$latencyMs ms",
        if (downKiBs > 0 && upKiBs > 0) "$downKiBs KiB/s down, $upKiBs KiB/s up" else "speed not measured"
    ).filter { it.isNotBlank() }.joinToString(" · ")
}

private val shapedKeys = listOf("sni", "fingerprint", "fragment", "opener")

internal fun parseOptimizeOutcome(raw: String, stopped: Boolean): OptimizeOutcome {
    val json = JSONObject(raw)
    val report = json.optString("report")
    val values = json.optJSONObject("values")
    if (!json.optBoolean("found") || values == null) {
        val changed = report.lines().any { it.startsWith("Network or settings changed") }
        return OptimizeOutcome(stopped = stopped, report = report, problem = when {
            changed -> "The network changed during the test, so nothing was saved."
            stopped -> ""
            else -> "No setting opened a secure page on this network. Your settings are unchanged."
        })
    }
    return OptimizeOutcome(
        found = true, stopped = stopped, pinnable = json.optBoolean("pinnable"),
        route = json.optString("route"), method = json.optString("method"), settings = json.optString("settings"),
        latencyMs = json.optLong("latencyMs"), downKiBs = json.optInt("downKiBs"), upKiBs = json.optInt("upKiBs"),
        values = (shapedKeys + "mtu").associateWith { values.optString(it) }, report = report
    )
}

internal fun pinnedValues(current: ProtocolValues, method: String, outcome: OptimizeOutcome): ProtocolValues {
    var next = current.cleared(method)
    val keys = protocolFieldKeys(method)
    for (key in shapedKeys) if (key in keys) next = next.with(key, outcome.values[key].orEmpty().ifBlank { coreDefault(key) })
    mtuKey(if (sharedMethod(method)) outcome.method else method)?.let { next = next.with(it, outcome.values["mtu"].orEmpty()) }
    return next
}

private val progressStep = Regex("^Setting (\\d+) of up to (\\d+)")

internal fun optimizeFraction(status: String): Float? {
    val (step, total) = progressStep.find(status)?.destructured ?: return null
    return if (total.toInt() > 0) ((step.toInt() - 1f) / total.toInt()).coerceIn(0f, 1f) else null
}
