package com.nishef.ktest

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONArray
import org.json.JSONObject

internal data class CustomServer(val id: String, val name: String, val country: String, val detail: String, val address: String,
    val via: String = "", val protocol: String = "")

internal fun needsCore(server: CustomServer?): Boolean = server == null || (server.protocol != "ssh" && server.protocol != IKEV2)

internal const val MOZILLA_PING = "mozilla/"

internal data class ServerGroup(
    val id: String, val name: String, val url: String, val updated: Long, val skipped: Int, val servers: List<CustomServer>
)

internal fun parseServerGroups(raw: String): List<ServerGroup> {
    val groups = JSONArray(raw)
    return (0 until groups.length()).map { i ->
        val group = groups.getJSONObject(i)
        val servers = group.getJSONArray("servers")
        ServerGroup(group.getString("id"), group.getString("name"), group.optString("url"), group.optLong("updated"),
            group.optInt("skipped"), (0 until servers.length()).map { k ->
                val server = servers.getJSONObject(k)
                CustomServer(server.getString("id"), server.getString("name"), server.optString("country"),
                    server.optString("detail"), server.optString("address"), server.optString("via"), server.optString("protocol"))
            })
    }
}

internal fun parsePings(raw: String): Map<String, Long> = raw.split(',').mapNotNull { entry ->
    val (id, ms) = entry.split(':').takeIf { it.size == 2 } ?: return@mapNotNull null
    ms.toLongOrNull()?.let { id to it }
}.toMap()

internal fun agoText(seconds: Long): String = when {
    seconds < 60L -> "just now"
    seconds < 3600L -> "${seconds / 60L} min ago"
    seconds < 86_400L -> "${seconds / 3600L} h ago"
    else -> "${seconds / 86_400L} d ago"
}

internal fun groupSummary(group: ServerGroup, nowSeconds: Long): String = listOfNotNull(
    if (group.servers.size == 1) "1 server" else "${group.servers.size} servers",
    group.updated.takeIf { it > 0L && group.url.isNotBlank() }?.let { "updated ${agoText((nowSeconds - it).coerceAtLeast(0L))}" }
).joinToString(" · ")

internal fun sortedByPing(servers: List<CustomServer>, pings: Map<String, Long>): List<CustomServer> =
    servers.sortedBy { server -> pings[server.id]?.let { if (it > 0L) it else Long.MAX_VALUE } ?: (Long.MAX_VALUE - 1L) }

internal enum class PingRange { Fast, Medium, Slow, Failed }

internal fun pingRange(ms: Long): PingRange = when {
    ms <= 0L -> PingRange.Failed
    ms <= 800L -> PingRange.Fast
    ms <= 2000L -> PingRange.Medium
    else -> PingRange.Slow
}

internal fun serversToDelete(tested: List<String>, pings: Map<String, Long>): List<String> {
    val failed = tested.filter { (pings[it] ?: 0L) < 0L }
    return if (failed.size < tested.size) failed else emptyList()
}

internal fun testBatches(ids: List<String>): List<List<String>> {
    val (mozilla, own) = ids.partition { it.startsWith(MOZILLA_PING) }
    return own.chunked(16) + mozilla.chunked(16)
}

internal fun serverDetail(server: CustomServer, all: List<CustomServer>): String =
    if (server.via.isBlank()) server.detail else "${server.detail} · through ${chainTitle(server.via, all)}"

internal const val SERVER_MODE = "server"
internal const val AUTOMATIC_SERVER = "auto"

internal class ServersState(private val context: Context) {
    private val preferences = context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE)
    private val privateDir = context.filesDir.canonicalPath
    private val libraries = context.applicationInfo.nativeLibraryDir
    var groups by mutableStateOf<List<ServerGroup>>(emptyList())
    var loaded by mutableStateOf(false)
    var supported by mutableStateOf(true)
    var mozillaCountries by mutableStateOf<List<String>>(emptyList())
    var mozillaVia by mutableStateOf("")
    var pings by mutableStateOf(parsePings(preferences.getString("server_pings", "").orEmpty()))
    var failures by mutableStateOf<Map<String, String>>(emptyMap())
    var testing by mutableStateOf<Set<String>>(emptySet())
    var testDone by mutableIntStateOf(0)
    var testTotal by mutableIntStateOf(0)
    var updating by mutableStateOf<Set<String>>(emptySet())
    var adding by mutableStateOf(false)
    var error by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    var link by mutableStateOf("")
    var linkName by mutableStateOf("")
    var filter by mutableStateOf("")
    private var stopped = false
    private var autoUpdated = false

    val all: List<CustomServer> get() = groups.flatMap { it.servers }.distinctBy { it.id }

    fun find(id: String): CustomServer? = groups.firstNotNullOfOrNull { group -> group.servers.firstOrNull { it.id == id } }

    fun title(method: String): String = when {
        method == AUTOMATIC_SERVER || method.startsWith("$AUTOMATIC_SERVER:") -> "Automatic"
        else -> find(method)?.let { server -> server.name.ifBlank { server.address } } ?: "Choose a server"
    }

    fun subtitle(method: String): String = when {
        method == AUTOMATIC_SERVER -> "Best ping of your servers"
        method.startsWith("$AUTOMATIC_SERVER:") ->
            "Best ping · " + (groups.firstOrNull { it.id == method.substringAfter(':') }?.name ?: "deleted group")
        else -> find(method)?.let { serverDetail(it, all) } ?: "The chosen server was deleted"
    }

    fun usable(method: String): Boolean = when {
        method == AUTOMATIC_SERVER -> all.any { it.protocol != IKEV2 }
        method.startsWith("$AUTOMATIC_SERVER:") -> groups.any { it.id == method.substringAfter(':') && it.servers.any { server -> server.protocol != IKEV2 } }
        else -> find(method) != null
    }

    private suspend fun reload() {
        groups = withContext(Dispatchers.IO) { parseServerGroups(Mobilebridge.serverGroups(privateDir)) }
        loaded = true
    }

    private fun task(scope: CoroutineScope, fallback: String, work: suspend () -> Unit) {
        scope.launch {
            try {
                work()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: fallback
            }
        }
    }

    fun refresh(scope: CoroutineScope) = task(scope, "Your servers could not be read") {
        reload()
        withContext(Dispatchers.IO) {
            supported = Mobilebridge.customServersSupported(libraries)
            mozillaVia = Mobilebridge.mozillaChain(privateDir)
            mozillaCountries = runCatching {
                if (!JSONObject(Mobilebridge.mozillaStatus(privateDir)).optBoolean("signed_in")) emptyList() else {
                    val countries = JSONObject(Mobilebridge.mozillaCountries(privateDir)).getJSONArray("countries")
                    (0 until countries.length()).mapNotNull { countries.optJSONObject(it)?.optString("code")?.trim()?.uppercase() }
                        .filter { it.length == 2 }.distinct().sortedBy(::countryName)
                }
            }.getOrDefault(emptyList())
        }
        if (!autoUpdated && preferences.getBoolean("servers_auto_update", true)) {
            autoUpdated = true
            val due = System.currentTimeMillis() / 1000L - 12L * 3600L
            groups.filter { it.url.isNotBlank() && it.updated < due }.forEach { update(scope, it.id, quiet = true) }
        }
    }

    fun add(scope: CoroutineScope, text: String, name: String = "", group: String = "", onAdded: (String) -> Unit = {}) {
        if (adding) return
        adding = true
        error = null
        notice = null
        task(scope, "Nothing could be added") {
            try {
                val result = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.addServers(privateDir, text, name, group)) }
                reload()
                notice = changeText(result)
                onAdded(result.optString("group"))
                if (preferences.getBoolean("servers_test_after_update", false)) testGroup(scope, result.optString("group"))
            } finally {
                adding = false
            }
        }
    }

    fun addSsh(name: String, host: String, port: Long, user: String, password: String, key: String, onAdded: (String) -> Unit): String? =
        addForm(onAdded) { Mobilebridge.addSSHServer(privateDir, name, host, port, user, password, key) }

    fun addIkev2(
        name: String, host: String, user: String, password: String, shared: String, identity: String, certificate: String, onAdded: (String) -> Unit
    ): String? = addForm(onAdded) { Mobilebridge.addIKEv2Server(privateDir, name, host, user, password, shared, identity, certificate) }

    private fun addForm(onAdded: (String) -> Unit, work: () -> String): String? = try {
        val result = JSONObject(work())
        groups = parseServerGroups(Mobilebridge.serverGroups(privateDir))
        error = null
        notice = changeText(result)
        onAdded(result.optString("group"))
        null
    } catch (e: Exception) {
        e.message ?: "The server could not be added"
    }

    fun setChain(id: String, via: String): String? = change {
        Mobilebridge.setServerChain(privateDir, id, via)
        mozillaVia = Mobilebridge.mozillaChain(privateDir)
        pings = pings - id
    }

    fun renameServer(id: String, name: String): String? = change { Mobilebridge.renameServer(privateDir, id, name) }

    fun forgetIdentity(id: String): String? = change { Mobilebridge.forgetServerIdentity(privateDir, id) }

    fun ikev2Profile(id: String): String = Mobilebridge.ikev2Profile(privateDir, id)

    private fun changeText(result: JSONObject): String {
        val added = result.optInt("added")
        val skipped = result.optInt("skipped")
        val base = when (added) {
            0 -> "${result.optString("name")}: no new servers"
            1 -> "${result.optString("name")}: 1 new server"
            else -> "${result.optString("name")}: $added new servers"
        }
        return if (skipped > 0) "$base. Left out, type not supported: $skipped." else base
    }

    fun update(scope: CoroutineScope, group: String, quiet: Boolean = false) {
        if (group in updating) return
        updating = updating + group
        if (!quiet) {
            error = null
            notice = null
        }
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.updateSubscription(privateDir, group)) }
                reload()
                if (!quiet) notice = changeText(result)
                if (preferences.getBoolean("servers_test_after_update", false)) testGroup(scope, group)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!quiet) error = e.message ?: "The subscription could not be updated"
            } finally {
                updating = updating - group
            }
        }
    }

    fun updateAll(scope: CoroutineScope) = groups.filter { it.url.isNotBlank() }.forEach { update(scope, it.id) }

    fun addGroup(name: String): String? = change { Mobilebridge.addServerGroup(privateDir, name) }

    fun rename(group: String, name: String): String? = change { Mobilebridge.renameServerGroup(privateDir, group, name) }

    fun deleteGroup(group: String): String? = change { Mobilebridge.deleteServerGroup(privateDir, group) }

    fun deleteServer(group: String, server: String): String? = change { Mobilebridge.deleteServer(privateDir, group, server) }

    private fun change(work: () -> Unit): String? = try {
        work()
        groups = parseServerGroups(Mobilebridge.serverGroups(privateDir))
        null
    } catch (e: Exception) {
        (e.message ?: "The change could not be saved").also { error = it }
    }

    fun serverLink(id: String): String? = runCatching { Mobilebridge.serverLink(privateDir, id) }.getOrNull()

    private fun testGroup(scope: CoroutineScope, group: String) {
        test(scope, groups.firstOrNull { it.id == group }?.servers.orEmpty().map { it.id })
    }

    fun test(scope: CoroutineScope, ids: List<String>, onDone: () -> Unit = {}) {
        if (testing.isNotEmpty()) return
        if (ids.isEmpty()) {
            onDone()
            return
        }
        if (!supported && ids.any { !it.startsWith(MOZILLA_PING) && needsCore(find(it)) }) {
            error = "Your own servers need a 64-bit ARM phone. This device cannot run or test them."
            return
        }
        stopped = false
        error = null
        testDone = 0
        testTotal = ids.size
        testing = ids.take(16).toSet()
        pings = pings - ids.toSet()
        failures = failures - ids.toSet()
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val core = ConnectionOptions.read(context).core
                    runCatching { Mobilebridge.configureCore(core.json(), if (core.trustDevice) userCertificates() else "") }
                }
                for (batch in testBatches(ids)) {
                    if (stopped) break
                    testing = batch.toSet()
                    val results = withContext(Dispatchers.IO) {
                        if (batch.first().startsWith(MOZILLA_PING)) JSONArray(Mobilebridge.testMozillaLocations(privateDir,
                            batch.joinToString(",") { it.removePrefix(MOZILLA_PING) }))
                        else JSONArray(Mobilebridge.testServers(libraries, privateDir, batch.joinToString(",")))
                    }
                    val prefix = if (batch.first().startsWith(MOZILLA_PING)) MOZILLA_PING else ""
                    pings = pings + (0 until results.length()).associate { i ->
                        results.getJSONObject(i).let { prefix + it.getString("id") to it.getLong("ms") }
                    }.filterValues { it != 0L }
                    failures = failures + (0 until results.length()).mapNotNull { i ->
                        results.getJSONObject(i).let { result ->
                            result.optString("error").takeIf { result.getLong("ms") < 0L && it.isNotBlank() && it != "Timeout" }
                                ?.let { prefix + result.getString("id") to it }
                        }
                    }
                    testDone += batch.size
                }
                if (!stopped && preferences.getBoolean("servers_delete_failed", false)) deleteFailed(ids)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!stopped) error = e.message ?: "The servers could not be tested"
            } finally {
                testing = emptySet()
                val known = all.map { it.id }.toSet()
                preferences.edit().putString("server_pings",
                    pings.filterKeys { it in known || it.startsWith(MOZILLA_PING) }.entries.joinToString(",") { "${it.key}:${it.value}" }).apply()
            }
            if (!stopped) onDone()
        }
    }

    fun deleteFailed(ids: List<String>) {
        val failed = serversToDelete(ids, pings).toSet()
        for (group in groups) group.servers.filter { it.id in failed }.forEach { deleteServer(group.id, it.id) }
        if (failed.isNotEmpty()) notice = if (failed.size == 1) "1 server that did not answer was deleted"
            else "${failed.size} servers that did not answer were deleted"
    }

    fun stopTest() {
        stopped = true
        Mobilebridge.cancelServerTests()
    }
}
