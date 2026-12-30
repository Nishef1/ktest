package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal data class ProtocolPingRow(
    val id: String,
    val label: String,
    val family: String,
    val mode: String,
    val method: String,
    val variant: String,
    val ipVersion: String,
    val status: String, // idle, verified, reachable, degraded, unreachable, unavailable
    val rttMs: Long,
    val detail: String,
    val verified: Boolean
)

private val protocolSortOptions = listOf(
    "ping" to "Ping",
    "status" to "Status",
    "name" to "Name",
    "family" to "Family"
)

private val protocolFamilyFilters = listOf("All", "WARP", "Mozilla", "Gool", "Psiphon", "Tor", "Lantern", "Smart", "Local")

private fun protocolStatusRank(status: String): Int = when (status) {
    "verified" -> 0
    "reachable" -> 1
    "degraded" -> 2
    "idle" -> 3
    "unreachable" -> 4
    "unavailable" -> 5
    else -> 6
}

internal fun sortProtocolRows(rows: List<ProtocolPingRow>, sortBy: String): List<ProtocolPingRow> =
    when (sortBy) {
        "ping" -> rows.sortedWith(
            compareBy<ProtocolPingRow>(
                { if (it.rttMs >= 0L) 0 else 1 },
                { if (it.rttMs >= 0L) it.rttMs else Long.MAX_VALUE },
                { protocolStatusRank(it.status) },
                { it.label.lowercase() }
            )
        )
        "name" -> rows.sortedBy { it.label.lowercase() }
        "family" -> rows.sortedWith(
            compareBy<ProtocolPingRow>(
                { it.family.lowercase() },
                { protocolStatusRank(it.status) },
                { if (it.rttMs >= 0L) it.rttMs else Long.MAX_VALUE },
                { it.label.lowercase() }
            )
        )
        else -> rows.sortedWith(
            compareBy<ProtocolPingRow>(
                { protocolStatusRank(it.status) },
                { if (it.rttMs >= 0L) it.rttMs else Long.MAX_VALUE },
                { it.label.lowercase() }
            )
        )
    }

private fun parseProtocolCatalog(raw: String): List<ProtocolPingRow> = runCatching {
    val entries = JSONObject(raw).getJSONArray("entries")
    (0 until entries.length()).map { i ->
        val item = entries.getJSONObject(i)
        ProtocolPingRow(
            id = item.optString("id"),
            label = item.optString("label"),
            family = item.optString("family"),
            mode = item.optString("mode"),
            method = item.optString("method"),
            variant = item.optString("variant"),
            ipVersion = item.optString("ip_version", "v4"),
            status = "idle",
            rttMs = -1L,
            detail = item.optString("note").ifBlank { "Tap Ping all to test" },
            verified = false
        )
    }
}.getOrElse { emptyList() }

private fun mergeProtocolStatus(
    catalog: List<ProtocolPingRow>,
    raw: String
): Pair<Boolean, Triple<Int, Int, List<ProtocolPingRow>>> {
    val obj = runCatching { JSONObject(raw) }.getOrNull()
        ?: return false to Triple(0, catalog.size, catalog)
    val running = obj.optBoolean("running")
    val done = obj.optInt("done")
    val total = obj.optInt("total").takeIf { it > 0 } ?: catalog.size
    val results = obj.optJSONArray("results")
    if (results == null || results.length() == 0) {
        return running to Triple(done, total, catalog)
    }
    val byId = HashMap<String, ProtocolPingRow>(results.length())
    for (i in 0 until results.length()) {
        val r = results.getJSONObject(i)
        val id = r.optString("id")
        if (id.isNotBlank()) {
            byId[id] = ProtocolPingRow(
                id = id,
                label = r.optString("label"),
                family = r.optString("family"),
                mode = r.optString("mode"),
                method = r.optString("method"),
                variant = r.optString("variant"),
                ipVersion = r.optString("ip_version", "v4"),
                status = r.optString("status", "unreachable"),
                rttMs = if (r.has("rtt_ms")) r.optLong("rtt_ms", -1L) else -1L,
                detail = r.optString("detail"),
                verified = r.optBoolean("verified")
            )
        }
    }
    val merged = catalog.map { base -> byId[base.id] ?: base }
    return running to Triple(done, total, merged)
}

/**
 * Full-height iOS Liquid-Glass sheet displaying every protocol + variant
 * together, pinging all of them concurrently via [Mobilebridge.pingAllProtocols],
 * and sorting/filtering live. Uses [WhileVisible] polling only while a ping run
 * is active so idle/backgrounded state causes zero CPU or radio wakeups.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun ProtocolPingSheet(
    activeMode: String,
    activeMethod: String,
    canPick: Boolean,
    onPick: (mode: String, method: String, sni: String?) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val privateDir = remember(context) { context.applicationContext.filesDir.canonicalPath }
    val nativeLibDir = remember(context) { context.applicationInfo.nativeLibraryDir }
    val scope = rememberCoroutineScope()
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass

    var catalog by remember { mutableStateOf<List<ProtocolPingRow>>(emptyList()) }
    var rows by remember { mutableStateOf<List<ProtocolPingRow>>(emptyList()) }
    var running by remember { mutableStateOf(false) }
    var verifyingId by remember { mutableStateOf("") }
    var verifyNote by remember { mutableStateOf("") }
    var verifyJob by remember { mutableStateOf<Job?>(null) }
    val savedSni = remember(context) { ConnectionOptions.read(context).sni }
    var doneCount by remember { mutableIntStateOf(0) }
    var totalCount by remember { mutableIntStateOf(0) }
    var pingError by remember { mutableStateOf("") }
    var sortBy by remember { mutableStateOf("ping") }
    var familyFilter by remember { mutableStateOf("All") }
    var autoStarted by remember { mutableStateOf(false) }

    fun applyStatus(base: List<ProtocolPingRow>, raw: String) {
        val (isRunning, triple) = mergeProtocolStatus(base, raw)
        running = isRunning
        doneCount = triple.first
        totalCount = triple.second
        rows = triple.third
    }

    fun startPingAll() {
        if (running) return
        pingError = ""
        running = true
        doneCount = 0
        totalCount = catalog.size
        scope.launch {
            try {
                val finalRaw = withContext(Dispatchers.IO) {
                    Mobilebridge.pingAllProtocols()
                }
                applyStatus(catalog, finalRaw)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                pingError = e.message ?: "Concurrent ping failed"
                running = false
            }
        }
    }

    fun stopPingAll() {
        Mobilebridge.cancelProtocolPing()
    }

    // Runs one real check and returns whether HTTPS actually came back through it.
    suspend fun verifyRow(row: ProtocolPingRow): Boolean {
        val result = withContext(Dispatchers.IO) {
            ConnectionOptions.read(context).applyToBridge("both")
            JSONObject(Mobilebridge.verifyProtocolReal(row.id, nativeLibDir, privateDir))
        }
        applyStatus(catalog, withContext(Dispatchers.IO) { Mobilebridge.protocolPingStatus() })
        val passed = result.optBoolean("verified")
        if (!passed) pingError = "${row.label}: ${result.optString("detail")}"
        return passed
    }

    fun verify(targets: List<ProtocolPingRow>) {
        if (running || verifyingId.isNotBlank() || !canPick) return
        pingError = ""
        verifyJob = scope.launch {
            var passed = 0
            try {
                for ((index, row) in targets.withIndex()) {
                    verifyingId = row.id
                    verifyNote = "Testing real HTTPS ${index + 1}/${targets.size}: ${row.label}…"
                    if (verifyRow(row)) passed++
                }
                verifyNote = "Real HTTPS passed for $passed of ${targets.size}."
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                pingError = e.message ?: "Real verification failed"
            } finally {
                verifyingId = ""
            }
        }
    }

    fun stopVerify() {
        verifyJob?.cancel()
        Mobilebridge.cancelProtocolPing()
    }

    fun verifyTop3() {
        val targets = sortProtocolRows(rows.filter { it.status == "reachable" || it.status == "degraded" }, "ping").take(3)
        if (targets.isEmpty()) pingError = "Run Ping all first to find reachable candidates."
        else verify(targets)
    }

    // Load full protocol catalog and any already-completed results once on open.
    LaunchedEffect(Unit) {
        val loadedCatalog = withContext(Dispatchers.IO) {
            parseProtocolCatalog(Mobilebridge.protocolPingCatalog())
        }
        catalog = loadedCatalog
        totalCount = loadedCatalog.size
        val existingRaw = withContext(Dispatchers.IO) {
            runCatching { Mobilebridge.protocolPingStatus() }.getOrDefault("")
        }
        applyStatus(loadedCatalog, existingRaw)
        val hasAnyResult = rows.any { it.status != "idle" }
        if (!autoStarted && !running && !hasAnyResult && loadedCatalog.isNotEmpty()) {
            autoStarted = true
            startPingAll()
        }
    }

    // Poll Go progress only while a ping run is active AND the app is visible.
    if (running) {
        WhileVisible {
            while (isActive && running) {
                val raw = try {
                    withContext(Dispatchers.IO) { Mobilebridge.protocolPingStatus() }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    ""
                }
                if (raw.isNotBlank()) applyStatus(catalog, raw)
                if (running) delay(350L)
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            if (running || verifyingId.isNotBlank()) Mobilebridge.cancelProtocolPing()
        }
    }

    val verifiedCount = rows.count { it.status == "verified" }
    val reachableCount = rows.count { it.status == "reachable" || it.status == "verified" }
    val visibleRows = remember(rows, sortBy, familyFilter) {
        val filtered = if (familyFilter == "All") rows else rows.filter { it.family == familyFilter }
        sortProtocolRows(filtered, sortBy)
    }

    ModalBottomSheet(
        onDismissRequest = {
            if (running) stopPingAll()
            onDismiss()
        },
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = if (isGlass) Color(0xEC101520) else colors.card,
        contentColor = colors.textPrimary,
        scrimColor = DesignTokens.scrim
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .heightIn(max = 720.dp)
                .padding(horizontal = DesignTokens.space18)
                .padding(bottom = 26.dp),
            verticalArrangement = Arrangement.spacedBy(DesignTokens.space12)
        ) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "All Protocols",
                        color = colors.textPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.semantics { heading() }
                    )
                    Text(
                        if (verifyingId.isNotBlank()) verifyNote
                        else if (running) "Pinging concurrently… $doneCount / $totalCount"
                        else if (rows.any { it.status != "idle" }) "$reachableCount reachable" + (if (verifiedCount > 0) " · $verifiedCount verified" else "") + " · tap Verify for real HTTPS check"
                        else "Ping = reachability · Verify = real HTTPS 204 through tunnel",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
                IconButton(onClick = {
                    if (running) stopPingAll()
                    onDismiss()
                }) {
                    Icon(KIcons.Close, "Close", tint = colors.textSecondary)
                }
            }

            if (running && totalCount > 0) {
                LinearProgressIndicator(
                    progress = { (doneCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().height(3.dp).clip(CircleShape),
                    color = colors.accent,
                    trackColor = colors.border
                )
            }

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(DesignTokens.space8),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (running || verifyingId.isNotBlank()) {
                    SecondaryButton(
                        text = "Stop",
                        onClick = { if (running) stopPingAll() else stopVerify() },
                        modifier = Modifier.weight(1f),
                        icon = KIcons.Close,
                        tint = colors.error
                    )
                } else {
                    PrimaryButton(
                        text = "Ping all",
                        onClick = { startPingAll() },
                        modifier = Modifier.weight(1f)
                    )
                    SecondaryButton(
                        text = "Verify top 3",
                        onClick = { verifyTop3() },
                        enabled = canPick && rows.any { it.status == "reachable" || it.status == "degraded" }
                    )
                }
            }

            if (pingError.isNotBlank()) {
                Note(pingError, Tone.Danger)
            } else if (!canPick) {
                Note("Disconnect to switch protocol. You can still ping and sort.", Tone.Warn)
            }

            Text("Picking a row selects its transport (and server name for named rows). Connect still chooses the best variant.",
                color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp)

            Segmented(protocolSortOptions, sortBy, { sortBy = it })

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                for (fam in protocolFamilyFilters) {
                    val active = familyFilter == fam
                    val shape = CircleShape
                    Box(
                        Modifier
                            .clip(shape)
                            .background(if (active) colors.accent.copy(alpha = 0.16f) else colors.surface.copy(alpha = if (isGlass) 0.7f else 1f))
                            .border(
                                DesignTokens.hairline,
                                if (active) colors.accent.copy(alpha = 0.5f) else colors.border,
                                shape
                            )
                            .clickable(role = Role.RadioButton) { familyFilter = fam }
                            .semantics { selected = active }
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            fam,
                            color = if (active) colors.accent else colors.textSecondary,
                            fontSize = 12.sp,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium
                        )
                    }
                }
            }

            Column(
                Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (visibleRows.isEmpty()) {
                    Note("No protocols match the current filter.")
                } else {
                    for (row in visibleRows) {
                        val sniChoice = row.variant.takeIf { row.method == "masque-h2" && '.' in it }
                        val isCurrent = row.mode == activeMode && row.method == activeMethod &&
                            (sniChoice == null || savedSni == "auto" || savedSni == sniChoice)
                        ProtocolPingItemRow(
                            row = row,
                            isCurrent = isCurrent,
                            enabled = canPick && verifyingId.isBlank(),
                            isVerifying = verifyingId == row.id,
                            isGlass = isGlass,
                            onVerify = { verify(listOf(row)) },
                            onClick = {
                                if (running) stopPingAll()
                                onPick(row.mode, row.method, sniChoice)
                                onDismiss()
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ProtocolPingItemRow(
    row: ProtocolPingRow,
    isCurrent: Boolean,
    enabled: Boolean,
    isVerifying: Boolean,
    isGlass: Boolean,
    onVerify: () -> Unit,
    onClick: () -> Unit
) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    val statusColor = when (row.status) {
        "verified" -> colors.connected
        "reachable" -> colors.accent
        "degraded" -> colors.probing
        "unreachable" -> colors.error
        "unavailable" -> colors.textSecondary.copy(alpha = 0.55f)
        else -> colors.textSecondary
    }
    val shape = RoundedCornerShape(if (isGlass) 20.dp else DesignTokens.radius14)
    val bg = when {
        isCurrent -> colors.connected.copy(alpha = 0.10f)
        isGlass -> colors.surface.copy(alpha = 0.72f)
        else -> colors.canvas
    }
    val borderColor = when {
        isCurrent -> colors.connected.copy(alpha = 0.45f)
        isGlass -> Color(0x2AFFFFFF)
        else -> colors.border
    }

    Row(
        Modifier
            .fillMaxWidth()
            .pressSpring(interaction, 0.98f)
            .clip(shape)
            .background(bg)
            .border(DesignTokens.hairline, borderColor, shape)
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick
            )
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(10.dp)
                .clip(CircleShape)
                .background(statusColor)
        )
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    row.label,
                    color = if (row.status == "unavailable") colors.textSecondary else colors.textPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (isCurrent) Tag("Active", colors.connected)
                else if (row.verified) Tag("Verified", colors.connected)
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Tag("${row.family} · ${row.ipVersion}", colors.textSecondary)
                Text(
                    row.detail,
                    color = colors.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        Column(
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(
                Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(statusColor.copy(alpha = 0.14f))
                    .padding(horizontal = 9.dp, vertical = 4.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    if (isVerifying) "Testing…" else if (row.rttMs >= 0L) "${row.rttMs} ms" else when (row.status) {
                        "idle" -> "—"
                        "unavailable" -> "N/A"
                        "unreachable" -> "Fail"
                        else -> "…"
                    },
                    color = statusColor,
                    fontSize = 11.sp,
                    fontFamily = K.mono,
                    fontWeight = FontWeight.SemiBold
                )
            }
            if (row.status != "unavailable" && enabled) {
                Text(
                    "Verify",
                    color = colors.accent,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(colors.accent.copy(alpha = 0.14f))
                        .clickable(role = Role.Button, onClick = onVerify)
                        .padding(horizontal = 9.dp, vertical = 3.dp)
                )
            }
        }
    }
}
