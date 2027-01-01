package com.nishef.ktest

import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.NoirColors
import com.nishef.ktest.ui.theme.glassSurface
import com.nishef.ktest.ui.theme.groupedRow
import kotlinx.coroutines.CoroutineScope

internal const val FILTER_KTEST = "ktest"
internal const val FILTER_MOZILLA = "mozilla"

internal data class ServerRow(
    val key: String, val emoji: String, val title: String, val subtitle: String, val mode: String, val method: String,
    val item: ProtocolItem? = null, val group: String = "", val server: CustomServer? = null
)

internal fun protocolEmoji(mode: String): String = when (mode) {
    "balanced" -> "✨"
    "fast" -> "⚡"
    "aether" -> "☁️"
    "psiphon" -> "🌀"
    "tor" -> "🧅"
    "lantern" -> "🏮"
    "mozilla" -> "🦊"
    "sni-spoof" -> "🎭"
    else -> "🌐"
}

internal fun serverRows(
    filter: String, items: List<ProtocolItem>, mozillaCountries: List<String>, groups: List<ServerGroup>,
    pings: Map<String, Long>, sorted: Boolean
): List<ServerRow> = buildList {
    val everything = filter.isEmpty()
    if (everything && groups.any { group -> group.servers.any { it.protocol != IKEV2 } }) {
        add(ServerRow("auto", "✨", "Automatic", "Best ping · picked when you connect", SERVER_MODE, AUTOMATIC_SERVER))
    }
    if (everything || filter == FILTER_KTEST) items.forEach { item ->
        add(ServerRow(item.id, protocolEmoji(item.mode), item.title,
            if (item.mode == "aether") "WARP · ${item.detail}" else item.detail, item.mode, item.method, item))
    }
    if (everything || filter == FILTER_MOZILLA) {
        val mozilla = items.firstOrNull { it.mode == "mozilla" }
        if (mozilla != null) {
            if (filter == FILTER_MOZILLA) add(ServerRow(mozilla.id, "🦊", "Nearest", "Mozilla · auto pick", "mozilla", "auto", mozilla))
            val order = if (sorted) mozillaCountries.sortedBy { code ->
                pings[MOZILLA_PING + code]?.let { if (it > 0L) it else Long.MAX_VALUE } ?: (Long.MAX_VALUE - 1L)
            } else mozillaCountries
            order.forEach { code ->
                add(ServerRow("mozilla/$code", flagOf(code), countryName(code), "Mozilla", "mozilla", code, mozilla))
            }
        }
    }
    val seen = mutableSetOf<String>()
    val all = groups.flatMap { it.servers }
    val owned = mutableListOf<Pair<ServerGroup, CustomServer>>()
    for (group in groups) {
        if (!everything && filter != group.id) continue
        if (!everything && group.servers.any { it.protocol != IKEV2 }) {
            add(ServerRow("auto:${group.id}", "✨", "Automatic", "Best ping · picked when you connect", SERVER_MODE,
                "$AUTOMATIC_SERVER:${group.id}"))
        }
        group.servers.filter { seen.add(it.id) }.forEach { owned += group to it }
    }
    val home = owned.associate { (group, server) -> server.id to group.id }
    val servers = owned.map { it.second }
    for (server in if (sorted) sortedByPing(servers, pings) else servers) {
        add(ServerRow(server.id, flagOf(server.country.uppercase()), server.name.ifBlank { server.address },
            serverDetail(server, all), SERVER_MODE, server.id, group = home.getValue(server.id), server = server))
    }
}

internal fun rowSelected(row: ServerRow, mode: String, method: String, mozillaCountries: List<String>): Boolean = when {
    row.mode != mode -> false
    mode == "aether" || mode == SERVER_MODE -> row.method == method
    mode == "mozilla" && row.method == "auto" -> method !in mozillaCountries
    mode == "mozilla" -> row.method == method
    else -> true
}

internal fun clipboardText(context: Context): String =
    (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
        ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()

@Composable
internal fun ServersScreen(
    items: List<ProtocolItem>, servers: ServersState, protocols: ProtocolsState, scope: CoroutineScope,
    preferences: SharedPreferences, mode: String, method: String, connected: Boolean, protocolTests: Boolean, locked: String,
    bottomSpace: Dp, gutter: Dp, onSelect: (ServerRow) -> Unit, onOpen: (ProtocolItem) -> Unit, onSubscriptions: () -> Unit,
    onCopy: (String) -> Unit
) {
    val context = LocalContext.current
    val colors = LocalNoirColors.current
    val groups = servers.groups.filter { it.servers.isNotEmpty() || it.id == servers.filter }
    val filter = servers.filter.takeIf { chosen ->
        chosen.isEmpty() || chosen == FILTER_KTEST || (chosen == FILTER_MOZILLA && servers.mozillaCountries.isNotEmpty()) ||
            groups.any { it.id == chosen }
    }.orEmpty()
    var sorted by remember { mutableStateOf(preferences.getBoolean("servers_sort", true)) }
    val rows = remember(filter, items, servers.mozillaCountries, servers.groups, servers.pings, sorted) {
        serverRows(filter, items, servers.mozillaCountries, servers.groups, servers.pings, sorted)
    }
    val shownServers = rows.mapNotNull { it.server }
    var addOpen by remember { mutableStateOf(false) }
    var moreOpen by remember { mutableStateOf(false) }
    var form by remember { mutableStateOf<ServerForm?>(null) }
    var mozillaChain by remember { mutableStateOf(false) }
    var deletingFailed by remember { mutableStateOf(false) }
    val failed = serversToDelete(shownServers.map { it.id }, servers.pings)
    val busy = servers.testing.isNotEmpty() || protocols.busy
    val targetGroup = groups.firstOrNull { it.id == filter && it.url.isBlank() }?.id.orEmpty()
    val added: (String) -> Unit = { servers.filter = it }
    val shownTests = shownServers.filter { it.protocol != IKEV2 }.map { it.id } +
        rows.filter { it.mode == "mozilla" && it.method != "auto" }.map { MOZILLA_PING + it.method }

    LazyColumn(
        Modifier.fillMaxSize(), state = rememberLazyListState(),
        contentPadding = PaddingValues(start = gutter, end = gutter, top = 6.dp, bottom = bottomSpace)
    ) {
        item("title") {
            Row(Modifier.padding(start = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) { ScreenTitle("Servers", "") }
                Row(Modifier.height(48.dp).glassSurface(colors.clearGlass, CircleShape).padding(horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    PillAction(if (busy) KIcons.Close else KIcons.Bolt, if (busy) "Stop the test" else "Test latency") {
                        when {
                            servers.testing.isNotEmpty() -> servers.stopTest()
                            protocols.busy -> protocols.stop()
                            else -> {
                                val own = filter.isEmpty() || filter == FILTER_KTEST
                                val tested = if (own) items else if (filter == FILTER_MOZILLA) items.filter { it.mode == "mozilla" } else emptyList()
                                if (tested.isNotEmpty() && !protocolTests && shownTests.isEmpty()) {
                                    servers.error = "Disconnect to test KTest's own connections."
                                } else servers.test(scope, shownTests) {
                                    if (protocolTests) protocols.test(scope, context, preferences, tested)
                                }
                            }
                        }
                    }
                    PillAction(KIcons.Plus, "Add server") { addOpen = true }
                    PillAction(KIcons.More, "More") { moreOpen = true }
                }
            }
        }
        item("filters") {
            Row(Modifier.fillMaxWidth().padding(vertical = 10.dp).horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                val mozilla = servers.mozillaCountries.size
                FilterChip("All", items.size + mozilla + servers.all.size, filter.isEmpty()) { servers.filter = "" }
                FilterChip("KTest", items.size, filter == FILTER_KTEST) { servers.filter = FILTER_KTEST }
                if (mozilla > 0) FilterChip("Mozilla", mozilla + 1, filter == FILTER_MOZILLA) { servers.filter = FILTER_MOZILLA }
                groups.forEach { group -> FilterChip(group.name, group.servers.size, filter == group.id) { servers.filter = group.id } }
            }
        }
        item("notes") {
            Column(Modifier.padding(bottom = if (servers.error != null || servers.notice != null || busy || locked.isNotBlank() ||
                    servers.adding || servers.updating.isNotEmpty()) 10.dp else 0.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                servers.error?.let { Banner(it, Tone.Danger) { servers.error = null } }
                servers.notice?.let { Banner(it, Tone.Good) { servers.notice = null } }
                if (servers.testing.isNotEmpty()) Panel {
                    Text("Testing ${servers.testDone} of ${servers.testTotal}", color = colors.textPrimary, fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold)
                    LinearProgressIndicator(progress = { servers.testDone.toFloat() / servers.testTotal.coerceAtLeast(1) },
                        modifier = Modifier.fillMaxWidth(), color = colors.accent, trackColor = colors.surface)
                }
                if (servers.adding || servers.updating.isNotEmpty()) TestActivity("Getting servers", "Through the connection when it is on")
                ProtocolTestProgress(protocols)
                if (locked.isNotBlank() && !protocols.busy) Note(locked, Tone.Warn)
            }
        }
        if (rows.isEmpty()) item("empty") {
            Panel { Text("This group has no servers yet. Add one with +.", color = colors.textSecondary, fontSize = 15.sp) }
        }
        itemsIndexed(rows, key = { _, row -> row.key }) { index, row ->
            Box(Modifier.animateItem().groupedRow(index == 0, index == rows.lastIndex)) {
                ServerListRow(
                    row, rowSelected(row, mode, method, servers.mozillaCountries), connected,
                    result = row.item?.takeIf { row.key == it.id }?.let { protocols.results[it.id] },
                    ping = row.server?.let { servers.pings[it.id] } ?: servers.pings[MOZILLA_PING + row.method].takeIf { row.mode == "mozilla" },
                    failure = row.server?.let { servers.failures[it.id] } ?: servers.failures[MOZILLA_PING + row.method].takeIf { row.mode == "mozilla" },
                    testing = (row.server != null && row.server.id in servers.testing) ||
                        (row.mode == "mozilla" && MOZILLA_PING + row.method in servers.testing) ||
                        (row.item != null && row.key == row.item.id && protocols.testingId == row.item.id),
                    onSelect = { onSelect(row) }, onOpen = onOpen,
                    onTest = { servers.test(scope, listOf(it)) }, canTest = !busy,
                    onCopy = { id -> servers.serverLink(id)?.let { onCopy(it); servers.notice = "Server link copied" } },
                    onDelete = { id -> servers.deleteServer(row.group, id) }, servers = servers
                )
                if (index != rows.lastIndex) Box(Modifier.align(Alignment.BottomStart)) { RowSeparator(58.dp) }
            }
        }
    }
    if (addOpen) AddServerSheet(servers, scope, targetGroup, added, { addOpen = false; form = it },
        { addOpen = false; onSubscriptions() }, { addOpen = false })
    if (moreOpen) ServerListSheet(servers, scope, sorted, {
        sorted = !sorted
        preferences.edit().putBoolean("servers_sort", sorted).apply()
    }, if (busy) 0 else failed.size, shownServers.map { it.id }, onCopy, { moreOpen = false; deletingFailed = true },
        { moreOpen = false; mozillaChain = true }, { moreOpen = false })
    if (mozillaChain) ChainSheet("Mozilla", MOZILLA_CHAIN, servers.mozillaVia, servers.all, { servers.setChain(MOZILLA_CHAIN, it) },
        { mozillaChain = false })
    when (form) {
        ServerForm.Link -> TextDialog("Server link", "", "One or more links, a WireGuard file or a subscription address. VLESS, VMess, Trojan, Shadowsocks, SOCKS, WireGuard, SSH and IKEv2 work.",
            KeyboardType.Uri, false, "Add", { form = null }) { text ->
            if (text.isBlank()) "Paste or type a link first" else {
                servers.add(scope, text, group = targetGroup, onAdded = added)
                null
            }
        }
        ServerForm.Ssh -> SshDialog(servers, added) { form = null }
        ServerForm.Ikev2 -> Ikev2Dialog(servers, added) { form = null }
        null -> Unit
    }
    if (deletingFailed) ConfirmDialog(if (failed.size == 1) "Delete 1 server?" else "Delete ${failed.size} servers?",
        "They did not answer in the last test. A subscription brings its servers back when it updates.", "Delete",
        { deletingFailed = false }) { servers.deleteFailed(shownServers.map { it.id }) }
}

internal fun pingTone(ms: Long, colors: NoirColors): Color = when (pingRange(ms)) {
    PingRange.Fast -> colors.connected
    PingRange.Medium -> colors.pingMedium
    PingRange.Slow -> colors.pingSlow
    PingRange.Failed -> colors.error
}

@Composable
private fun PillAction(icon: ImageVector, label: String, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    Box(Modifier.size(width = 50.dp, height = 48.dp).pressSpring(interaction, 0.85f).clip(CircleShape)
        .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center) {
        Icon(icon, label, tint = LocalNoirColors.current.textPrimary, modifier = Modifier.size(25.dp))
    }
}

@Composable
private fun FilterChip(label: String, count: Int, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier.pressSpring(interaction, 0.94f).height(42.dp)
            .glassSurface(if (selected) colors.accentGlass else colors.clearGlass, CircleShape)
            .selectable(selected = selected, interactionSource = interaction, indication = null, role = Role.Tab, onClick = onClick)
            .padding(horizontal = 15.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)
    ) {
        Text(label.take(28), color = if (selected) colors.onAccent else colors.textPrimary, fontSize = 15.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium, maxLines = 1)
        Text("$count", color = if (selected) colors.onAccent.copy(alpha = 0.8f) else colors.textSecondary, fontSize = 13.sp, maxLines = 1)
    }
}

@Composable
private fun ServerListRow(
    row: ServerRow, selected: Boolean, connected: Boolean, result: TestResult?, ping: Long?, failure: String?, testing: Boolean,
    onSelect: () -> Unit, onOpen: (ProtocolItem) -> Unit, onTest: (String) -> Unit, canTest: Boolean,
    onCopy: (String) -> Unit, onDelete: (String) -> Unit, servers: ServersState
) {
    val colors = LocalNoirColors.current
    var menu by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf(false) }
    var chaining by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf<String?>(null) }
    Row(
        Modifier.fillMaxWidth().heightIn(min = 62.dp)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .padding(start = 15.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(30.dp), contentAlignment = Alignment.Center) { Text(row.emoji, fontSize = 23.sp, maxLines = 1) }
        Spacer(Modifier.width(13.dp))
        Column(Modifier.weight(1f)) {
            Text(row.title, color = colors.textPrimary, fontSize = 17.sp, lineHeight = 22.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val closed = result?.takeIf { it.ok }?.closed.orEmpty()
            val reason = failure.takeIf { ping != null && ping < 0L }
            Text(reason ?: if (closed.isEmpty()) row.subtitle else "Not fully open: ${closed.joinToString(", ")}",
                color = if (closed.isEmpty()) colors.textSecondary else colors.probing, fontSize = 13.sp, lineHeight = 18.sp,
                maxLines = if (reason != null) 3 else if (closed.isEmpty()) 1 else 2, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        when {
            testing -> CircularProgressIndicator(Modifier.size(16.dp), color = colors.accent, strokeWidth = 2.dp)
            ping != null -> Text(if (ping > 0L) "$ping ms" else if (failure != null) "Failed" else "Timeout", color = pingTone(ping, colors),
                fontSize = 15.sp, maxLines = 1)
            result != null -> Text(result.badge, color = when {
                result.skipped -> colors.textSecondary
                result.ok -> colors.connected
                else -> colors.error
            }, fontSize = 15.sp, maxLines = 1)
        }
        if (selected) {
            Spacer(Modifier.width(8.dp))
            Icon(KIcons.Check, if (connected) "Connected through this" else "Selected", tint = colors.accent, modifier = Modifier.size(22.dp))
        }
        if (row.item != null || row.server != null) Box {
            Box(
                Modifier.size(48.dp).clip(CircleShape)
                    .clickable(role = Role.Button) { if (row.item != null) onOpen(row.item) else menu = true }
                    .semantics { contentDescription = if (row.item != null) "${row.item.title} settings" else "${row.title} options" },
                contentAlignment = Alignment.Center
            ) {
                Box(Modifier.size(23.dp).border(1.6.dp, colors.accent, CircleShape), contentAlignment = Alignment.Center) {
                    Icon(KIcons.More, null, tint = colors.accent, modifier = Modifier.size(17.dp))
                }
            }
            if (row.server != null) GlassMenu(menu, { menu = false }) {
                if (row.server.protocol != IKEV2) {
                    MenuRow("Test latency", KIcons.Bolt, enabled = canTest) { menu = false; onTest(row.server.id) }
                    MenuRow("Chain", KIcons.Link) { menu = false; chaining = true }
                }
                MenuRow("Copy link", KIcons.Copy) { menu = false; onCopy(row.server.id) }
                MenuRow("Share as QR", KIcons.Qr) { menu = false; sharing = servers.serverLink(row.server.id) }
                MenuRow("Rename", KIcons.Pencil) { menu = false; renaming = true }
                if (row.server.protocol == "ssh") MenuRow("Forget identity", KIcons.Key) {
                    menu = false
                    if (servers.forgetIdentity(row.server.id) == null) servers.notice = "The next connection accepts the server's new identity"
                }
                MenuRow("Delete", KIcons.Close, danger = true) { menu = false; deleting = true }
            }
        } else Spacer(Modifier.width(8.dp))
    }
    if (row.server != null) {
        sharing?.let { QrSheet(row.title, it) { sharing = null } }
        if (chaining) ChainSheet(row.title, row.server.id, row.server.via, servers.all, { servers.setChain(row.server.id, it) }, { chaining = false })
        if (renaming) TextDialog("Name", row.title, "", KeyboardType.Text, true, "Save", { renaming = false }) { servers.renameServer(row.server.id, it) }
    }
    if (deleting && row.server != null) ConfirmDialog("Delete this server?", row.title, "Delete", { deleting = false }) { onDelete(row.server.id) }
}

@Composable
internal fun ProtocolTestProgress(state: ProtocolsState) {
    if (!state.testingAll) return
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(state.testingTitle, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text("${(state.testDone + 1).coerceAtMost(state.testTotal)} of ${state.testTotal} · ${state.elapsed} s", color = K.muted, fontSize = 13.sp)
            }
            TextButton(onClick = { state.skip() }, enabled = !state.skipping) { Text(if (state.skipping) "Skipping…" else "Skip") }
            TextButton(onClick = { state.stop() }) { Text("Stop") }
        }
        LinearProgressIndicator(
            progress = { if (state.testTotal > 0) state.testDone.toFloat() / state.testTotal else 0f },
            modifier = Modifier.fillMaxWidth(), color = K.cyan, trackColor = K.surfaceHigh
        )
        Note("One that does not answer in about a minute is passed over; Tor and Psiphon get a little longer.")
    }
}
