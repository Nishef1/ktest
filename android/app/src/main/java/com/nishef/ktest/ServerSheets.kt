package com.nishef.ktest

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val MOZILLA_CHAIN = "mozilla"

internal data class ChainChoice(val via: String, val title: String, val detail: String, val emoji: String)

internal val builtInChains = listOf(
    ChainChoice("mode:fast", "Fast", "Anti-DPI for this server only", "⚡"),
    ChainChoice("mode:aether/auto", "WARP", "Cloudflare first, then this server", "☁️"),
    ChainChoice("mode:psiphon/auto", "Psiphon", "Slower, hard to block", "🌀"),
    ChainChoice("mode:tor/auto", "Tor", "Slowest, hard to block", "🧅"),
    ChainChoice("mode:lantern/auto", "Lantern", "Free servers abroad", "🏮"),
    ChainChoice("mode:mozilla/auto", "Mozilla", "Needs a Mozilla sign-in", "🦊")
)

internal fun chainTitle(via: String, servers: List<CustomServer>): String = when {
    via.isBlank() -> ""
    via.startsWith("mode:") -> builtInChains.firstOrNull { it.via.substringBefore('/') == via.substringBefore('/') }?.title ?: "another connection"
    else -> servers.firstOrNull { it.id == via }?.let { it.name.ifBlank { it.address } } ?: "a deleted server"
}

internal fun chainChoices(id: String, servers: List<CustomServer>): List<ChainChoice> {
    val needsUdp = servers.firstOrNull { it.id == id }?.let { it.protocol == "wireguard" || it.detail.contains("mKCP") } == true
    val through = servers.associate { it.id to it.via }
    fun leadsBack(start: String): Boolean {
        var at = start
        repeat(8) {
            if (at == id) return true
            at = through[at].orEmpty()
        }
        return false
    }
    val modes = when {
        id == MOZILLA_CHAIN -> emptyList()
        needsUdp -> builtInChains.filter { it.via == "mode:aether/auto" || it.via == "mode:fast" }
        else -> builtInChains
    }
    return modes + servers.filter { it.id != id && it.protocol != IKEV2 && !(needsUdp && it.protocol == "ssh") && !leadsBack(it.id) }
        .map { ChainChoice(it.id, it.name.ifBlank { it.address }, it.detail, flagOf(it.country.uppercase())) }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun GlassSheet(title: String, onDismiss: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    val colors = LocalNoirColors.current
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = colors.sheet, shape = RoundedCornerShape(topStart = 34.dp, topEnd = 34.dp)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Text(title, color = colors.textPrimary, fontSize = 23.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(start = 6.dp))
            content()
        }
    }
}

@Composable
private fun SheetTile(label: String, icon: ImageVector, modifier: Modifier, enabled: Boolean = true, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val tint = if (enabled) colors.textPrimary else colors.textSecondary
    Column(modifier.clip(RoundedCornerShape(24.dp)).glassCard(RoundedCornerShape(24.dp)).clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .heightIn(min = 88.dp).padding(horizontal = 6.dp, vertical = 14.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(9.dp, Alignment.CenterVertically)) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(26.dp))
        Text(label, color = tint, fontSize = 14.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center)
    }
}

@Composable
private fun SheetRow(title: String, detail: String, icon: ImageVector, enabled: Boolean = true, danger: Boolean = false, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val tint = if (!enabled) colors.textSecondary else if (danger) colors.error else colors.textPrimary
    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).clickable(enabled = enabled, role = Role.Button, onClick = onClick)
        .padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(16.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = tint, fontSize = 17.sp, lineHeight = 22.sp)
            if (detail.isNotBlank()) Text(detail, color = colors.textSecondary, fontSize = 13.sp, lineHeight = 18.sp)
        }
        Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(20.dp))
    }
}

internal enum class ServerForm { Link, Ssh, Ikev2 }

@Composable
internal fun AddServerSheet(
    servers: ServersState, scope: CoroutineScope, group: String, onAdded: (String) -> Unit, onForm: (ServerForm) -> Unit,
    onSubscriptions: () -> Unit, onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalNoirColors.current
    fun add(text: String) {
        servers.add(scope, text, group = group, onAdded = onAdded)
        onDismiss()
    }
    val photo = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) scope.launch {
            val text = withContext(Dispatchers.Default) { readQr(context, uri) }
            if (text == null) {
                servers.error = "No QR code was found in this picture."
                onDismiss()
            } else add(text)
        }
    }
    val file = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) scope.launch {
            val text = withContext(Dispatchers.IO) { readSmallText(context, uri) }
            if (text.isNullOrBlank()) {
                servers.error = "This file is empty, too large or cannot be read."
                onDismiss()
            } else add(text)
        }
    }
    GlassSheet("Add server", onDismiss) {
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(26.dp)).background(colors.accent)
            .clickable(enabled = !servers.adding, role = Role.Button) { add(clipboardText(context)) }.padding(horizontal = 20.dp, vertical = 16.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Icon(KIcons.Copy, null, tint = colors.onAccent, modifier = Modifier.size(26.dp))
            Spacer(Modifier.width(18.dp))
            Column {
                Text("Paste", color = colors.onAccent, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                Text("Any link, WireGuard file or subscription you copied", color = colors.onAccent.copy(alpha = 0.85f), fontSize = 13.sp, lineHeight = 18.sp)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SheetTile("QR in a photo", KIcons.Qr, Modifier.weight(1f)) { photo.launch("image/*") }
            SheetTile("From a file", KIcons.Folder, Modifier.weight(1f)) { file.launch("*/*") }
            SheetTile("Type a link", KIcons.Pencil, Modifier.weight(1f)) { onForm(ServerForm.Link) }
        }
        SectionLabel("Your own server")
        RowGroup {
            SheetRow("Subscription", "One link that brings all the servers and keeps them fresh", KIcons.Cloud, onClick = onSubscriptions)
            GroupDivider(54.dp)
            SheetRow("WireGuard", "Choose the .conf file, or paste its text", KIcons.Shield) { file.launch("*/*") }
            GroupDivider(54.dp)
            SheetRow("SSH", "A server you can sign in to, with a password or a key", KIcons.Key) { onForm(ServerForm.Ssh) }
            GroupDivider(54.dp)
            SheetRow("IKEv2", "Runs in Android itself, for the whole phone", KIcons.Lock) { onForm(ServerForm.Ikev2) }
        }
    }
}

@Composable
internal fun ServerListSheet(
    servers: ServersState, scope: CoroutineScope, sorted: Boolean, onSort: () -> Unit, failed: Int, shown: List<String>,
    onCopy: (String) -> Unit, onDeleteFailed: () -> Unit, onMozillaChain: () -> Unit, onDismiss: () -> Unit
) {
    val context = LocalContext.current.applicationContext
    val preferences = remember(context) { context.getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE) }
    var core by remember { mutableStateOf(CoreOptions.parse(preferences.getString(CoreOptions.PREFERENCE, null))) }
    GlassSheet("Server list", onDismiss) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SheetTile("Update", KIcons.Refresh, Modifier.weight(1f), servers.groups.any { it.url.isNotBlank() }) { servers.updateAll(scope); onDismiss() }
            SheetTile(if (sorted) "Saved order" else "Fastest first", KIcons.UpDown, Modifier.weight(1f)) { onSort(); onDismiss() }
            SheetTile("Copy all links", KIcons.Copy, Modifier.weight(1f), shown.isNotEmpty()) {
                val links = shown.mapNotNull(servers::serverLink)
                onCopy(links.joinToString("\n"))
                servers.notice = if (links.size == 1) "1 server link copied" else "${links.size} server links copied"
                onDismiss()
            }
        }
        RowGroup {
            SwitchRow("Anti-DPI", "For all your own servers, from the next connection or test", core.antiDpi) {
                val next = core.copy(antiDpi = it)
                val problem = saveCoreOptions(context, core, next)
                if (problem == null) core = next else servers.error = problem
            }
        }
        if (servers.mozillaCountries.isNotEmpty()) {
            SectionLabel("Chain")
            RowGroup {
                val via = chainTitle(servers.mozillaVia, servers.all)
                SheetRow("Mozilla runs through", via.ifBlank { "Nothing, it connects directly" }, KIcons.Link, onClick = onMozillaChain)
            }
        }
        SectionLabel("Clean up")
        RowGroup {
            SheetRow("Servers that failed", if (failed == 0) "None" else if (failed == 1) "1 server" else "$failed servers", KIcons.Warning,
                enabled = failed > 0, danger = failed > 0, onClick = onDeleteFailed)
        }
    }
}

@Composable
internal fun ChainSheet(title: String, id: String, current: String, servers: List<CustomServer>, onChoose: (String) -> Unit, onDismiss: () -> Unit) {
    val colors = LocalNoirColors.current
    val choices = remember(id, servers) { chainChoices(id, servers) }
    GlassSheet("Chain", onDismiss) {
        Text("Traffic goes through the connection you pick here first, and leaves from $title.", color = colors.textSecondary, fontSize = 14.sp,
            lineHeight = 20.sp, modifier = Modifier.padding(horizontal = 6.dp))
        RowGroup {
            (listOf(ChainChoice("", "No chain", "Connects directly", "➡️")) + choices).forEachIndexed { index, choice ->
                if (index > 0) GroupDivider(58.dp)
                val selected = choice.via.substringBefore('/') == current.substringBefore('/')
                Row(Modifier.fillMaxWidth().heightIn(min = 58.dp).selectable(selected, role = Role.RadioButton) { onChoose(choice.via); onDismiss() }
                    .padding(horizontal = 15.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(choice.emoji, fontSize = 22.sp, maxLines = 1, modifier = Modifier.width(43.dp))
                    Column(Modifier.weight(1f)) {
                        Text(choice.title, color = colors.textPrimary, fontSize = 17.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(choice.detail, color = colors.textSecondary, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (selected) Icon(KIcons.Check, "Selected", tint = colors.accent, modifier = Modifier.size(22.dp))
                }
            }
        }
        if (choices.isEmpty()) Note("Add another server first. Then this one can run through it.")
    }
}

@Composable
private fun FormDialog(title: String, action: String, onDismiss: () -> Unit, onSave: () -> String?, content: @Composable ColumnScope.() -> Unit) {
    val colors = LocalNoirColors.current
    var problem by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = colors.sheet, shape = RoundedCornerShape(26.dp),
        modifier = Modifier.imePadding(),
        properties = DialogProperties(dismissOnClickOutside = false, decorFitsSystemWindows = false),
        title = { Text(title, fontSize = 19.sp, fontWeight = FontWeight.SemiBold) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                problem?.let { Note(it.replaceFirstChar(Char::uppercase), Tone.Danger) }
                content()
            }
        },
        confirmButton = {
            TextButton(onClick = {
                problem = onSave()
                if (problem == null) onDismiss()
            }) { Text(action, fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
internal fun SshDialog(servers: ServersState, onAdded: (String) -> Unit, onDismiss: () -> Unit) {
    var host by rememberSaveable { mutableStateOf("") }
    var port by rememberSaveable { mutableStateOf("22") }
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    FormDialog("SSH server", "Add", onDismiss, {
        val number = port.toLongOrNull()
        if (host.isBlank()) "Enter the server's address" else if (number == null || number !in 1L..65535L) "The port must be between 1 and 65535"
        else servers.addSsh(name, host, number, user, password, key, onAdded)
    }) {
        KField(host, { host = it }, "Address", singleLine = true, keyboardType = KeyboardType.Uri)
        KField(port, { port = it }, "Port", singleLine = true, keyboardType = KeyboardType.Number)
        KField(user, { user = it }, "Username", singleLine = true, keyboardType = KeyboardType.Email)
        KField(password, { password = it }, if (key.isBlank()) "Password" else "Key passphrase, if it has one", singleLine = true, keyboardType = KeyboardType.Password)
        KField(key, { key = it }, "Private key (optional)", singleLine = false, keyboardType = KeyboardType.Ascii, minLines = 2)
        KField(name, { name = it }, "Name (optional)", singleLine = true, keyboardType = KeyboardType.Text)
        Note("SSH carries TCP. Calls and games that need UDP do not work through it.")
    }
}

@Composable
internal fun Ikev2Dialog(servers: ServersState, onAdded: (String) -> Unit, onDismiss: () -> Unit) {
    var host by rememberSaveable { mutableStateOf("") }
    var shared by rememberSaveable { mutableStateOf(false) }
    var user by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var identity by rememberSaveable { mutableStateOf("") }
    var certificate by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    FormDialog("IKEv2 server", "Add", onDismiss, {
        if (host.isBlank()) "Enter the server's address"
        else servers.addIkev2(name, host, if (shared) "" else user, if (shared) "" else password, if (shared) secret else "", identity,
            if (shared) "" else certificate, onAdded)
    }) {
        KField(host, { host = it }, "Address", singleLine = true, keyboardType = KeyboardType.Uri)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Chip("Username", !shared, { shared = false })
            Chip("Shared key", shared, { shared = true })
        }
        if (shared) KField(secret, { secret = it }, "Shared key", singleLine = true, keyboardType = KeyboardType.Password)
        else {
            KField(user, { user = it }, "Username", singleLine = true, keyboardType = KeyboardType.Email)
            KField(password, { password = it }, "Password", singleLine = true, keyboardType = KeyboardType.Password)
            KField(certificate, { certificate = it }, "Server's CA certificate (optional)", singleLine = false, keyboardType = KeyboardType.Ascii, minLines = 2)
        }
        KField(identity, { identity = it }, "Local ID (optional)", singleLine = true, keyboardType = KeyboardType.Email)
        KField(name, { name = it }, "Name (optional)", singleLine = true, keyboardType = KeyboardType.Text)
        Note("Android runs IKEv2 itself for the whole phone. Chains, routing rules and sharing do not apply to it.")
    }
}

@Composable
internal fun QrSheet(title: String, link: String, onDismiss: () -> Unit) {
    GlassSheet(title, onDismiss) {
        QrImage(link, "QR code of $title")
        Note("Whoever scans this can use the server.", Tone.Warn)
    }
}
