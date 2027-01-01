package com.nishef.ktest

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.Motion
import com.nishef.ktest.ui.theme.glassSurface
import kotlinx.coroutines.CoroutineScope

@Composable
internal fun SubscriptionsScreen(servers: ServersState, scope: CoroutineScope, onCopy: (String) -> Unit, onShow: (String) -> Unit) {
    val context = LocalContext.current
    val colors = LocalNoirColors.current
    var options by rememberSaveable { mutableStateOf(false) }
    var naming by rememberSaveable { mutableStateOf(false) }
    val groups = servers.groups.filter { it.id != "manual" || it.servers.isNotEmpty() }
    fun add(text: String) {
        servers.add(scope, text, servers.linkName.trim()) {
            servers.link = ""
            servers.linkName = ""
        }
    }
    fun paste() {
        val copied = clipboardText(context).take(4096)
        if (copied.isBlank()) servers.error = "The clipboard is empty. Copy a subscription link first."
        else {
            servers.link = copied
            add(copied)
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.padding(start = 4.dp)) { ScreenTitle("Subscriptions", "") }
        Row(
            Modifier.fillMaxWidth().heightIn(min = 60.dp).glassSurface(colors.card, CircleShape).padding(start = 20.dp, end = 7.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.weight(1f)) {
                if (servers.link.isEmpty()) Text("Subscription link", color = colors.textSecondary, fontSize = 17.sp)
                BasicTextField(servers.link, { servers.link = it }, Modifier.fillMaxWidth()
                    .semantics { contentDescription = "Subscription link" }, singleLine = true,
                    textStyle = TextStyle(color = colors.textPrimary, fontSize = 17.sp), cursorBrush = SolidColor(colors.accent),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { if (servers.link.isNotBlank()) add(servers.link) }))
            }
            Spacer(Modifier.width(10.dp))
            val interaction = remember { MutableInteractionSource() }
            Box(
                Modifier.pressSpring(interaction, 0.93f).heightIn(min = 46.dp).glassSurface(colors.accentGlass, CircleShape)
                    .clickable(interactionSource = interaction, indication = null, enabled = !servers.adding, role = Role.Button) { paste() }
                    .padding(horizontal = 18.dp),
                contentAlignment = Alignment.Center
            ) {
                if (servers.adding) CircularProgressIndicator(Modifier.size(18.dp), color = colors.onAccent, strokeWidth = 2.dp)
                else Text("Paste", color = colors.onAccent, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
        }
        GlassPill("More options", trailing = KIcons.ExpandMore, turned = options) { options = !options }
        AnimatedVisibility(options, enter = expandVertically(Motion.bouncy()) + fadeIn(Motion.smooth()),
            exit = shrinkVertically(Motion.smooth()) + fadeOut(Motion.smooth(0.2f))) {
            Panel {
                KField(servers.linkName, { servers.linkName = it }, "Name (optional)")
                Note("A subscription, or server links themselves, can be pasted above. VLESS, VMess, Trojan, Shadowsocks and SOCKS work; Hysteria and WireGuard links are left out.")
            }
        }
        servers.error?.let { Banner(it, Tone.Danger) { servers.error = null } }
        servers.notice?.let { Banner(it, Tone.Good) { servers.notice = null } }
        if (!servers.supported) Note("Your own servers need a 64-bit ARM phone. This device can save them but cannot connect to them.", Tone.Warn)
        Row(Modifier.fillMaxWidth().padding(start = 4.dp, top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Your subscriptions", color = colors.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f).semantics { heading() })
            if (groups.any { it.url.isNotBlank() }) GlassPill("Update all", leading = KIcons.Refresh) { servers.updateAll(scope) }
        }
        if (servers.loaded && groups.isEmpty()) Panel {
            Text("Nothing here yet", color = colors.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Text("Copy a subscription link and tap Paste. Its servers show up in the Servers tab.",
                color = colors.textSecondary, fontSize = 14.sp, lineHeight = 20.sp)
        }
        groups.forEach { group ->
            GroupCard(group, servers, scope, onCopy, onShow)
        }
        GlassPill("New group", leading = KIcons.Plus) { naming = true }
    }
    if (naming) TextDialog("New group", "", "Keeps server links you add yourself together.", KeyboardType.Text, true, "Create",
        { naming = false }) { servers.addGroup(it) }
}

@Composable
private fun GlassPill(label: String, leading: ImageVector? = null, trailing: ImageVector? = null, turned: Boolean = false, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val interaction = remember { MutableInteractionSource() }
    val turn by animateFloatAsState(if (turned) 180f else 0f, Motion.bouncy(), label = "pill")
    Row(
        Modifier.pressSpring(interaction, 0.95f).heightIn(min = 46.dp).glassSurface(colors.clearGlass, CircleShape)
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        leading?.let { Icon(it, null, tint = colors.textPrimary, modifier = Modifier.size(18.dp)) }
        Text(label, color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
        trailing?.let { Icon(it, null, tint = colors.textPrimary, modifier = Modifier.size(20.dp).graphicsLayer { rotationZ = turn }) }
    }
}

@Composable
private fun GroupCard(group: ServerGroup, servers: ServersState, scope: CoroutineScope, onCopy: (String) -> Unit, onShow: (String) -> Unit) {
    val context = LocalContext.current
    val colors = LocalNoirColors.current
    var open by rememberSaveable(group.id) { mutableStateOf(false) }
    var renaming by rememberSaveable(group.id) { mutableStateOf(false) }
    var deleting by rememberSaveable(group.id) { mutableStateOf(false) }
    val turn by animateFloatAsState(if (open) 180f else 0f, Motion.bouncy(), label = "group")
    Column(Modifier.fillMaxWidth().glassCard()) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 68.dp).clickable(role = Role.Button) { open = !open }
                .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(if (group.url.isBlank()) KIcons.Servers else KIcons.Cloud, null, tint = colors.textSecondary, modifier = Modifier.size(24.dp))
            Spacer(Modifier.width(13.dp))
            Column(Modifier.weight(1f)) {
                Text(group.name, color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.Medium, maxLines = 1,
                    overflow = TextOverflow.Ellipsis)
                Text(groupSummary(group, System.currentTimeMillis() / 1000L), color = colors.textSecondary, fontSize = 13.sp)
            }
            if (group.url.isNotBlank()) Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                if (group.id in servers.updating) CircularProgressIndicator(Modifier.size(20.dp), color = colors.accent, strokeWidth = 2.dp)
                else IconButton({ servers.update(scope, group.id) }) {
                    Icon(KIcons.Refresh, "Update ${group.name}", tint = colors.textPrimary, modifier = Modifier.size(23.dp))
                }
            }
            Icon(KIcons.ExpandMore, if (open) "Hide actions" else "Show actions", tint = colors.textSecondary,
                modifier = Modifier.size(24.dp).graphicsLayer { rotationZ = turn })
        }
        AnimatedVisibility(open, enter = expandVertically(Motion.bouncy()) + fadeIn(Motion.smooth()),
            exit = shrinkVertically(Motion.smooth()) + fadeOut(Motion.smooth(0.2f))) {
            Column {
                if (group.skipped > 0) Box(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                    Note("Left out because this type is not supported: ${group.skipped}")
                }
                GroupAction("Show servers", KIcons.Servers) { onShow(group.id) }
                GroupAction("Test latency", KIcons.Bolt, enabled = servers.testing.isEmpty() && group.servers.isNotEmpty()) {
                    servers.test(scope, group.servers.map { it.id })
                    onShow(group.id)
                }
                if (group.url.isNotBlank()) GroupAction("Copy subscription link", KIcons.Copy) { onCopy(group.url); servers.notice = "Subscription link copied" }
                else GroupAction("Paste server links here", KIcons.Plus, enabled = !servers.adding) {
                    servers.add(scope, clipboardText(context), group = group.id)
                }
                if (group.id != "manual") GroupAction("Rename", KIcons.Tune) { renaming = true }
                GroupAction("Delete", KIcons.Close, danger = true) { deleting = true }
            }
        }
    }
    if (renaming) TextDialog("Rename", group.name, "", KeyboardType.Text, true, "Save", { renaming = false }) { servers.rename(group.id, it) }
    if (deleting) ConfirmDialog("Delete ${group.name}?", "Servers deleted with it: ${group.servers.size}", "Delete", { deleting = false }) {
        servers.deleteGroup(group.id)
    }
}

@Composable
private fun GroupAction(label: String, icon: ImageVector, danger: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    RowSeparator(53.dp)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(0.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .graphicsLayer { alpha = if (enabled) 1f else 0.5f }.padding(horizontal = 18.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, null, tint = if (danger) colors.error else colors.accent, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(15.dp))
        Text(label, color = if (danger) colors.error else colors.textPrimary, fontSize = 16.sp)
    }
}
