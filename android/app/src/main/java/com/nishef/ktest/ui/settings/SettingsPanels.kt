package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import mobilebridge.Mobilebridge
import androidx.compose.ui.text.style.TextOverflow

@Composable
internal fun PrivacyRow(icon: ImageVector, title: String, body: String) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = K.mint, modifier = Modifier.padding(top = 2.dp).size(18.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = K.text, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(body, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
internal fun AppMark(size: androidx.compose.ui.unit.Dp = 36.dp) {
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.3f)).background(K.cyan),
        contentAlignment = Alignment.Center
    ) { Icon(KIcons.Power, null, tint = Color.White, modifier = Modifier.size(size * 0.56f)) }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ManualDnsPanel(saved: String, editable: Boolean, canStart: () -> Boolean, onSave: (String) -> Unit) {
    var draft by androidx.compose.runtime.saveable.rememberSaveable(saved) { mutableStateOf(saved) }
    var error by remember(saved) { mutableStateOf<String?>(null) }
    val presets = listOf(
        "" to "Automatic",
        "1.1.1.1:53" to "Cloudflare",
        "1.1.1.2:53" to "Cloudflare malware block",
        "8.8.8.8:53" to "Google",
        "9.9.9.9:53" to "Quad9",
        "94.140.14.14:53" to "AdGuard (blocks ads)",
        "[2606:4700:4700::1111]:53" to "Cloudflare IPv6"
    )
    fun save(value: String) {
        if (!canStart()) return
        try {
            val normalized = Mobilebridge.validateDNSOverride(value)
            onSave(normalized)
            draft = normalized
            error = null
        } catch (e: Exception) {
            error = e.message ?: "Invalid DNS address"
        }
    }
    Panel {
        SectionLabel("Resolver")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            presets.forEach { (address, title) ->
                Chip(title, saved == address, { save(address) }, editable)
            }
        }
        KField(draft, { draft = it; error = null }, "Custom: IP or IP:port", enabled = editable, mono = true)
        if (draft != saved) PrimaryButton("Save DNS", { save(draft) }, enabled = editable)
        error?.let { Note(it, Tone.Warn) }
        Note("In WARP, Psiphon and Tor modes, DNS goes through the tunnel. AdGuard blocks ads and has no unfiltered backup.")
    }
}

@Composable
internal fun SettingsDestinationRow(title: String, detail: String, icon: ImageVector, tint: Color, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(32.dp).clip(RoundedCornerShape(8.dp)).background(tint), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = Color.White, modifier = Modifier.size(18.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(detail, color = K.muted, fontSize = 12.sp, maxLines = 1, lineHeight = 16.sp,
                overflow = TextOverflow.Ellipsis)
        }
        Icon(KIcons.ChevronRight, null, tint = K.faint, modifier = Modifier.size(18.dp))
    }
}

@Composable
internal fun SettingsBack(parent: String, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    Row(
        Modifier.heightIn(min = 44.dp)
            .pressSpring(interaction, 0.94f)
            .clip(RoundedCornerShape(999.dp))
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick)
            .padding(end = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(KIcons.ExpandMore, null, tint = K.cyan, modifier = Modifier.rotate(90f))
        Spacer(Modifier.width(4.dp))
        Text(parent, color = K.cyan, fontSize = 15.sp, fontWeight = FontWeight.Medium)
    }
}
