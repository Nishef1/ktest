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
