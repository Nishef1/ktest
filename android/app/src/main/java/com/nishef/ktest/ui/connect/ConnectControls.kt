package com.nishef.ktest

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors

@Composable
internal fun ConnectControls(
    mode: ConnectionMode,
    method: String,
    state: LinkState,
    coverage: String,
    connectBlocked: Boolean,
    blockedReason: String,
    onCoverage: (String) -> Unit,
    onOpenProtocols: () -> Unit
) {
    val colors = LocalNoirColors.current
    val choosing = state == LinkState.Idle || state == LinkState.Unavailable
    Column(Modifier.fillMaxWidth().glassCard().padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(16.dp))
                .clickable(role = Role.Button, onClickLabel = "Choose protocol", onClick = onOpenProtocols)
                .padding(horizontal = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(KIcons.Shield, null, tint = colors.accent, modifier = Modifier.size(20.dp))
            Text(protocolTitle(mode, method), color = colors.textPrimary, fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f))
            if (choosing) Text("Change", color = colors.accent, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1)
            Icon(KIcons.ChevronRight, null, tint = colors.accent, modifier = Modifier.size(18.dp))
        }
        Segmented(listOf("vpn" to "Whole device (VPN)", "proxy" to "Proxy only"),
            normalizeCoverage(coverage), onCoverage, enabled = choosing && !connectBlocked)
        if (choosing && blockedReason.isNotBlank()) Note(blockedReason, Tone.Warn, Modifier.padding(horizontal = 4.dp))
    }
}
