package com.nishef.ktest

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import com.nishef.ktest.ui.theme.Motion

@Composable
internal fun ConnectControls(
    mode: ConnectionMode,
    method: String,
    state: LinkState,
    look: ConnectLook,
    coverage: String,
    connectBlocked: Boolean,
    blockedReason: String,
    onCoverage: (String) -> Unit,
    onPower: () -> Unit,
    onOpenProtocols: () -> Unit
) {
    val colors = LocalNoirColors.current
    val choosing = state == LinkState.Idle || state == LinkState.Unavailable
    Column(Modifier.fillMaxWidth()) {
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
            Text("Change", color = colors.accent, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1)
            Icon(KIcons.ChevronRight, null, tint = colors.accent, modifier = Modifier.size(18.dp))
        }
        AnimatedVisibility(
            choosing,
            enter = expandVertically(Motion.smooth()) + fadeIn(Motion.smooth()),
            exit = shrinkVertically(Motion.smooth()) + fadeOut(Motion.smooth(0.2f))
        ) {
            Column(Modifier.fillMaxWidth().padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Segmented(listOf("vpn" to "Whole device (VPN)", "proxy" to "Proxy only"),
                    normalizeCoverage(coverage), onCoverage, enabled = !connectBlocked)
                if (blockedReason.isNotBlank()) Note(blockedReason, Tone.Warn, Modifier.padding(horizontal = 4.dp))
            }
        }
        Box(Modifier.padding(top = 8.dp)) {
            ConnectButton(state, look.failed, look.verifying, connectBlocked, look.title, onPower)
        }
    }
}
