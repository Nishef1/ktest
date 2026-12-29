package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

/**
 * Compact theme-aware pill showing the live closed-loop Auto-Connect stage,
 * active winning technique (e.g. "masque-h3 · STUN"), and a one-tap
 * "Switch" glass capsule wired to [Mobilebridge.forceSwitchRoute].
 */
@Composable
internal fun AutoConnectBadge(active: Boolean) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val scope = rememberCoroutineScope()
    var snapshot by remember { mutableStateOf(JSONObject()) }
    var switching by remember { mutableStateOf(false) }
    var switchError by remember { mutableStateOf<String?>(null) }

    // Battery-friendly: pause completely when backgrounded/screen off via
    // WhileVisible, and slow down to 10s once stably connected.
    if (active) {
        WhileVisible {
            while (true) {
                val fresh = withContext(Dispatchers.IO) {
                    runCatching { JSONObject(Mobilebridge.autoConnectStatus()) }.getOrDefault(JSONObject())
                }
                snapshot = fresh
                val st = fresh.optString("stage").trim()
                delay(if (st == "connected") 10_000L else 2_000L)
            }
        }
    }

    val winner = snapshot.optString("winner").trim()
    val stage = snapshot.optString("stage").trim()
    val firewall = snapshot.optString("firewall").trim()
    val badgeText = when {
        winner.isNotBlank() -> winner
        stage.isNotBlank() -> stage.replace('_', ' ')
        else -> "Auto-Connect ready"
    }
    val switchInteraction = remember { MutableInteractionSource() }

    Panel(padding = DesignTokens.space12) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(DesignTokens.space10)
        ) {
            Box(Modifier.size(8.dp).clip(CircleShape).background(colors.connected))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    badgeText,
                    color = colors.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val subtitle = listOfNotNull(
                    firewall.takeIf { it.isNotBlank() },
                    snapshot.optString("message").takeIf { it.isNotBlank() && it != winner }
                ).joinToString(" · ")
                if (subtitle.isNotBlank()) {
                    Text(
                        subtitle,
                        color = colors.textSecondary,
                        fontSize = 11.sp,
                        fontFamily = K.mono,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Row(
                Modifier.pressSpring(switchInteraction, 0.94f)
                    .clip(CircleShape)
                    .background(if (isGlass) colors.accent.copy(alpha = 0.16f) else colors.surface)
                    .border(
                        DesignTokens.hairline,
                        if (isGlass) Color(0x40FFFFFF) else colors.border,
                        CircleShape
                    )
                    .clickable(
                        interactionSource = switchInteraction,
                        indication = null,
                        enabled = !switching,
                        role = Role.Button
                    ) {
                        switching = true
                        switchError = null
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { Mobilebridge.forceSwitchRoute() }
                                snapshot = withContext(Dispatchers.IO) {
                                    runCatching { JSONObject(Mobilebridge.autoConnectStatus()) }.getOrDefault(JSONObject())
                                }
                            } catch (e: Exception) {
                                switchError = e.message ?: "Route switch failed"
                            } finally {
                                switching = false
                            }
                        }
                    }
                    .padding(horizontal = DesignTokens.space12, vertical = DesignTokens.space6),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (switching) {
                    CircularProgressIndicator(Modifier.size(12.dp), color = colors.accent, strokeWidth = 1.5.dp)
                }
                Text(
                    if (switching) "Switching…" else "Switch",
                    color = colors.accent,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
        switchError?.let { Note(it, Tone.Danger) }
    }
}
