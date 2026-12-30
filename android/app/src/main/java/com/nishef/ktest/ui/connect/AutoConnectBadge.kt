package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

/**
 * Compact read-only status strip showing the detected firewall profile and
 * active transport selected by the connection launcher.
 *
 * Uses [WhileVisible] polling and backs off to 10s once stably connected so
 * idle/backgrounded state causes zero battery drain.
 */
@Composable
internal fun AutoConnectBadge(active: Boolean) {
    val colors = LocalNoirColors.current
    var snapshot by remember { mutableStateOf(JSONObject()) }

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
    if (winner.isBlank() && stage.isBlank() && firewall.isBlank()) return

    val badgeText = when {
        winner.isNotBlank() -> winner
        stage.isNotBlank() -> stage.replace('_', ' ')
        else -> firewall
    }
    val subtitle = listOfNotNull(
        firewall.takeIf { it.isNotBlank() && it != badgeText },
        snapshot.optString("message").takeIf { it.isNotBlank() && it != winner }
    ).joinToString(" · ")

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
        }
    }
}
