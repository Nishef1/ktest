package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.DesignTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

/**
 * Compact Noir badge showing the live closed-loop Auto-Connect stage, active
 * winning technique (e.g. "masque-h3 · STUN", "masque-h2 · chatgpt.com"),
 * and a one-tap "Switch Route" pill wired to [Mobilebridge.forceSwitchRoute].
 */
@Composable
internal fun AutoConnectBadge(active: Boolean) {
    val scope = rememberCoroutineScope()
    var snapshot by remember { mutableStateOf(JSONObject()) }
    var switching by remember { mutableStateOf(false) }
    var switchError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(active) {
        while (active) {
            snapshot = withContext(Dispatchers.IO) {
                runCatching { JSONObject(Mobilebridge.autoConnectStatus()) }.getOrDefault(JSONObject())
            }
            delay(2500)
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

    Panel(padding = DesignTokens.space12) {
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(DesignTokens.space8)
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    badgeText,
                    color = K.text,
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
                        color = K.muted,
                        fontSize = 11.sp,
                        fontFamily = K.mono,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Row(
                Modifier.clip(RoundedCornerShape(999.dp))
                    .background(K.surfaceHigh)
                    .border(1.dp, K.strokeStrong, RoundedCornerShape(999.dp))
                    .clickable(enabled = !switching, role = Role.Button) {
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
                    CircularProgressIndicator(Modifier.size(12.dp), color = K.cyan, strokeWidth = 1.5.dp)
                }
                Text(
                    if (switching) "Switching…" else "Switch Route",
                    color = K.cyan,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
        switchError?.let { Note(it, Tone.Danger) }
    }
}
