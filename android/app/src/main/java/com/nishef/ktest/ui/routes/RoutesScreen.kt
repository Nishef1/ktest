package com.nishef.ktest

// Phase B2: Routes tab. Lives under ui/routes for organization but keeps
// package com.nishef.ktest (see ConnectPanels.kt header) so the existing
// internal panels and state classes need no import/visibility changes.
// The protocol tester sits above a segmented control holding the routing
// explanation, RouteTargetsPanel and SplitAppsPanel.

import android.content.SharedPreferences
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.CoroutineScope

@Composable
internal fun RoutesScreen(
    section: String, onSectionChange: (String) -> Unit,
    routeTargets: RouteTargetsState, scope: CoroutineScope, privateDir: String,
    targetsEditable: Boolean, canStart: () -> Boolean, caFingerprint: String,
    preferences: SharedPreferences,
    activeMode: String = "aether",
    activeMethod: String = "auto",
    onSelectProtocol: (mode: String, method: String, sni: String?) -> Unit = { _, _, _ -> }
) {
    var allProtocolsOpen by remember { mutableStateOf(false) }
    // Same saved-values mirror Settings used for SplitAppsPanel, so edits
    // saved here (or in the legacy Settings categories) are reflected live.
    var savedValues by remember(preferences) { mutableStateOf(preferences.all) }
    DisposableEffect(preferences) {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { prefs, _ ->
            savedValues = prefs.all
        }
        preferences.registerOnSharedPreferenceChangeListener(listener)
        savedValues = preferences.all
        onDispose { preferences.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    val saved = ConnectionOptions.from(savedValues)

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        ScreenTitle("Routes", "Routing rules and split tunneling.")
        Panel(padding = DesignTokens.space14, onClick = { allProtocolsOpen = true }) {
            val colors = LocalNoirColors.current
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Bolt, colors.accent, 36.dp)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "All protocols · Ping & sort",
                        color = colors.textPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        "Compare every protocol & variant concurrently",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
                Icon(
                    KIcons.ChevronRight,
                    null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
        Segmented(routesSections, section, onSectionChange)
        AnimatedContent(
            targetState = section,
            transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(120)) },
            label = "routesSection"
        ) { activeSection ->
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                when (activeSection) {
                    ROUTES_SECTION_TARGETS -> {
                        if (!targetsEditable) Note("Disconnect to edit targets.")
                        RouteTargetsPanel(routeTargets, scope, privateDir, targetsEditable, canStart,
                            caFingerprint)
                    }
                    ROUTES_SECTION_SPLIT -> {
                        if (!targetsEditable) Note("Disconnect to edit split rules.")
                        SplitAppsPanel(saved, targetsEditable, canStart, preferences)
                    }
                    else -> {
                        Panel {
                            val colors = LocalNoirColors.current
                            SectionLabel("How routes are chosen")
                            Text(
                                "Balanced and Fast pick a route for each destination while you browse and remember what worked on this network. Nothing has to be tested before connecting.",
                                color = colors.textSecondary,
                                fontSize = 13.sp,
                                lineHeight = 18.sp
                            )
                            Note(
                                if (targetsEditable) "In the tester above, Ping is a quick reachability check. Verify starts that tunnel on a temporary port and requests HTTPS with certificate checks."
                                else "Disconnect to verify a protocol in isolation.",
                                if (targetsEditable) Tone.Info else Tone.Warn
                            )
                        }
                    }
                }
            }
        }
    }
    if (allProtocolsOpen) {
        ProtocolPingSheet(
            activeMode = activeMode,
            activeMethod = activeMethod,
            canPick = targetsEditable,
            onPick = onSelectProtocol,
            onDismiss = { allProtocolsOpen = false }
        )
    }
}
