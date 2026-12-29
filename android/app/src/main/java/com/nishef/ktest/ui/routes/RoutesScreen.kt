package com.nishef.ktest

// Phase B2: Routes tab. Lives under ui/routes for organization but keeps
// package com.nishef.ktest (see ConnectPanels.kt header) so the existing
// internal panels and state classes need no import/visibility changes.
// This screen only consolidates the pre-existing RoutePlanPanel (was on
// Connect), RouteTargetsPanel (was Settings category 7) and SplitAppsPanel
// (was Settings category 4) behind a segmented control; their internals,
// state objects and preference keys are untouched.

import android.content.SharedPreferences
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope

@Composable
internal fun RoutesScreen(
    section: String, onSectionChange: (String) -> Unit,
    routePlan: RoutePlanState, connected: Boolean, connecting: Boolean,
    canTestRoutes: Boolean, onTestRoutes: () -> Unit, onCancelRouteTest: () -> Unit,
    planApplicable: Boolean,
    routeTargets: RouteTargetsState, scope: CoroutineScope, privateDir: String,
    targetsEditable: Boolean, canStart: () -> Boolean, caFingerprint: String,
    onTargetsChanged: () -> Unit,
    preferences: SharedPreferences
) {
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
                            caFingerprint, onTargetsChanged)
                    }
                    ROUTES_SECTION_SPLIT -> {
                        if (!targetsEditable) Note("Disconnect to edit split rules.")
                        SplitAppsPanel(saved, targetsEditable, canStart, preferences)
                    }
                    else -> {
                        if (!planApplicable) {
                            Note("Route tests run on Balanced/Fast with IPv4 + IPv6. Saved results remain below.")
                        }
                        RoutePlanPanel(routePlan, connected, connecting,
                            canTestRoutes, onTestRoutes, onCancelRouteTest)
                    }
                }
            }
        }
    }
}
