package com.nishef.ktest

// Phase B2 navigation taxonomy. Tab indices are the single source of truth
// for MainActivity's bottom bar / rail and page switch: Connect, Routes,
// Tools, Settings. Routes (1) is new; Tools moved 1 -> 2 and Settings
// 2 -> 3. Nothing persists a tab index, so no migration is needed.
internal const val TAB_CONNECT = 0
internal const val TAB_ROUTES = 1
internal const val TAB_TOOLS = 2
internal const val TAB_SETTINGS = 3

internal val appTabLabels = listOf("Connect", "Routes", "Tools", "Settings")

// Routes tab sections, selected with a segmented control. The string values
// are also the redirect targets used by Connect/Settings entry points.
internal const val ROUTES_SECTION_PLAN = "plan"
internal const val ROUTES_SECTION_TARGETS = "targets"
internal const val ROUTES_SECTION_SPLIT = "split"

internal val routesSections = listOf(
    ROUTES_SECTION_PLAN to "Route plan",
    ROUTES_SECTION_TARGETS to "Targets",
    ROUTES_SECTION_SPLIT to "Split apps"
)

/** Settings categories that now live in the Routes tab. Their category ints
 * (4 = split tunneling, 7 = route targets) are unchanged so saved/restored
 * settings state and search keep working; opening one redirects to the
 * matching Routes section instead of rendering inside Settings. */
internal fun routesSectionForCategory(category: Int): String? = when (category) {
    4 -> ROUTES_SECTION_SPLIT
    7 -> ROUTES_SECTION_TARGETS
    else -> null
}

/** Categorized Settings hub: group title to existing category ints, in
 * display order. Category meanings are unchanged (0 DNS, 1 Aether hub,
 * 2 WARP identities, 3 About, 4 split, 5 local proxy, 6 VPN status,
 * 7 route targets, 8 local certificate, 9 core integrity, 10..18 Aether
 * details under the Aether hub). The Appearance & App group additionally
 * hosts the theme switcher, which is not a category. */
internal val settingsHubGroups: List<Pair<String, List<Int>>> = listOf(
    "Core & Protocol" to listOf(1, 9),
    // Split tunneling (4) and route targets (7) live directly in the Routes tab;
    // omit duplicate redirect rows from the Settings hub (kept in search fallback).
    "Network & DNS" to listOf(0, 5, 6, 8),
    "Identity & Backup" to listOf(2),
    "Appearance & App" to listOf(3)
)

internal fun settingsParent(category: Int, fromSearch: Boolean, fromConnect: Boolean): Int =
    if ((category in 10..18 || category == 2) && !fromSearch && !fromConnect) 1 else -1

internal fun settingsDepth(category: Int): Int = when (category) {
    -1 -> 0
    2, in 10..18 -> 2
    else -> 1
}
