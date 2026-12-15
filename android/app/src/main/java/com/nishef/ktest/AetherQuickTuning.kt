package com.nishef.ktest

internal data class AetherQuickControls(val serverName: Boolean, val opener: Boolean)

internal fun aetherQuickControls(method: String): AetherQuickControls = when (method) {
    "masque-h3", "gool-h3", "mim-h3" -> AetherQuickControls(true, true)
    "auto", "masque-h2", "gool-h2", "mim-h2" -> AetherQuickControls(true, false)
    else -> AetherQuickControls(false, false)
}

internal data class AetherQuickValues(val sni: String, val opener: String) {
    fun withEdits(serverName: String?, h3Opener: String?) = AetherQuickValues(
        serverName?.lowercase()?.split(',')?.joinToString(",") { it.trim() }?.ifBlank { "auto" } ?: sni,
        h3Opener?.trim()?.lowercase()?.ifBlank { "auto" } ?: opener
    )
}

internal fun refreshAetherQuickDraft(draft: String, previous: String, saved: String): String =
    if (draft == previous) saved else draft
