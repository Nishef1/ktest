package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal const val SHARED_EXIT_COUNTRY = "aether_exit_country"

internal fun routesWithSharedCountry(routes: String, country: String): String {
    if (country.isBlank()) return routes
    return runCatching { JSONObject(routes).put("exit_country", country).toString() }.getOrDefault(routes)
}

@Composable
internal fun SharedExitCountryPanel(preferences: SharedPreferences, enabled: Boolean, onChanged: () -> Unit) {
    var country by remember { mutableStateOf(preferences.getString(SHARED_EXIT_COUNTRY, "").orEmpty()) }
    var error by remember { mutableStateOf("") }
    Panel {
        SectionLabel("Exit country for all WARP protocols")
        CountryPicker(country, { picked ->
            try {
                if (picked.isNotBlank()) Mobilebridge.normalizeAetherRouteSettings(
                    routesWithSharedCountry("{}", picked), "auto", 10808L, 10809L)
                preferences.edit().putString(SHARED_EXIT_COUNTRY, picked).apply()
                country = picked
                error = ""
                onChanged()
            } catch (e: Exception) {
                error = e.message ?: "Invalid country"
            }
        }, "Accept only this country", enabled, defaultValue = "", allowPolicy = true,
            automaticDetail = "Any country is accepted")
        Note("A country set on one protocol wins over this one. WARP cannot be moved: other exits are refused, " +
            "so connecting can fail. HTTP/3 also tries a Psiphon helper in a single chosen country.")
        if (error.isNotBlank()) Note(error, Tone.Danger)
    }
}
