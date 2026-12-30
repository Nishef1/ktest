package com.nishef.ktest

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

/**
 * Compact Firefox / Mozilla VPN control panel shown when mode == "mozilla".
 * Supports PKCE browser sign-in, Guardian ProxyPass status, server list refresh,
 * and exit country picking.
 */
@Composable
internal fun MozillaPanel(
    selectedCountry: String,
    onCountryChange: (String) -> Unit,
    enabled: Boolean
) {
    val context = LocalContext.current
    val privateDir = remember(context) { context.applicationContext.filesDir.canonicalPath }
    val scope = rememberCoroutineScope()
    val colors = LocalNoirColors.current
    val prefs = remember(context) { context.getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE) }
    var viaFast by remember(prefs) { mutableStateOf(prefs.getBoolean("mozilla_via_fast", false)) }

    var status by remember { mutableStateOf<JSONObject?>(null) }
    var countries by remember { mutableStateOf<List<String>>(emptyList()) }
    var awaitingCallback by remember { mutableStateOf(false) }
    var callbackInput by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf("") }
    var err by remember { mutableStateOf("") }

    fun parseCountries(raw: String): List<String> = runCatching {
        val arr = JSONObject(raw).getJSONArray("countries")
        (0 until arr.length()).mapNotNull { i ->
            arr.optJSONObject(i)?.optString("code")?.trim()?.uppercase()?.takeIf { it.length == 2 }
        }
    }.getOrElse { emptyList() }

    LaunchedEffect(privateDir) {
        withContext(Dispatchers.IO) {
            val s = runCatching { JSONObject(Mobilebridge.mozillaStatus(privateDir)) }.getOrNull()
            val c = parseCountries(runCatching { Mobilebridge.mozillaCountries(privateDir) }.getOrDefault(""))
            withContext(Dispatchers.Main) {
                status = s
                countries = c
            }
        }
    }

    val signedIn = status?.optBoolean("signed_in") == true
    val email = status?.optString("email").orEmpty()
    val passReady = status?.optBoolean("proxy_pass_ready") == true
    val quotaLimit = status?.optLong("quota_limit", 0L) ?: 0L
    val quotaLeft = status?.optLong("quota_remaining", 0L) ?: 0L
    val unlimited = status?.optBoolean("quota_unlimited") == true

    Panel {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            SectionLabel("Mozilla VPN")
            Tag(
                if (signedIn) (if (passReady) "Signed in" else "Refresh on connect") else "Account needed",
                if (signedIn) colors.connected else colors.probing
            )
        }

        if (signedIn) {
            if (email.isNotBlank()) KeyValue("Firefox account", email)
            val quotaText = when {
                unlimited -> "Unlimited"
                quotaLimit > 0L -> "${formatMozBytes(quotaLeft)} / ${formatMozBytes(quotaLimit)}"
                else -> "Checked on connect"
            }
            KeyValue("Monthly quota", quotaText, mono = true)
            CountryPicker(
                value = selectedCountry,
                onChange = onCountryChange,
                label = "Exit country",
                enabled = enabled && !busy,
                defaultValue = "auto",
                allowed = countries.takeIf { it.isNotEmpty() }
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Reach the edge through local Fast anti-DPI", color = colors.textPrimary, fontSize = 13.sp)
                    Text("For SNI filtering only. It cannot open a blocked edge IP, and sign-in does not use it.",
                        color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp)
                }
                Switch(
                    viaFast,
                    { viaFast = it; prefs.edit().putBoolean("mozilla_via_fast", it).apply() },
                    enabled = enabled && !busy,
                    colors = SwitchDefaults.colors(checkedThumbColor = K.bg, checkedTrackColor = K.mint,
                        uncheckedThumbColor = K.muted, uncheckedTrackColor = K.surfaceHigh, uncheckedBorderColor = K.strokeStrong)
                )
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SecondaryButton(
                    text = if (busy) "Refreshing…" else "Refresh servers",
                    onClick = {
                        busy = true; err = ""; msg = ""
                        scope.launch {
                            try {
                                val raw = withContext(Dispatchers.IO) { Mobilebridge.mozillaRefreshServers(privateDir) }
                                val list = parseCountries(raw)
                                countries = list
                                msg = if (list.isNotEmpty()) "Loaded ${list.size} countries." else "No servers returned."
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                err = e.message ?: "Server refresh failed"
                            } finally {
                                busy = false
                            }
                        }
                    },
                    modifier = Modifier.weight(1f),
                    enabled = enabled && !busy,
                    busy = busy
                )
                SecondaryButton(
                    text = "Sign out",
                    onClick = {
                        busy = true; err = ""; msg = ""
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { Mobilebridge.mozillaSignOut(privateDir) }
                                status = JSONObject().put("signed_in", false)
                                msg = "Signed out of Firefox account."
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                err = e.message ?: "Sign out failed"
                            } finally {
                                busy = false
                            }
                        }
                    },
                    enabled = enabled && !busy,
                    tint = colors.error
                )
            }
        } else {
            Text(
                "Sign in with a free Firefox account to mint a Guardian ProxyPass and connect via Mozilla HTTPS CONNECT (Firefox uTLS).",
                color = colors.textSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
            PrimaryButton(
                text = if (awaitingCallback) "Open Firefox login again" else "Sign in with Firefox",
                onClick = {
                    busy = true; err = ""; msg = ""
                    scope.launch {
                        try {
                            val raw = withContext(Dispatchers.IO) { Mobilebridge.mozillaStartSignIn() }
                            val url = JSONObject(raw).getString("url")
                            awaitingCallback = true
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                            msg = "After signing in, copy the final accounts.firefox.com/oauth/success URL (or code) and paste it below."
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            err = e.message ?: "Could not start Firefox sign-in"
                        } finally {
                            busy = false
                        }
                    }
                },
                enabled = enabled && !busy,
                busy = busy
            )
            if (awaitingCallback) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    KField(
                        value = callbackInput,
                        onValueChange = { callbackInput = it },
                        label = "Redirect URL or code",
                        enabled = enabled && !busy,
                        mono = true,
                        supporting = "Paste the full redirect URL containing code= and state="
                    )
                    SecondaryButton(
                        text = "Complete sign-in",
                        onClick = {
                            busy = true; err = ""; msg = ""
                            scope.launch {
                                try {
                                    val fresh = withContext(Dispatchers.IO) {
                                        Mobilebridge.mozillaFinishSignIn(privateDir, callbackInput.trim())
                                    }
                                    status = JSONObject(fresh)
                                    countries = parseCountries(withContext(Dispatchers.IO) {
                                        runCatching { Mobilebridge.mozillaCountries(privateDir) }.getOrDefault("")
                                    })
                                    awaitingCallback = false
                                    callbackInput = ""
                                    msg = "Firefox account connected."
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    err = e.message ?: "Sign-in completion failed"
                                } finally {
                                    busy = false
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = enabled && !busy && callbackInput.isNotBlank(),
                        busy = busy
                    )
                }
            }
        }

        if (err.isNotBlank()) Note(err, Tone.Danger)
        else if (msg.isNotBlank()) Note(msg, Tone.Good)
    }
}

private fun formatMozBytes(bytes: Long): String = when {
    bytes <= 0L -> "0 B"
    bytes < 1024L * 1024L -> "${bytes / 1024L} KB"
    bytes < 1024L * 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
}
