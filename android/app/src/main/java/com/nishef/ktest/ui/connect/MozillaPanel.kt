package com.nishef.ktest

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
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

@Composable
internal fun MozillaPanel(
    selectedCountry: String,
    onCountryChange: (String) -> Unit,
    enabled: Boolean,
    onReady: () -> Unit
) {
    val context = LocalContext.current
    val privateDir = remember(context) { context.applicationContext.filesDir.canonicalPath }
    val scope = rememberCoroutineScope()
    val colors = LocalNoirColors.current
    val prefs = remember(context) { context.getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE) }
    var viaFast by remember(prefs) { mutableStateOf(prefs.getBoolean("mozilla_via_fast", false)) }

    var status by remember { mutableStateOf<JSONObject?>(null) }
    var countries by remember { mutableStateOf<List<String>>(emptyList()) }
    var signInUrl by remember { mutableStateOf<String?>(null) }
    var finishing by remember { mutableStateOf(false) }
    var browserOpen by rememberSaveable { mutableStateOf(false) }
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

    fun begin(open: (String) -> Unit) {
        busy = true; err = ""; msg = ""
        scope.launch {
            try {
                val raw = withContext(Dispatchers.IO) { Mobilebridge.mozillaStartSignIn() }
                open(JSONObject(raw).getString("url"))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                err = e.message ?: "Could not start Firefox sign-in"
            } finally {
                busy = false
            }
        }
    }

    fun finish(callback: String) {
        if (finishing) return
        busy = true; finishing = true; err = ""; msg = ""
        scope.launch {
            try {
                val fresh = withContext(Dispatchers.IO) { Mobilebridge.mozillaFinishSignIn(privateDir, callback.trim()) }
                countries = parseCountries(withContext(Dispatchers.IO) {
                    runCatching { Mobilebridge.mozillaCountries(privateDir) }.getOrDefault("")
                })
                status = JSONObject(fresh)
                callbackInput = ""
                browserOpen = false
                if (enabled) onReady()
                msg = "Signed in. Mozilla is selected; tap Connect on the home screen."
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                err = e.message ?: "Sign-in could not be finished"
            } finally {
                busy = false
                finishing = false
            }
        }
    }

    signInUrl?.let { url ->
        FirefoxSignInDialog(url, onDismiss = { signInUrl = null }) { callback ->
            signInUrl = null
            finish(callback)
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
                IosSwitch(viaFast, { viaFast = it; prefs.edit().putBoolean("mozilla_via_fast", it).apply() }, enabled = enabled && !busy)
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
            Text("Free with a Firefox account. Sign in once and KTest does the rest.",
                color = colors.textSecondary, fontSize = 14.sp, lineHeight = 20.sp)
            if (finishing) {
                TestActivity("Finishing sign-in", "Getting your access pass and the server list")
            } else {
                PrimaryButton("Sign in with Firefox", { begin { signInUrl = it } }, enabled = enabled && !busy, busy = busy)
                MenuDisclosure("Use my browser instead", browserOpen, "For Google or Apple sign-in, or a saved login",
                    { browserOpen = !browserOpen }) {
                    SecondaryButton("Open the browser", {
                        begin { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(it))) }
                    }, Modifier.fillMaxWidth(), enabled = enabled && !busy, icon = KIcons.OpenInNew)
                    KField(callbackInput, { callbackInput = it }, "Address of the last page", enabled = enabled && !busy,
                        mono = true, supporting = "After signing in, copy the address of the page that says you are done.")
                    SecondaryButton("Finish sign-in", { finish(callbackInput) }, Modifier.fillMaxWidth(),
                        enabled = enabled && !busy && callbackInput.isNotBlank())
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
