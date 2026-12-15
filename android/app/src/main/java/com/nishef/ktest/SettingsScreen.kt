package com.nishef.ktest

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal class SettingsState(preferences: android.content.SharedPreferences) {
    val tls = AetherTlsState(preferences)
    val identity = AetherIdentityState()
    private val initial = ConnectionOptions.from(preferences.all)
    var savedSocksPort by mutableStateOf(initial.socksPort.toString())
    var savedHttpPort by mutableStateOf(initial.httpPort.toString())
    var socksPort by mutableStateOf(savedSocksPort)
    var httpPort by mutableStateOf(savedHttpPort)
    var portError by mutableStateOf<String?>(null)
    var portSaved by mutableStateOf(false)
    val connectionTaskBusy: Boolean get() = tls.busy || identity.busy || caBusy
    var checkingUpdates by mutableStateOf(false)
    var update by mutableStateOf<UpdateInfo?>(null)
    var bundleBusy by mutableStateOf(false)
    var bundle by mutableStateOf<JSONObject?>(null)
    var bundleError by mutableStateOf<String?>(null)
    var caBusy by mutableStateOf(false)
    var caReport by mutableStateOf<JSONObject?>(null)
    var caError by mutableStateOf<String?>(null)
    var caMessage by mutableStateOf<String?>(null)
    var caTrust by mutableStateOf<LocalCaTrust.Result?>(null)
    var caTrustBusy by mutableStateOf(false)
    var frontingEnabled by mutableStateOf(false)
}

private data class Notice(val name: String, val detail: String, val license: String, val url: String)

private val notices = listOf(
    Notice("ByeDPI v0.17.3", "hufrea · local anti-DPI strategies shared with desktop", "MIT",
        "https://github.com/hufrea/byedpi/tree/v0.17.3"),
    Notice("Xray v26.12.15", "patterniha / PattNG fork · ARMv8 TUN and TLS fragmentation", "MPL-2.0",
        "https://github.com/patterniha/Xray-core/releases/tag/v26.12.15"),
    Notice("Aether ${Mobilebridge.aetherCoreVersion()}", "patterniha source · MASQUE / WireGuard / Tor / Psiphon core", "AGPL-3.0",
        "https://github.com/patterniha/Aether/releases/tag/${Mobilebridge.aetherCoreVersion()}"),
    Notice("psiphon-tunnel-core", "CluvexStudio fork, shirokhorshid @ 83aa73b", "GPL-3.0",
        "https://github.com/CluvexStudio/psiphon-tunnel-core/tree/83aa73b9b982e7421e00117f5b0c5aceb5dda452"),
    Notice("lyrebird", "Tor Project pluggable transports @ fc105a0", "BSD",
        "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tree/fc105a03c0e0acc2479301c361c012ffed359c43"),
    Notice("hev-socks5-tunnel 2.21.0", "heiher upstream · revision used by PattNG P81", "MIT",
        "https://github.com/heiher/hev-socks5-tunnel/releases/tag/2.21.0"),
    Notice("KTest", "Go connection core and this app", "Source", "https://github.com/Nishef1/ktest")
)

@Composable
internal fun SettingsScreen(
    s: SettingsState, scope: CoroutineScope, nativeLibraryDir: String,
    routeTargets: RouteTargetsState, targetsEditable: Boolean, canStart: () -> Boolean, manualTesting: Boolean, onTargetsChanged: () -> Unit,
    active: ActiveConnectionSettings?, coreStatus: JSONObject, serviceState: String,
    onRefreshCore: () -> Unit,
    vpn: JSONObject, vpnServiceState: String, ipv6RouteInstalled: Boolean, vpnError: String?,
    openUrl: (String) -> Unit,
    category: Int, shapingEntry: String, fromConnectTuning: Boolean, onCategoryChange: (Int) -> Unit
) {
    val context = LocalContext.current.applicationContext
    val privateDir = remember(context) { context.filesDir.canonicalPath }
    val preferences = remember(context) { context.getSharedPreferences("ktest_android", android.content.Context.MODE_PRIVATE) }

    val exportCert = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri ->
        if (uri != null && !s.caBusy) {
            s.caBusy = true
            s.caError = null
            s.caMessage = null
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val pem = Mobilebridge.frontCAPublicPEM(privateDir)
                        val output = context.contentResolver.openOutputStream(uri)
                            ?: error("Android could not open the selected certificate file")
                        output.use { it.write(pem.toByteArray(Charsets.US_ASCII)) }
                    }
                    s.caMessage = "Public CA saved. Install it manually from Android Settings; private key was not exported."
                } catch (e: Exception) {
                    s.caError = e.message ?: "Unable to export the public certificate"
                } finally {
                    s.caBusy = false
                }
            }
        }
    }
    LaunchedEffect(privateDir) {
        s.frontingEnabled = preferences.getBoolean("fronting_opt_in", false)
        s.caTrustBusy = true
        s.caError = null
        s.caTrust = null
        try {
            s.caReport = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.frontCAStatus(privateDir)) }
            if (s.caReport?.optString("state") == "ready") {
                s.caTrust = withContext(Dispatchers.IO) { LocalCaTrust.inspect(privateDir) }
            }
        } catch (e: Exception) {
            s.caError = e.message ?: "Could not inspect local CA"
        } finally {
            s.caTrustBusy = false
        }
    }

    var search by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
    var fromSearch by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
    val categoryState = rememberSaveableStateHolder()
    val currentCategory by rememberUpdatedState(category)
    val layoutSign = if (LocalLayoutDirection.current == LayoutDirection.Rtl) -1 else 1
    var savedValues by remember(preferences) { mutableStateOf(preferences.all) }
    val saved = ConnectionOptions.from(savedValues)
    LaunchedEffect(saved.goolExitLoc, saved.aetherRoutes) {
        s.tls.refreshExternalCountrySettings(saved)
    }
    DisposableEffect(preferences) {
        val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { prefs, _ ->
            savedValues = prefs.all
        }
        preferences.registerOnSharedPreferenceChangeListener(listener)
        savedValues = preferences.all
        onDispose { preferences.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    var savedSocksPort by s::savedSocksPort
    var savedHttpPort by s::savedHttpPort
    var socksPort by s::socksPort
    var httpPort by s::httpPort
    var portError by s::portError
    var portSaved by s::portSaved

    AnimatedContent(
        targetState = category, modifier = Modifier.fillMaxSize(), label = "settings destination",
        transitionSpec = {
            val direction = if (settingsDepth(targetState) >= settingsDepth(initialState)) layoutSign else -layoutSign
            (fadeIn(tween(180)) + slideInHorizontally(tween(210)) { direction * it / 12 }) togetherWith
                (fadeOut(tween(130)) + slideOutHorizontally(tween(170)) { -direction * it / 16 })
        }
    ) { visibleCategory ->
    categoryState.SaveableStateProvider("scroll-$visibleCategory") {
    val category = visibleCategory
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        val destinations = listOf(
            SettingsDestination(0, "DNS", saved.dns.ifBlank { "Automatic resolver" }, KIcons.Globe),
            SettingsDestination(4, "Split tunneling", "Apps, domains, IP rules and Iran routing", KIcons.Route),
            SettingsDestination(5, "Local proxy", "SOCKS5 $savedSocksPort · HTTP $savedHttpPort", KIcons.Route),
            SettingsDestination(6, "VPN status", "Packet adapter and active session", KIcons.Shield),
            SettingsDestination(1, "Aether", "Core ${Mobilebridge.aetherCoreVersion()} · transport settings", KIcons.Chip),
            SettingsDestination(7, "Route targets", "Routing tests and destination preferences", KIcons.Route),
            SettingsDestination(8, "Local certificate", "Optional domain fronting", KIcons.Key),
            SettingsDestination(2, "WARP identities", "Registration, backup and recovery", KIcons.Key),
            SettingsDestination(9, "Core integrity", "Verify native executables", KIcons.Shield),
            SettingsDestination(3, "About & updates", "Version, privacy and licenses", KIcons.Info)
        )
        val aetherDestinations = listOf(
            SettingsDestination(10, "SNI, fingerprint & fragmentation", "Connection shaping · Off / Auto / Manual", KIcons.Lock),
            SettingsDestination(11, "Gool location", "Exit country and NAT64", KIcons.Globe),
            SettingsDestination(12, "HTTP/3", "Handshake helper and opener", KIcons.Route),
            SettingsDestination(13, "Exit policies", "Country by transport and recheck interval", KIcons.Globe),
            SettingsDestination(14, "Endpoints", "Manual transport peers", KIcons.Route),
            SettingsDestination(15, "Tunnel MTU", "Packet size · automatic or manual", KIcons.Chip),
            SettingsDestination(16, "Advanced TLS / ECH", "Encryption and handshake options", KIcons.Lock),
            SettingsDestination(17, "H2 upstream", "Optional SOCKS5 or HTTP proxy", KIcons.Route),
            SettingsDestination(18, "Connection optimization", if (s.tls.busy) "Test in progress · open to view" else "Quick / deep scans and saved routes", KIcons.Wrench)
        )
        fun navigate(next: Int, searchResult: Boolean = false) {
            if (category != currentCategory) return
            fromSearch = searchResult
            onCategoryChange(next)
        }
        fun back() {
            if (category == -1) search = ""
            else navigate(settingsParent(category, fromSearch, fromConnectTuning))
        }
        if (category == -1 || category == 1) {
            if (category == 1) {
                SettingsBack(if (search.isNotBlank()) "Search results" else "Settings") { back() }
                ScreenTitle("Aether", "Connection quality and transport preferences")
                val policy = aetherRouteValues(s.tls.savedRoutes)?.optString("anti_dpi").orEmpty().ifBlank { "auto" }
                Panel {
                    SectionLabel("Connection profile")
                    KeyValue("Packaged core", Mobilebridge.aetherCoreVersion())
                    KeyValue("Saved shaping policy", policy.replaceFirstChar { it.uppercase() })
                    if (s.tls.dirty) Note("Unsaved changes · open a setting to save or discard.", Tone.Warn)
                }
                Panel {
                    SectionLabel("Connection essentials")
                    val essentials = aetherDestinations.filter { it.id in 10..12 }
                    essentials.forEachIndexed { index, item ->
                        SettingsDestinationRow(item) { navigate(item.id) }
                        if (index < essentials.lastIndex) Hairline()
                    }
                }
                Panel {
                    SectionLabel("Advanced transport")
                    val advanced = aetherDestinations.filter { it.id in 13..17 }
                    advanced.forEachIndexed { index, item ->
                        SettingsDestinationRow(item) { navigate(item.id) }
                        if (index < advanced.lastIndex) Hairline()
                    }
                }
                SettingsDestinationGroup("Identity & testing", listOf(
                    destinations.first { it.id == 2 }, aetherDestinations.first { it.id == 18 })) { navigate(it) }
            } else {
                ScreenTitle("Settings", "Connection preferences and app information")
                KField(search, { search = it }, "Find a setting")
                if (search.isNotBlank()) {
                    val terms = search.trim().split(Regex("\\s+"))
                    val matches = (destinations + aetherDestinations).filter { item ->
                        val searchable = item.title + " " + item.detail + if (item.id in 10..18 || item.id == 2) " Aether" else ""
                        terms.all { searchable.contains(it, ignoreCase = true) }
                    }
                    if (matches.isEmpty()) Note("No matching settings. Try DNS, SNI, MTU, or split tunneling.")
                    else Panel { matches.forEachIndexed { index, item ->
                        SettingsDestinationRow(item.copy(detail = (if (item.id in 10..18 || item.id == 2) "Aether · " else "") + item.detail)) {
                            navigate(item.id, searchResult = true)
                        }
                        if (index < matches.lastIndex) Hairline()
                    } }
                    SecondaryButton("Clear search", { search = "" }, Modifier.fillMaxWidth())
                } else {
                    fun items(vararg ids: Int) = ids.map { id -> destinations.first { it.id == id } }
                    SettingsDestinationGroup("Connection", items(1, 0, 4, 5, 8)) { navigate(it) }
                    SettingsDestinationGroup("Status & diagnostics", items(6, 7, 9)) { navigate(it) }
                    SettingsDestinationGroup("App", items(3)) { navigate(it) }
                }
            }
        } else {
            val destination = (destinations + aetherDestinations).firstOrNull { it.id == category }
            val inAether = category in 10..18 || category == 2
            val parent = when {
                fromConnectTuning -> "Connect"
                fromSearch -> "Search results"
                inAether -> "Aether"
                else -> "Settings"
            }
            SettingsBack(parent) { back() }
            if (inAether) Text("Settings / Aether", color = K.cyan, fontSize = 12.sp)
            ScreenTitle(destination?.title ?: "Settings", destination?.detail.orEmpty())
            if (!targetsEditable && category != 3 && category != 6 && category != 9) {
                Note("Disconnect before changing connection settings.")
            }
        }
        if (category == 0) categoryState.SaveableStateProvider(0) {
        ManualDnsPanel(saved.dns, targetsEditable, canStart) { value ->
            preferences.edit().putString("dns_override", value).apply()
        }
        }
        if (category == 4) categoryState.SaveableStateProvider(4) {
            SplitAppsPanel(saved, targetsEditable, canStart, preferences)
        }
        if (category == 5) categoryState.SaveableStateProvider(5) {
        Panel {
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Route, K.cyan)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Local proxy ports", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text("Saved: SOCKS5 $savedSocksPort · HTTP $savedHttpPort", color = K.muted, fontSize = 12.sp)
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                KField(socksPort, { socksPort = it; portSaved = false }, "SOCKS5 port",
                    enabled = targetsEditable, mono = true, keyboardType = androidx.compose.ui.text.input.KeyboardType.Number)
                KField(httpPort, { httpPort = it; portSaved = false }, "HTTP port",
                    enabled = targetsEditable, mono = true, keyboardType = androidx.compose.ui.text.input.KeyboardType.Number)
                SecondaryButton("Save ports", {
                    if (!canStart()) return@SecondaryButton
                    val socks = socksPort.toIntOrNull()
                    val http = httpPort.toIntOrNull()
                    portError = when {
                        socks == null || http == null || socks !in 1024..65535 || http !in 1024..65535 ->
                            "Choose ports from 1024 to 65535."
                        socks == http -> "SOCKS5 and HTTP ports must be different."
                        else -> runCatching {
                            preferences.edit().putInt("listener_socks_port", socks)
                                .putInt("listener_http_port", http).apply()
                            savedSocksPort = socks.toString()
                            savedHttpPort = http.toString()
                            socksPort = savedSocksPort
                            httpPort = savedHttpPort
                            portSaved = true
                            null
                        }.getOrElse { it.message ?: "Could not save ports" }
                    }
                }, Modifier.fillMaxWidth(), enabled = targetsEditable && (socksPort != savedSocksPort || httpPort != savedHttpPort))
                portError?.let { Note(it, Tone.Warn) }
                if (portSaved) Note("Saved for the next connection.", Tone.Good)
            }
        }

        }
        if (category == 6) categoryState.SaveableStateProvider(6) {
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Shield, if (vpnServiceState == "tun_running_unverified" && vpn.optBoolean("active")) K.mint else K.faint)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("System-wide VPN", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text(when (vpnServiceState) {
                        "tun_running_unverified" -> "Packet adapter running · device traffic not independently verified"
                        "starting", "preparing" -> "Starting packet adapter"
                        "stopping" -> "Stopping packet adapter"
                        "failed" -> "Adapter failed"
                        "revoked" -> "Permission revoked"
                        else -> "Checked when connecting"
                    }, color = K.muted, fontSize = 12.sp)
                }
                val packetActive = vpnServiceState == "tun_running_unverified" && vpn.optBoolean("active")
                Tag(when {
                    packetActive -> "Active"
                    vpnServiceState == "failed" || vpnServiceState == "revoked" -> "Unavailable"
                    vpnServiceState in setOf("starting", "preparing", "stopping") -> "Changing"
                    else -> "Inactive"
                }, if (packetActive) K.mint else if (vpnServiceState in setOf("failed", "revoked")) K.amber else K.muted)
            }
            Text(
                if (vpnServiceState == "tun_running_unverified") vpn.optString("reason", "Packet adapter running.")
                else "Android checks packet forwarding prerequisites and requests VPN consent when needed.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp
            )
            if (vpnServiceState == "tun_running_unverified") {
                ActivePacketDetails(vpn, ipv6RouteInstalled)
            }
            vpnError?.let { Note(it, Tone.Danger) }
            Note("Choose VPN in Connection options on Connect. Start and stop the connection there.")
        }
        ActiveSettingsPanel(saved, savedValues, active, coreStatus, serviceState, vpnServiceState, onRefreshCore)

        }
        if (category in 10..18) categoryState.SaveableStateProvider(category) {
            AetherTlsPanel(s.tls, scope, preferences, privateDir, targetsEditable && !manualTesting, canStart, category, shapingEntry)
        }
        if (category == 7) categoryState.SaveableStateProvider(7) {
            RouteTargetsPanel(routeTargets, scope, privateDir, targetsEditable, canStart,
                s.caReport?.optString("fingerprint").orEmpty(), onTargetsChanged)
        }
        if (category == 8) categoryState.SaveableStateProvider(8) {
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Key, K.cyan)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Local certificate generator", color = K.text, fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold)
                    Text("Optional limited-domain CA · manual install", color = K.muted, fontSize = 12.sp)
                }
            }
            Text(
                "Generate the same name-constrained CA as Windows. The private key stays in " +
                    "KTest's app-private storage. Only the public .crt can be saved.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp
            )
            val caState = s.caReport?.optString("state") ?: "loading"
            KeyValue("Certificate", when (caState) {
                "ready" -> "Generated locally"
                "outdated" -> "Outdated; do not install"
                "invalid" -> "Invalid or incomplete files"
                "missing" -> "Not generated"
                else -> "Checking…"
            })
            s.caReport?.optString("fingerprint")?.takeIf { it.isNotBlank() }?.let { fingerprint ->
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("SHA-1 fingerprint", color = K.muted, fontSize = 13.sp)
                    SelectionContainer(Modifier.fillMaxWidth()) {
                        Text(fingerprint.replace(":", "").chunked(4).joinToString(" "),
                            modifier = Modifier.fillMaxWidth(), color = K.text, fontFamily = K.mono,
                            fontSize = 13.sp, lineHeight = 21.sp, softWrap = true)
                    }
                    SecondaryButton("Copy fingerprint", {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText("KTest CA SHA-1 fingerprint", fingerprint))
                    }, Modifier.fillMaxWidth(), icon = KIcons.Copy)
                }
            }
            s.caReport?.optString("expires")?.takeIf { it.isNotBlank() }?.let {
                KeyValue("Valid until", it, mono = true)
            }
            s.caReport?.optString("detail")?.takeIf { caState != "ready" && it.isNotBlank() }?.let {
                Note(it, if (caState == "invalid" || caState == "outdated") Tone.Danger else Tone.Info)
            }
            if (caState == "missing") {
                SecondaryButton(if (s.caBusy) "Generating…" else "Generate local CA", {
                    if (!canStart() || s.caBusy) return@SecondaryButton
                    s.caBusy = true
                    s.caError = null
                    s.caMessage = null
                    s.caTrust = null
                    scope.launch {
                        try {
                            s.caReport = withContext(Dispatchers.IO) {
                                JSONObject(Mobilebridge.generateFrontCA(privateDir))
                            }
                            s.caTrust = withContext(Dispatchers.IO) { LocalCaTrust.inspect(privateDir) }
                            s.caMessage = "CA generated on this phone. Export the public certificate to install it manually."
                        } catch (e: Exception) {
                            s.caError = e.message ?: "CA generation failed"
                        } finally {
                            s.caBusy = false
                        }
                    }
                }, Modifier.fillMaxWidth(), enabled = targetsEditable, busy = s.caBusy, icon = KIcons.Key)
            }
            if (caState == "ready") {
                SecondaryButton("Save public certificate (.crt)", {
                    exportCert.launch("ktest-ca.crt")
                }, Modifier.fillMaxWidth(), busy = s.caBusy, icon = KIcons.Download)
            }
            if (caState == "ready") {
                SecondaryButton(if (s.caTrustBusy) "Checking…" else "Check Android CA installation", {
                    s.caTrustBusy = true
                    s.caTrust = null
                    s.caError = null
                    scope.launch {
                        try {
                            s.caTrust = withContext(Dispatchers.IO) { LocalCaTrust.inspect(privateDir) }
                        } catch (e: Exception) {
                            s.caError = e.message ?: "Could not inspect Android CA installation"
                        } finally {
                            s.caTrustBusy = false
                        }
                    }
                }, Modifier.fillMaxWidth(), busy = s.caTrustBusy, icon = KIcons.Shield)
                KeyValue("Android user CA", when {
                    s.caTrustBusy -> "Checking…"
                    s.caTrust?.state == "installed_user" -> "Exact CA installed"
                    s.caTrust?.state == "not_found" -> "Not installed"
                    s.caTrust == null -> "Not checked"
                    else -> "Unable to check"
                })
                s.caTrust?.let { trust ->
                    Note(trust.detail, if (trust.state == "installed_user") Tone.Good else Tone.Warn)
                }
                Note(if (s.caTrust?.state == "installed_user")
                    "App trust is checked separately by each app. Installation does not prove another app accepts user CAs; certificate pinning can still reject this CA."
                    else "App trust is not verified. Generate and manually install this exact CA, then check its installation; each app still decides whether to trust it.")
                if (s.caTrust?.state == "installed_user" || s.frontingEnabled) {
                    SecondaryButton(
                        if (s.frontingEnabled) "Disable optional domain fronting" else "Enable optional domain fronting",
                        {
                            if (!canStart()) return@SecondaryButton
                            s.frontingEnabled = !s.frontingEnabled
                            preferences.edit().putBoolean("fronting_opt_in", s.frontingEnabled).apply()
                            s.caMessage = if (s.frontingEnabled)
                                "Opted in for the next Balanced/Fast connection. A manual test is optional; live routes stay adaptive."
                            else "Domain fronting disabled for future connections. Run Test while offline to update the saved profile."
                            onTargetsChanged()
                        }, Modifier.fillMaxWidth(), enabled = targetsEditable && !manualTesting && !routeTargets.busy, icon = KIcons.Route
                    )
                }
            }
            if (s.frontingEnabled && s.caTrust?.state != "installed_user") {
                Note("Fronting is selected, but Android user CA trust is not confirmed. New fronting sessions will be refused until you check the certificate.", Tone.Warn)
            }
            s.caError?.let { Note(it, Tone.Danger) }
            s.caMessage?.let { Note(it, Tone.Good) }
            Text(
                "After saving: Android Settings → Security & privacy → More security settings → " +
                    "Encryption & credentials → Install a certificate → CA certificate. " +
                    "Menu names depend on device. Android asks for confirmation. " +
                    "Only apps that trust user-installed CAs may accept it; certificate pinning still applies. " +
                    "Installing this CA alone does not activate domain fronting in KTest.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp
            )
            Note("Normal app updates preserve this CA and its private key in app storage. " +
                "A full uninstall or clearing app data removes the private key. " +
                "Remove the user CA manually from Android's trusted credentials too.")
        }

        }
        if (category == 2) categoryState.SaveableStateProvider(2) {
        AetherIdentityBackupPanel(s.identity, scope, privateDir, nativeLibraryDir, targetsEditable && !manualTesting, canStart)
        }
        if (category == 9) categoryState.SaveableStateProvider(9) {
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconTile(KIcons.Chip, K.cyan)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Aether core bundle", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text("Aether · Psiphon · Lyrebird", color = K.muted, fontSize = 12.sp)
                }
            }
            Text("Verifies the three Aether-bundle executables against pinned SHA-256 values. Nothing is downloaded or started.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
            SecondaryButton(if (s.bundleBusy) "Verifying…" else "Verify Aether bundle", {
                s.bundleBusy = true; s.bundleError = null; s.bundle = null
                scope.launch {
                    try { s.bundle = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.inspectAndroidBundle(nativeLibraryDir)) } }
                    catch (e: Exception) { s.bundleError = e.message ?: "Verification failed" }
                    finally { s.bundleBusy = false }
                }
            }, Modifier.fillMaxWidth(), busy = s.bundleBusy, icon = KIcons.Shield)
            s.bundleError?.let { Note(it, Tone.Danger) }
            s.bundle?.let { b ->
                Note("Aether, Psiphon and Lyrebird match the pinned manifest.", Tone.Good)
                KeyValue("Aether release", b.optString("version"), mono = true)
                KeyValue("ABI", b.optString("abi"), mono = true)
                for ((label, key) in listOf("Aether" to "aether", "Psiphon" to "psiphon", "Lyrebird" to "lyrebird")) {
                    KeyValue(label, b.optString(key).substringAfterLast('/'), K.muted, mono = true)
                }
            }
            Note("Xray and ByeDPI have separate runtime SHA-256 checks; the HEV AAR is pinned and verified during APK packaging.")
        }

        }
        if (category == 3) categoryState.SaveableStateProvider(3) {
        Panel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppMark(48.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("KTest Connection", color = K.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                    Text("Version ${BuildConfig.VERSION_NAME}", color = K.muted, fontSize = 12.sp)
                }
            }
            Note("Updates are checked only when you ask. No background downloads or silent installs.")
            SecondaryButton(if (s.checkingUpdates) "Checking…" else "Check for updates", {
                s.checkingUpdates = true
                scope.launch {
                    s.update = try { withContext(Dispatchers.IO) { UpdateChecker.check() } }
                    catch (_: Exception) { UpdateInfo("Cannot reach GitHub releases right now.") }
                    s.checkingUpdates = false
                }
            }, Modifier.fillMaxWidth(), busy = s.checkingUpdates, icon = KIcons.Download)
            s.update?.let { u ->
                Note(u.message, if (u.downloadUrl != null) Tone.Good else Tone.Info)
                u.downloadUrl?.let { url ->
                    SecondaryButton("Open official download", { openUrl(url) }, Modifier.fillMaxWidth(),
                        icon = KIcons.OpenInNew, tint = K.mint)
                }
            }
        }

        Panel {
            SectionLabel("Privacy")
            PrivacyRow(KIcons.Lock, "No telemetry upload", "Native warnings are kept locally for diagnosis and may contain connection metadata. Enrollment secrets are not added to app logs.")
            Hairline()
            PrivacyRow(KIcons.Key, "No automatic CA installation", "A local certificate can be generated only on request. You export and install its public part manually; private key stays on the phone.")
            Hairline()
            PrivacyRow(KIcons.Globe, "No analytics", "While connected, KTest also refreshes routing checks, probes exits and may retrieve network inventories. Update checks remain manual.")
        }

        Panel {
            SectionLabel("Open-source notices")
            Text("KTest packages verified upstream cores, including Aether built from pinned upstream source. Source and license details are available below.",
                color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
            notices.forEachIndexed { i, n ->
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(12.dp))
                        .clickable(role = Role.Button) { openUrl(n.url) }
                        .semantics { contentDescription = "Open ${n.name} source" }
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(n.name, color = K.text, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        Text(n.detail, color = K.muted, fontSize = 12.sp)
                    }
                    Tag(n.license, K.cyan)
                    Spacer(Modifier.width(6.dp))
                    Icon(KIcons.OpenInNew, null, tint = K.faint, modifier = Modifier.size(16.dp))
                }
                if (i < notices.lastIndex) Hairline()
            }
        }
        Text("KTest Connection ${BuildConfig.VERSION_NAME} · Android ${android.os.Build.VERSION.RELEASE}",
            color = K.faint, fontSize = 11.sp, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
            textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
    }
    }
    }
}

@Composable
private fun ActiveSettingsPanel(
    saved: ConnectionOptions, savedValues: Map<String, *>,
    active: ActiveConnectionSettings?, status: JSONObject,
    serviceState: String, vpnState: String, onRefreshCore: () -> Unit
) {
    var expanded by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(false) }
    Panel {
        val savedMode = (savedValues["mode"] as? String ?: "aether").let { if (it == "serverless") "aether" else it }
        val savedMethod = savedValues["method_$savedMode"] as? String ?: if (savedMode == "sni-spoof") "" else "auto"
        val savedCoverage = normalizeCoverage(savedValues["coverage"] as? String)
        val savedFamily = savedValues["destination_family"] as? String ?: "both"
        val session = active?.options
        val differs = active != null && (saved != session || savedMode != active.mode ||
            savedMethod != active.requestedMethod || savedFamily != active.family ||
            savedCoverage != active.requestedCoverage)
        MenuDisclosureHeader("Session and saved settings", expanded,
            if (active == null) "Next connection · $savedMode" else "Session · ${active.mode}") {
            expanded = !expanded
        }
        if (differs) Note("Saved preferences differ from the session inputs. They will be used on the next manual connection.", Tone.Warn)
        MenuDisclosureBody(expanded) {
        KeyValue("Saved mode", savedMode)
        KeyValue("Saved method", savedMethod)
        KeyValue("Saved coverage", when (savedCoverage) { "proxy" -> "Local proxy"; "both" -> "VPN + proxy"; else -> "System-wide VPN" })
        KeyValue("Saved destination family", savedFamily)
        Hairline()
        if (active == null) {
            Note(if (serviceState in setOf("connecting", "recovering", "verifying", "activating_vpn", "disconnecting"))
                "Connection is changing. Active settings are not confirmed yet."
            else "No confirmed active session. Saved settings apply to the next connection.")
        } else {
            val initial = JSONObject(active.coreReport)
            val sameSession = status.optLong("generation", -1) == initial.optLong("generation", -2)
            val currentMatches = status.optBoolean("running") && sameSession
            val current = if (currentMatches) status else initial
            if (!currentMatches) Note("No matching live core report. Values below were observed at session activation, not confirmed now.", Tone.Warn)
            SectionLabel(if (currentMatches) "Last observed active core" else "Historical · session activation")
            KeyValue("Mode", current.optString("mode", active.mode))
            KeyValue("Requested method", active.requestedMethod)
            KeyValue("Core-selected method", current.optString("method").ifBlank { "Not reported" })
            KeyValue("Effective transport options", current.optString("tls_summary").ifBlank { "Not reported / not applicable" })
            KeyValue("DNS policy", current.optString("dns_policy").ifBlank { "Not reported" })
            KeyValue("Configured DNS", current.optString("dns_override").ifBlank { "Auto / default" }, mono = true)
            KeyValue("Destination family", current.optString("destination_family", active.family))
            KeyValue("Session coverage selection", active.requestedCoverage)
            KeyValue("Coverage", if (active.vpn && vpnState == "tun_running_unverified") "VPN adapter running" else if (active.vpn) "VPN not confirmed" else "Local proxy")
            KeyValue(if (currentMatches) "Active SOCKS5" else "SOCKS5 at activation", current.optString("socks").ifBlank { "Not reported" }, mono = true)
            KeyValue(if (currentMatches) "Active HTTP" else "HTTP at activation", current.optString("http").ifBlank { "Not reported" }, mono = true)
            KeyValue("Core fronting", if (current.optBoolean("fronting")) "Enabled in core" else "Off")
            current.optString("front_disabled").takeIf { it.isNotBlank() }?.let { Note(it, Tone.Warn) }
            SecondaryButton("Refresh core report", onRefreshCore, Modifier.fillMaxWidth())
            Hairline()
            Note("Session input values below are not proof that every transport uses them. Auto selection can choose a different effective method.")
        }
        fun display(value: String) = value.ifBlank { "Auto / default" }
        fun yesNo(value: Boolean) = if (value) "On" else "Off"
        val rows = listOf(
            Triple("DNS", display(saved.dns), session?.dns?.let(::display)),
            Triple("Fingerprint", saved.fingerprint, session?.fingerprint),
            Triple("MASQUE SNI", saved.sni, session?.sni),
            Triple("Fragmentation", saved.fragmentation, session?.fragmentation),
            Triple("Requested Gool country", saved.goolExitLoc, session?.goolExitLoc),
            Triple("Gool NAT64", saved.nat64, session?.nat64),
            Triple("H3 helper", saved.handshakeVia, session?.handshakeVia),
            Triple("H3 opener", saved.h3Opener, session?.h3Opener),
            Triple("Psiphon region", display(saved.psiphonRegion), session?.psiphonRegion?.let(::display)),
            Triple("Native via Aether", yesNo(saved.nativeViaAether), session?.nativeViaAether?.let(::yesNo)),
            Triple("Aether via Fast", yesNo(saved.aetherViaFast), session?.aetherViaFast?.let(::yesNo)),
            Triple("Native via Fast", yesNo(saved.nativeViaFast), session?.nativeViaFast?.let(::yesNo)),
            Triple("SOCKS5 port", saved.socksPort.toString(), session?.socksPort?.toString()),
            Triple("HTTP port", saved.httpPort.toString(), session?.httpPort?.toString()),
            Triple("Fronting opt-in", yesNo(saved.fronting), session?.fronting?.let(::yesNo)),
            Triple("App routing", "${saved.splitMode} · ${saved.splitPackages.size}",
                session?.let { if (active?.vpn == true) "${it.splitMode} · ${it.splitPackages.size}" else "Not applied (proxy only)" }),
            Triple("Iran direct", yesNo(saved.iranDirect), session?.let {
                if (active?.vpn == true) yesNo(it.iranDirect) else "Not applied"
            }),
            Triple("Direct domains", display(saved.splitDomains), session?.let { if (active?.vpn == true) display(it.splitDomains) else "Not applied" }),
            Triple("Direct CIDRs", display(saved.splitCIDRs), session?.let { if (active?.vpn == true) display(it.splitCIDRs) else "Not applied" }),
            Triple("Blocked domains", display(saved.splitBlockedDomains), session?.let { if (active?.vpn == true) display(it.splitBlockedDomains) else "Not applied" }),
            Triple("Blocked CIDRs", display(saved.splitBlockedCIDRs), session?.let { if (active?.vpn == true) display(it.splitBlockedCIDRs) else "Not applied" }),
            Triple("Bypass LAN", yesNo(saved.splitLAN), session?.let { if (active?.vpn == true) yesNo(it.splitLAN) else "Not applied" })
        )
        val savedRoutes = aetherRouteValues(saved.aetherRoutes)
        val sessionRoutes = session?.let { aetherRouteValues(it.aetherRoutes) }
        val routeRows = aetherRouteGroups.values.flatten().mapNotNull { field ->
            val stored = savedRoutes?.optString(field.key).orEmpty()
            val input = sessionRoutes?.optString(field.key)
            if (!configuredRouteValue(stored) && !configuredRouteValue(input.orEmpty())) null
            else Triple(field.label, display(stored), input?.let(::display))
        }
        if (savedRoutes == null) Note("Saved advanced route settings are invalid.", Tone.Warn)
        (rows + routeRows).forEach { (label, stored, input) ->
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                KeyValue("$label · saved", stored)
                if (input != null) KeyValue("Session input", input, if (input == stored) K.muted else K.amber)
            }
        }
        }
    }
}

@Composable
private fun PrivacyRow(icon: ImageVector, title: String, body: String) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = K.mint, modifier = Modifier.padding(top = 2.dp).size(18.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = K.text, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(body, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
internal fun AppMark(size: androidx.compose.ui.unit.Dp = 36.dp) {
    Box(
        Modifier.size(size).clip(RoundedCornerShape(size * 0.3f)).background(K.accentBrush),
        contentAlignment = Alignment.Center
    ) { Icon(KIcons.Power, null, tint = K.bg, modifier = Modifier.size(size * 0.56f)) }
}

@Composable
private fun ManualDnsPanel(saved: String, editable: Boolean, canStart: () -> Boolean, onSave: (String) -> Unit) {
    var draft by androidx.compose.runtime.saveable.rememberSaveable(saved) { mutableStateOf(saved) }
    var error by remember(saved) { mutableStateOf<String?>(null) }
    var open by remember { mutableStateOf(false) }
    val presets = listOf(
        "" to "Automatic",
        "1.1.1.1:53" to "Cloudflare · standard",
        "1.1.1.2:53" to "Cloudflare · malware protection",
        "8.8.8.8:53" to "Google Public DNS",
        "9.9.9.9:53" to "Quad9 · security",
        "94.140.14.14:53" to "AdGuard · ads & trackers",
        "94.140.15.15:53" to "AdGuard · alternate",
        "[2606:4700:4700::1111]:53" to "Cloudflare IPv6",
        "[2001:4860:4860::8888]:53" to "Google IPv6"
    )
    val adBlock = saved in setOf("94.140.14.14:53", "94.140.15.15:53")
    Panel {
        SectionLabel("DNS resolver")
        Box {
            SecondaryButton(presets.firstOrNull { it.first == draft }?.second ?: "Custom DNS",
                { open = true }, Modifier.fillMaxWidth(), enabled = editable)
            DropdownMenu(open, { open = false }) {
                presets.forEach { (address, title) ->
                    DropdownMenuItem(text = { Text(title) }, onClick = {
                        draft = address
                        error = null
                        open = false
                    })
                }
            }
        }
        Hairline()
        KeyValue("Ad & tracker blocking", if (adBlock) "Enabled · AdGuard DNS" else "Off")
        SecondaryButton(if (adBlock) "Disable blocking · use Auto" else "Enable ad & tracker blocking", {
            if (canStart()) {
                val next = if (adBlock) "" else "94.140.14.14:53"
                runCatching { Mobilebridge.validateDNSOverride(next) }.onSuccess {
                    onSave(it)
                    draft = it
                    error = null
                }.onFailure { error = it.message ?: "Invalid DNS address" }
            }
        }, Modifier.fillMaxWidth(), enabled = editable)
        Note("DNS filtering blocks known advertising and tracking domains. It cannot remove ads served from the same domain as content or traffic using independent DNS.")
        if (adBlock) Note("No unfiltered DNS fallback for this preset.", Tone.Warn)
        KeyValue("Saved DNS", saved.ifBlank { "Automatic" }, mono = true)
        KField(draft, { draft = it; error = null }, "DNS IP or IP:port (empty = Auto)",
            enabled = editable, mono = true)
        Note("IPv4 or IPv6 literal; IPv6 with a port must use brackets. Manual DNS is ordinary UDP/TCP, not encrypted DoH. Protected modes send it through their exit; local modes use the selected resolver directly. Auto uses the existing DNS policy.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SecondaryButton("Save DNS", {
                if (canStart()) {
                    try {
                        val normalized = Mobilebridge.validateDNSOverride(draft)
                        onSave(normalized)
                        draft = normalized
                        error = null
                    } catch (e: Exception) {
                        error = e.message ?: "Invalid DNS address"
                    }
                }
            }, Modifier.weight(1f), enabled = editable && draft != saved)
            SecondaryButton("Automatic", {
                if (canStart()) {
                    onSave("")
                    draft = ""
                    error = null
                }
            }, Modifier.weight(1f), enabled = editable && (saved.isNotBlank() || draft.isNotBlank()))
        }
        error?.let { Note(it, Tone.Warn) }
        Note("Saved for the next connection. Standard custom DNS can use encrypted fallback. AdGuard filtering does not fall back to unfiltered DNS.")
    }
}

private data class SettingsDestination(val id: Int, val title: String, val detail: String, val icon: ImageVector)

@Composable
private fun SettingsDestinationGroup(title: String, items: List<SettingsDestination>, onOpen: (Int) -> Unit) {
    Panel {
        SectionLabel(title)
        items.forEachIndexed { index, item ->
            SettingsDestinationRow(item) { onOpen(item.id) }
            if (index < items.lastIndex) Hairline()
        }
    }
}

@Composable
private fun SettingsDestinationRow(item: SettingsDestination, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
        .clickable(role = Role.Button, onClick = onClick).padding(vertical = 10.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        IconTile(item.icon, K.cyan)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(item.title, color = K.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Text(item.detail, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
        Icon(KIcons.ExpandMore, null, tint = K.muted, modifier = Modifier.rotate(-90f))
    }
}

@Composable
private fun SettingsBack(parent: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(12.dp))
        .clickable(role = Role.Button, onClick = onClick), verticalAlignment = Alignment.CenterVertically) {
        Icon(KIcons.ExpandMore, null, tint = K.cyan, modifier = Modifier.rotate(90f))
        Spacer(Modifier.width(8.dp))
        Text(parent, color = K.cyan, fontSize = 14.sp, fontWeight = FontWeight.Medium)
    }
}
