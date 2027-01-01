package com.nishef.ktest

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.graphicsLayer
import com.nishef.ktest.ui.theme.Motion
import com.nishef.ktest.ui.theme.ScreenPlace
import kotlin.math.abs
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.layer.GraphicsLayer
import androidx.compose.ui.graphics.rememberGraphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.NoirTheme
import com.nishef.ktest.ui.theme.ambientBackground
import com.nishef.ktest.ui.theme.captureBackdrop
import com.nishef.ktest.ui.theme.frostedGlass
import com.nishef.ktest.ui.theme.glassSurface
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        MemoryTrim.onTrim(level)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("ktest_android", Context.MODE_PRIVATE)
        val initialTheme = AppTheme.fromPref(themePrefs.getString("app_theme", null))
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) window.isNavigationBarContrastEnforced = false
        super.onCreate(savedInstanceState)
        val appState = ViewModelProvider(this)[KTestActivityState::class.java]
        setContent {
            var appTheme by remember { mutableStateOf(initialTheme) }
            val dark = appTheme.isDark(isSystemInDarkTheme())
            DisposableEffect(dark) {
                val clear = android.graphics.Color.TRANSPARENT
                val style = if (dark) SystemBarStyle.dark(clear) else SystemBarStyle.light(clear, clear)
                enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
                onDispose {}
            }
            NoirTheme(appTheme) {
                KTestApp(appState, appTheme) { next ->
                    appTheme = next
                    themePrefs.edit().putString("app_theme", next.prefValue).apply()
                }
            }
        }
    }
}

internal class KTestActivityState(application: android.app.Application) : AndroidViewModel(application) {
    val tools = ToolsState()
    val settings = SettingsState()
    val servers = ServersState(application)
    val systemVpn = SystemVpn(application)
    val routeTargets = RouteTargetsState()
    val protocols = ProtocolsState()
    var connecting by mutableStateOf(false)
    var disconnecting by mutableStateOf(false)
    var connectRequestedAt by mutableLongStateOf(0L)
    var disconnectRequestedAt by mutableLongStateOf(0L)
    var checkingRoute by mutableStateOf(false)
    var routeReport by mutableStateOf<JSONObject?>(null)
    var routeReportSession by mutableLongStateOf(0L)
    var error by mutableStateOf<String?>(null)

    override fun onCleared() {
        if (protocols.busy) protocols.stop()
    }
}

private fun validNativeMethod(mode: String, saved: String): String {
    if (mode == "sni-spoof") return saved.takeUnless { it == "auto" }.orEmpty()
    if (mode == "lantern" || mode == "mozilla") return saved.trim().uppercase().takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } } ?: "auto"
    if (mode == SERVER_MODE) return saved.takeIf { it.matches(Regex("auto(:[0-9a-z]+)?|[0-9a-f]{16}")) } ?: AUTOMATIC_SERVER
    if (mode !in nativeModes) return "auto"
    val fallback = "auto"
    return runCatching {
        val catalog = Mobilebridge.aetherProfileCatalog(mode, "auto")
        val methods = JSONObject(catalog).getJSONArray("methods")
        if ((0 until methods.length()).any { methods.getJSONObject(it).optString("id") == saved }) saved
        else fallback
    }.getOrDefault(fallback)
}

@Composable
private fun KTestApp(appState: KTestActivityState, appTheme: AppTheme, onThemeChange: (AppTheme) -> Unit) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val privateDir = remember(appContext) { appContext.filesDir.canonicalPath }
    val prefs = remember { context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE) }
    val scope = appState.viewModelScope
    var tab by rememberSaveable { mutableIntStateOf(TAB_CONNECT) }
    var settingsPage by rememberSaveable { mutableStateOf<SettingsPage?>(null) }
    var openProtocol by rememberSaveable { mutableStateOf("") }
    fun selectTab(next: Int) {
        if (next == tab && next == TAB_SETTINGS) {
            settingsPage = null
            appState.tools.expanded = null
        }
        if (next == tab && next == TAB_SERVERS) openProtocol = ""
        tab = next
    }
    BackHandler(enabled = tab != TAB_CONNECT) { selectTab(TAB_CONNECT) }
    BackHandler(enabled = tab == TAB_SETTINGS && settingsPage != null) { settingsPage = settingsPage?.parent }
    BackHandler(enabled = tab == TAB_SERVERS && openProtocol.isNotEmpty()) { openProtocol = "" }
    val scrolls = listOf(rememberScrollState(), rememberScrollState(), rememberScrollState(), rememberScrollState())
    val pageState = rememberSaveableStateHolder()
    val keyboardVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    val wideNavigation = androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp >= 600
    var modeId by rememberSaveable { mutableStateOf((prefs.getString("mode", "aether") ?: "aether").let { saved ->
        if (saved == "serverless") "aether" else saved
    }) }
    LaunchedEffect(Unit) {
        if (prefs.getString("mode", null) == "serverless") prefs.edit().putString("mode", "aether").apply()
    }
    var upstream by remember { mutableStateOf(prefs.getString("upstream_$modeId", "") ?: "") }
    var nativeMethod by remember { mutableStateOf(validNativeMethod(modeId, prefs.getString("method_$modeId", "auto") ?: "auto")) }
    var status by remember { mutableStateOf(JSONObject()) }
    var connecting by appState::connecting
    var disconnecting by appState::disconnecting
    var connectRequestedAt by appState::connectRequestedAt
    var disconnectRequestedAt by appState::disconnectRequestedAt
    var checkingRoute by appState::checkingRoute
    var routeReport by appState::routeReport
    var error by appState::error
    var coverage by rememberSaveable { mutableStateOf(normalizeCoverage(prefs.getString("coverage", "vpn"))) }
    LaunchedEffect(Unit) {
        if (prefs.getString("coverage", "vpn") != coverage) prefs.edit().putString("coverage", coverage).apply()
    }
    var destinationFamily by rememberSaveable {
        mutableStateOf(prefs.getString("destination_family", "both")
            ?.takeIf { it in setOf("ipv4", "both", "ipv6") } ?: "both")
    }
    val vpnSnapshot by KTestVpnService.snapshot.collectAsStateWithLifecycle()
    val vpnState = vpnSnapshot.state
    val vpnCapability = remember(vpnSnapshot.capabilityReport) {
        runCatching { JSONObject(vpnSnapshot.capabilityReport) }.getOrElse { JSONObject() }
    }
    var connectAfterConsent by rememberSaveable { mutableStateOf(false) }
    val tools = appState.tools
    BackHandler(enabled = tab == TAB_SETTINGS && settingsPage == SettingsPage.Tools && tools.expanded != null) { tools.expanded = null }
    val settings = appState.settings
    val routeTargets = appState.routeTargets
    val protocols = appState.protocols
    val servers = appState.servers
    LaunchedEffect(tab) { if (tab == TAB_CONNECT || tab == TAB_SERVERS || !servers.loaded) servers.refresh(scope) }
    LaunchedEffect(tab) { servers.notice = null }
    val systemVpn = appState.systemVpn
    val systemOn = systemVpn.phase != SystemVpnPhase.Off
    var startSystemAfterConsent by rememberSaveable { mutableStateOf(false) }
    var switching by remember { mutableStateOf(false) }
    val proxySnapshot by ProxyService.snapshot.collectAsStateWithLifecycle()
    val serviceConnectionState = proxySnapshot.connectionState
    val exitReport = proxySnapshot.verifiedExitReport
    val exitBusy = proxySnapshot.exitCheckInProgress
    val exitError = proxySnapshot.exitCheckError
    val serviceTransitioning = serviceConnectionState in setOf("connecting", "recovering", "verifying", "activating_vpn", "disconnecting")
    val running = serviceConnectionState in setOf("connected", "limited")
    val activeMode = modes.firstOrNull { it.id == (proxySnapshot.activeSettings?.mode ?: modeId) } ?: modes.first()
    val effectiveCoverage = proxySnapshot.activeSettings?.let {
        it.requestedCoverage
    } ?: coverage
    val scanBusy = tools.cdnMonitoring || tools.cdnStarting || tools.cdnStatus.optBoolean("running")
    val offline = !protocols.busy && !settings.connectionTaskBusy && !tools.networkTaskBusy && !scanBusy && !routeTargets.busy && !running && !connecting && !disconnecting && !connectAfterConsent &&
        !systemOn && !startSystemAfterConsent && !serviceTransitioning && canStartNativeSession(proxySnapshot, vpnSnapshot)
    val connectBlocked = protocols.busy || routeTargets.busy || scanBusy || settings.connectionTaskBusy || tools.networkTaskBusy ||
        proxySnapshot.cleanupPending || vpnSnapshot.cleanupPending
    val blockedReason = when {
        protocols.optimizing.isNotBlank() -> "Protocol settings are being optimized. Cancel that in Servers to connect now."
        protocols.busy -> "A protocol test is running. Stop it in Servers to connect now."
        scanBusy -> "A CDN scan is running. Stop it in Network tools before connecting."
        tools.networkTaskBusy -> "A network check is running in Network tools. Connect when it finishes."
        routeTargets.busy || settings.connectionTaskBusy -> "A task is running in Settings. Connect when it finishes."
        connectBlocked -> "The last connection is still closing."
        else -> ""
    }
    val canStartOffline: () -> Boolean = {
        !protocols.busy && !settings.connectionTaskBusy && !tools.networkTaskBusy && !tools.cdnStarting && !tools.cdnMonitoring &&
            !tools.cdnStatus.optBoolean("running") && !routeTargets.busy &&
            !connecting && !disconnecting && !connectAfterConsent && systemVpn.phase == SystemVpnPhase.Off &&
            canStartNativeSession(ProxyService.snapshot.value, KTestVpnService.snapshot.value)
    }
    val systemServer = if (modeId == SERVER_MODE) servers.find(nativeMethod)?.takeIf { it.protocol == IKEV2 } else null
    val linkState = when {
        systemVpn.phase == SystemVpnPhase.On -> LinkState.Active
        systemVpn.phase == SystemVpnPhase.Connecting || startSystemAfterConsent -> LinkState.Connecting
        (proxySnapshot.cleanupPending && serviceConnectionState == "failed") ||
            (vpnSnapshot.cleanupPending && vpnState == "failed") -> LinkState.Unavailable
        disconnecting || serviceConnectionState == "disconnecting" ||
            proxySnapshot.cleanupPending || vpnSnapshot.cleanupPending -> LinkState.Disconnecting
        serviceConnectionState in setOf("connecting", "recovering", "verifying", "activating_vpn") -> LinkState.Connecting
        serviceConnectionState == "failed" && !connecting -> if (activeMode.available) LinkState.Idle else LinkState.Unavailable
        running -> LinkState.Active
        connecting || connectAfterConsent -> LinkState.Connecting
        !activeMode.available -> LinkState.Unavailable
        else -> LinkState.Idle
    }

    val notificationConsent = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }
    val launchConnect: () -> Unit = connect@{
        if (!canStartOffline()) {
            error = "Finish the current network or settings task before connecting."
            return@connect
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) {
            notificationConsent.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        connecting = true
        disconnecting = false
        disconnectRequestedAt = 0L
        status = JSONObject()
        connectRequestedAt = android.os.SystemClock.elapsedRealtime()
        routeReport = null
        ProxyService.lastError = null
        try {
            ContextCompat.startForegroundService(context,
                Intent(context, ProxyService::class.java).apply {
                    action = ProxyService.ACTION_CONNECT
                    putExtra(ProxyService.EXTRA_MODE, activeMode.id)
                    putExtra(ProxyService.EXTRA_TITLE, if (activeMode.id == SERVER_MODE) servers.title(nativeMethod) else activeMode.title)
                    putExtra(ProxyService.EXTRA_UPSTREAM, connectionUpstream(activeMode.id, upstream))
                    putExtra(ProxyService.EXTRA_METHOD, nativeMethod)
                    putExtra(ProxyService.EXTRA_VPN, effectiveCoverage != "proxy")
                    putExtra(ProxyService.EXTRA_COVERAGE, effectiveCoverage)
                    putExtra(ProxyService.EXTRA_DESTINATION_FAMILY, destinationFamily)
                })
        } catch (e: Exception) {
            error = e.message ?: "Unable to start the connection"
            connecting = false
            connectRequestedAt = 0L
        }
    }
    val startSystem: () -> Unit = {
        try {
            systemVpn.start()
        } catch (e: Exception) {
            error = e.message ?: "Android could not start IKEv2"
        }
    }
    val systemConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val resume = startSystemAfterConsent
        startSystemAfterConsent = false
        if (resume) {
            if (result.resultCode == Activity.RESULT_OK) startSystem() else error = "Android's permission for this IKEv2 connection was not granted."
        }
    }
    val connectSystem: (String) -> Unit = { id ->
        try {
            val consent = systemVpn.prepare(servers.ikev2Profile(id))
            if (consent == null) startSystem() else {
                startSystemAfterConsent = true
                systemConsent.launch(consent)
            }
        } catch (e: Exception) {
            startSystemAfterConsent = false
            error = e.message ?: "Android could not start IKEv2"
        }
    }
    key(systemVpn.phase) {
        WhileVisible {
            while (isActive) {
                systemVpn.refresh()?.let { error = it }
                delay(if (systemVpn.phase == SystemVpnPhase.Connecting) 700L else 4_000L)
            }
        }
    }
    val vpnConsent = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val resume = connectAfterConsent
        connectAfterConsent = false
        if (!resume) return@rememberLauncherForActivityResult
        if (result.resultCode == Activity.RESULT_OK) launchConnect()
        else error = "Android VPN permission was not granted. Choose \"Proxy apps only\" to connect without a VPN."
    }
    val copy: (String) -> Unit = { text ->
        (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText("KTest", text))
    }
    val choose: (String, String) -> Unit = { mode, method ->
        modeId = mode
        upstream = prefs.getString("upstream_$mode", "") ?: ""
        nativeMethod = validNativeMethod(mode, method)
        prefs.edit().putString("mode", mode).putString("method_$mode", nativeMethod).apply()
        error = null
        ProxyService.lastError = null
    }
    val savedMethod: (ProtocolItem) -> String = { item ->
        if (item.mode == "aether") item.method else prefs.getString("method_${item.mode}", "auto") ?: "auto"
    }
    val selectProtocol: (ProtocolItem) -> Unit = { item -> if (offline) choose(item.mode, savedMethod(item)) }
    val protocolList = remember {
        protocolItems(modes, runCatching {
            val methods = JSONObject(Mobilebridge.aetherProfileCatalog("aether", "auto")).getJSONArray("methods")
            (0 until methods.length()).map { methods.getJSONObject(it).getString("id") }
        }.getOrDefault(listOf("auto")))
    }
    val openUrl: (String) -> Unit = { url ->
        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    }

    LaunchedEffect(serviceConnectionState, vpnState, proxySnapshot.lastError, vpnSnapshot.lastError) {
        val terminal = serviceConnectionState in setOf("disconnected", "failed")
        val vpnTerminal = vpnState in setOf("disconnected", "failed", "revoked")
        when {
            disconnecting || serviceConnectionState == "disconnecting" -> {
                connecting = false
                connectRequestedAt = 0L
                if (terminal && vpnTerminal) {
                    disconnecting = false
                    disconnectRequestedAt = 0L
                }
            }
            connecting && connectRequestedAt > 0L && terminal && proxySnapshot.lastError == null -> {
            }
            else -> {
                connecting = false
                connectRequestedAt = 0L
            }
        }
        if (serviceConnectionState !in setOf("recovering", "connecting", "disconnecting")) {
            proxySnapshot.lastError?.let { error = it }
        }
        if (vpnState in setOf("failed", "revoked") && running && proxySnapshot.activeSettings?.vpn == true) {
            vpnSnapshot.lastError?.let { error = "VPN: $it" }
        }
    }

    LaunchedEffect(connectRequestedAt) {
        if (connectRequestedAt > 0L) {
            delay((15_000L - (android.os.SystemClock.elapsedRealtime() - connectRequestedAt)).coerceAtLeast(0L))
            if (connecting && ProxyService.connectionState in setOf("disconnected", "failed")) {
                connecting = false
                connectRequestedAt = 0L
                error = "The connection service did not acknowledge the request. Please try again."
            }
        }
    }
    LaunchedEffect(disconnectRequestedAt) {
        if (disconnectRequestedAt > 0L) {
            delay((15_000L - (android.os.SystemClock.elapsedRealtime() - disconnectRequestedAt)).coerceAtLeast(0L))
            if (disconnecting && ProxyService.connectionState != "disconnecting") {
                disconnecting = false
                disconnectRequestedAt = 0L
                if (ProxyService.connectionState !in setOf("disconnected", "failed")) {
                    error = "The connection service did not acknowledge the stop request. Please try again."
                }
            }
        }
    }

    if (tab == TAB_CONNECT && (running || serviceTransitioning)) {
        WhileVisible {
            while (isActive) {
                val fresh = try {
                    withContext(Dispatchers.IO) { JSONObject(Mobilebridge.proxyStatus()) }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    null
                }
                if (fresh != null && fresh.toString() != status.toString()) status = fresh
                delay(if (serviceTransitioning) 500L else 10_000L)
            }
        }
    }

    key(tab, serviceConnectionState, tools.cdnStarting, tools.cdnMonitoring) {
        WhileVisible {
            var readCdn = !tools.cdnStarting && !tools.cdnMonitoring
            var cdnRetry = true
            while (isActive && readCdn) {
                try {
                    val report = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.cdnScanStatus()) }
                    if (!tools.cdnStarting && !tools.cdnMonitoring) {
                        if (tools.cdnStatus.toString() != report.toString()) tools.cdnStatus = report
                        tools.cdnStatusLoaded = true
                        tools.cdnStatusError = null
                    }
                    readCdn = report.optBoolean("running")
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    tools.cdnStatusError = e.message ?: "Could not read CDN scan status"
                    readCdn = tools.cdnStatus.optBoolean("running") || cdnRetry
                    cdnRetry = false
                }
                if (readCdn) delay(1_500L)
            }
        }
    }
    val checkSites: () -> Unit = check@{
        if (!running || checkingRoute) return@check
        checkingRoute = true
        routeReport = null
        val sessionStartedAt = proxySnapshot.connectedAt
        fun sameSession(): Boolean {
            val latest = ProxyService.snapshot.value
            return sessionStartedAt > 0L && latest.connectedAt == sessionStartedAt &&
                latest.connectionState in setOf("connected", "limited")
        }
        scope.launch {
            try {
                val report = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.checkRoute()) }
                if (sameSession()) {
                    appState.routeReportSession = sessionStartedAt
                    routeReport = report
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (sameSession()) error = e.message ?: "Site check failed"
            } finally {
                checkingRoute = false
            }
        }
    }
    LaunchedEffect(proxySnapshot.connectedAt) {
        if (appState.routeReportSession != proxySnapshot.connectedAt) routeReport = null
    }
    LaunchedEffect(proxySnapshot.connectedAt, running) {
        if (running && proxySnapshot.activeSettings?.mode in setOf("fast", "balanced") &&
            appState.routeReportSession != proxySnapshot.connectedAt
        ) checkSites()
    }
    LaunchedEffect(serviceConnectionState, tab) {
        if (serviceConnectionState == "failed" && tab == TAB_CONNECT) scrolls[TAB_CONNECT].animateScrollTo(0)
        if (!running && !serviceTransitioning) {
            routeReport = null
            status = JSONObject()
        }
    }

    val backdrop = rememberGraphicsLayer()
    val showBar = !wideNavigation && !keyboardVisible
    val connectLook = if (systemOn) connectLook(linkState, "vpn", true, systemVpn.phase == SystemVpnPhase.On, false, "", false, "connecting")
    else connectLook(linkState, effectiveCoverage, vpnState == "tun_running_unverified",
        linkState == LinkState.Active && runCatching { JSONObject(exitReport).optString("ip") }.getOrDefault("").isNotBlank(),
        exitBusy, exitError, error != null, serviceConnectionState, proxySnapshot.tunnelSilent)
    val onPower: () -> Unit = {
        error = null
        when (linkState) {
            LinkState.Active, LinkState.Connecting -> {
                switching = false
                if (systemOn) systemVpn.stop()
                else if (startSystemAfterConsent) startSystemAfterConsent = false
                else if (connectAfterConsent) {
                    connectAfterConsent = false
                } else {
                    disconnecting = true
                    disconnectRequestedAt = android.os.SystemClock.elapsedRealtime()
                    connecting = false
                    connectRequestedAt = 0L
                    try {
                        context.startService(Intent(context, ProxyService::class.java).apply {
                            action = ProxyService.ACTION_STOP
                        })
                    } catch (e: Exception) {
                        disconnecting = false
                        disconnectRequestedAt = 0L
                        error = e.message ?: "Unable to stop the connection"
                    }
                }
            }
            LinkState.Disconnecting -> Unit
            LinkState.Idle, LinkState.Unavailable -> {
                if (activeMode.id == SERVER_MODE && servers.loaded && !servers.usable(nativeMethod)) {
                    error = "Choose a server first."
                    tab = TAB_SERVERS
                } else if (systemServer != null && canStartOffline() && !connectBlocked) {
                    connectSystem(systemServer.id)
                } else if (activeMode.available && !connectBlocked && canStartOffline()) {
                    val consent = if (effectiveCoverage != "proxy") VpnService.prepare(context) else null
                    if (consent != null) {
                        connectAfterConsent = true
                        vpnConsent.launch(consent)
                    } else launchConnect()
                } else if (connectBlocked) {
                    error = "Finish the current test or route task before connecting."
                }
            }
        }
    }
    LaunchedEffect(switching, offline, serviceConnectionState) {
        if (switching && offline) {
            switching = false
            onPower()
        }
    }
    val chooseRow: (ServerRow) -> Unit = { row ->
        val method = if (row.item != null && row.key == row.item.id && row.mode != "mozilla") savedMethod(row.item) else row.method
        when {
            row.mode == SERVER_MODE && !servers.supported && needsCore(row.server) ->
                servers.error = "Your own servers need a 64-bit ARM phone. This device cannot connect to them."
            offline -> choose(row.mode, method)
            row.mode == modeId && method == nativeMethod -> Unit
            (linkState == LinkState.Active || linkState == LinkState.Connecting) && !connectBlocked -> {
                choose(row.mode, method)
                onPower()
                switching = disconnecting || systemOn
            }
            else -> servers.error = "Wait for the current task to finish, then choose again."
        }
    }
    val shownMethod = proxySnapshot.activeSettings?.requestedMethod ?: nativeMethod
    val ownServer = activeMode.id == SERVER_MODE
    val serverTitle = if (ownServer) servers.title(shownMethod) else protocolTitle(activeMode, shownMethod)
    val serverSubtitle = if (ownServer) servers.subtitle(shownMethod) else protocolSubtitle(activeMode, shownMethod)
    var connectionPing by remember(proxySnapshot.connectedAt) { mutableLongStateOf(0L) }
    if (tab == TAB_CONNECT && running && connectLook.connected) WhileVisible {
        var failures = 0
        while (isActive) {
            val measured = withContext(Dispatchers.IO) { Mobilebridge.connectionPing() }
            failures = if (measured > 0L) 0 else failures + 1
            if (measured > 0L || failures > 1) connectionPing = measured
            delay(if (failures == 1) 5_000L else 30_000L)
        }
    }
    val serverPing = when {
        running -> connectionPing
        ownServer -> servers.pings[shownMethod] ?: 0L
        else -> protocols.results["${activeMode.id}/$shownMethod"]?.takeIf { it.ok }?.latencyMs ?: 0L
    }
    val bottomSpace = if (showBar) 96.dp + WindowInsets.safeDrawing.asPaddingValues().calculateBottomPadding() else 24.dp
    Box(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxSize().captureBackdrop(backdrop).ambientBackground().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Top))) {
            if (wideNavigation) {
                NavigationRail(
                    modifier = Modifier.fillMaxHeight().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom)),
                    containerColor = K.glass,
                    windowInsets = WindowInsets(0, 0, 0, 0)
                ) {
                    for ((index, item) in navigationItems.withIndex()) {
                        NavigationRailItem(selected = tab == index, onClick = { selectTab(index) },
                            icon = { Icon(item.second, null) }, label = { Text(item.first) },
                            colors = NavigationRailItemDefaults.colors(
                                selectedIconColor = K.cyan, selectedTextColor = K.cyan,
                                indicatorColor = K.surfaceHigh, unselectedIconColor = K.muted, unselectedTextColor = K.muted))
                    }
                }
            }
            Column(Modifier.weight(1f).fillMaxHeight().then(
                if (wideNavigation) Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
                else Modifier
            )) {
            val place = ScreenPlace(tab, when (tab) {
                TAB_SERVERS -> openProtocol
                TAB_SETTINGS -> if (settingsPage == SettingsPage.Tools && tools.expanded != null) "Tools/${tools.expanded}"
                    else settingsPage?.name.orEmpty()
                else -> ""
            })
            AnimatedContent(place, Modifier.weight(1f).fillMaxWidth().imePadding(), label = "tab",
                contentAlignment = Alignment.TopCenter,
                transitionSpec = { Motion.screen(initialState, targetState) }) { shown ->
                val page = shown.tab
                pageState.SaveableStateProvider(shown.key) {
                BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                val gutter = if (maxWidth < 360.dp) 12.dp else 16.dp
                val toolsPage = page == TAB_SETTINGS && shown.page.substringBefore('/') == SettingsPage.Tools.name
                val ownScroll = (page == TAB_SETTINGS && !toolsPage) || (page == TAB_SERVERS && shown.page.isEmpty())
                Column(
                    Modifier.widthIn(max = 720.dp).fillMaxSize().then(
                        if (page == TAB_SERVERS && ownScroll) Modifier
                        else if (ownScroll) Modifier.padding(horizontal = gutter)
                        else Modifier.verticalScroll(
                            if (shown.page.isEmpty()) scrolls[page] else remember { androidx.compose.foundation.ScrollState(0) }
                        ).padding(horizontal = gutter).padding(top = 6.dp, bottom = bottomSpace)
                    )
                ) {
                    when (page) {
                        TAB_CONNECT -> ConnectScreen(
                            activeMode = activeMode, state = linkState, look = connectLook, status = status,
                            exitReport = exitReport, exitBusy = exitBusy, exitError = exitError,
                            servicePhase = serviceConnectionState, connectedAt = if (systemOn) systemVpn.connectedAt else proxySnapshot.connectedAt,
                            upstream = proxySnapshot.activeSettings?.requestedUpstream ?: connectionUpstream(activeMode.id, upstream),
                            error = error, onDismissError = { error = null; ProxyService.lastError = null },
                            connectBlocked = connectBlocked,
                            routeReport = routeReport.takeIf { appState.routeReportSession == proxySnapshot.connectedAt && running }, checkingRoute = checkingRoute,
                            onCheckRoute = checkSites,
                            coverage = effectiveCoverage, vpnActive = vpnState == "tun_running_unverified",
                            vpnReport = vpnCapability, ipv6RouteInstalled = vpnSnapshot.ipv6RouteInstalled,
                            destinationFamily = proxySnapshot.activeSettings?.family ?: destinationFamily,
                            onCopy = copy,
                            firstScreen = (this@BoxWithConstraints.maxHeight - bottomSpace).coerceAtLeast(0.dp),
                            onPower = onPower, serverTitle = serverTitle, serverSubtitle = serverSubtitle,
                            serverPing = serverPing, blockedReason = blockedReason,
                            systemVpn = systemOn,
                            shared = CoreOptions.parse(prefs.getString(CoreOptions.PREFERENCE, null)),
                            onServers = { openProtocol = ""; tab = TAB_SERVERS },
                            onShare = { settingsPage = SettingsPage.Share; tab = TAB_SETTINGS }
                        )
                        TAB_SUBSCRIPTIONS -> SubscriptionsScreen(servers, scope, copy) { group ->
                            servers.filter = group
                            openProtocol = ""
                            tab = TAB_SERVERS
                        }
                        TAB_SERVERS -> {
                            val item = protocolList.firstOrNull { it.id == shown.page }
                            if (item == null) {
                                ServersScreen(protocolList, servers, protocols, scope, prefs, modeId, nativeMethod,
                                    connected = running, protocolTests = offline,
                                    locked = if (connectBlocked && !protocols.busy) blockedReason else "",
                                    bottomSpace = bottomSpace, gutter = gutter, onSelect = chooseRow,
                                    onOpen = { openProtocol = it.id }, onSubscriptions = { tab = TAB_SUBSCRIPTIONS }, onCopy = copy)
                            } else {
                                key(item.id) {
                                    val savedMethod = remember(protocols.revision) {
                                        validNativeMethod(item.mode, prefs.getString("method_${item.mode}", "auto") ?: "auto")
                                    }
                                    val savedUpstream = remember(protocols.revision) {
                                        prefs.getString("upstream_${item.mode}", "").orEmpty()
                                    }
                                    ProtocolPage(
                                        item = item,
                                        selected = item.mode == modeId && (item.mode != "aether" || item.method == nativeMethod),
                                        state = protocols, scope = scope, preferences = prefs,
                                        editable = offline || protocols.busy, linkState = linkState,
                                        methodSetting = if (item.mode == modeId) nativeMethod else savedMethod,
                                        onMethodSetting = { value ->
                                            if (offline) {
                                                if (item.mode == modeId) nativeMethod = value
                                                prefs.edit().putString("method_${item.mode}", value).apply()
                                                protocols.revision++
                                            }
                                        },
                                        upstream = if (item.mode == modeId) upstream else savedUpstream,
                                        onUpstream = { value ->
                                            if (offline) {
                                                if (item.mode == modeId) upstream = value
                                                prefs.edit().putString("upstream_${item.mode}", value).apply()
                                                protocols.revision++
                                            }
                                        },
                                        onUse = { selectProtocol(item) },
                                        onBack = { openProtocol = "" }
                                    )
                                }
                            }
                        }
                        else -> if (toolsPage) ToolsScreen(tools, shown.page.substringAfter('/', ""), scope, copy, offlineAllowed = offline,
                            scanAllowed = offline && !routeTargets.busy,
                            canStart = canStartOffline, onBack = { settingsPage = null })
                        else SettingsScreen(
                            s = settings, scope = scope, bottomSpace = bottomSpace,
                            nativeLibraryDir = context.applicationInfo.nativeLibraryDir,
                            routeTargets = routeTargets, targetsEditable = offline, canStart = canStartOffline,
                            openUrl = openUrl, onCopy = copy,
                            onMozilla = { openProtocol = "mozilla/auto"; tab = TAB_SERVERS },
                            coverage = effectiveCoverage, connected = running,
                            onCoverage = {
                                if (offline) {
                                    coverage = it
                                    prefs.edit().putString("coverage", it).apply()
                                }
                            },
                            page = SettingsPage.entries.firstOrNull { it.name == shown.page }, onPage = { settingsPage = it },
                            theme = appTheme, onThemeChange = onThemeChange,
                            destinationFamily = destinationFamily,
                            onProtocolValues = { protocols.valuesChanged(mtuMethods) },
                            onDestinationFamily = { value ->
                                if (offline) {
                                    destinationFamily = value
                                    prefs.edit().putString("destination_family", value).apply()
                                }
                            }
                        )
                    }
                }
                }
                }
            }
            }
        }
        if (showBar) Box(
            Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(104.dp).background(
                Brush.verticalGradient(listOf(Color.Transparent, LocalNoirColors.current.canvas.copy(alpha = 0.72f)))
            )
        )
        if (showBar) BottomNav(backdrop, tab, { selectTab(it) }, Modifier.align(Alignment.BottomCenter))
    }
}

private val navigationItems = appTabLabels.zip(
    listOf(KIcons.Home, KIcons.Servers, KIcons.Cloud, KIcons.Settings))

@Composable
private fun BottomNav(backdrop: GraphicsLayer, selected: Int, onSelect: (Int) -> Unit, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val position = remember { Animatable(selected.toFloat()) }
    LaunchedEffect(selected) { position.animateTo(selected.toFloat(), Motion.bouncy(0.46f)) }
    BoxWithConstraints(
        modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .padding(horizontal = 16.dp).padding(bottom = 10.dp)
            .widthIn(max = 480.dp).fillMaxWidth().height(68.dp)
            .shadow(18.dp, CircleShape, clip = false)
            .frostedGlass(backdrop, CircleShape)
            .padding(4.dp)
    ) {
        val cell = maxWidth / navigationItems.size
        val direction = if (LocalLayoutDirection.current == LayoutDirection.Rtl) -1f else 1f
        Box(Modifier.width(cell).fillMaxHeight().graphicsLayer {
            val stretch = (abs(position.velocity) * 0.025f).coerceAtMost(0.28f)
            translationX = position.value * cell.toPx() * direction
            scaleX = 1f + stretch
            scaleY = 1f - stretch * 0.45f
        }.glassSurface(colors.tabPill, CircleShape)
            .background(Brush.verticalGradient(0f to colors.sheen, 0.5f to Color.Transparent), CircleShape))
        Row(Modifier.fillMaxSize().selectableGroup()) {
            for ((index, item) in navigationItems.withIndex()) {
                val active = index == selected
                val interaction = remember { MutableInteractionSource() }
                val tint by animateColorAsState(if (active) colors.accent else colors.textPrimary.copy(alpha = 0.68f),
                    Motion.smooth(), label = "tab-tint")
                val lift by animateFloatAsState(if (active) 1.1f else 1f, Motion.bouncy(), label = "tab-lift")
                Column(
                    Modifier.weight(1f).fillMaxHeight().clip(CircleShape)
                        .selectable(selected = active, interactionSource = interaction, indication = null,
                            role = Role.Tab) { onSelect(index) }
                        .pressSpring(interaction, 0.88f),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Icon(item.second, null, tint = tint, modifier = Modifier.size(25.dp).graphicsLayer {
                        scaleX = lift
                        scaleY = lift
                    })
                    Spacer(Modifier.height(3.dp))
                    Text(item.first, color = tint, fontSize = with(LocalDensity.current) { 11.5.dp.toSp() },
                        lineHeight = with(LocalDensity.current) { 14.dp.toSp() }, maxLines = 1, softWrap = false,
                        fontWeight = if (active) FontWeight.Bold else FontWeight.Medium)
                }
            }
        }
    }
}
