package com.nishef.ktest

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
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nishef.ktest.ui.theme.AppTheme
import com.nishef.ktest.ui.theme.DesignTokens
import com.nishef.ktest.ui.theme.LocalAppTheme
import com.nishef.ktest.ui.theme.LocalNoirColors
import com.nishef.ktest.ui.theme.NoirTheme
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
        // Theme is read before the first frame so edge-to-edge bars match
        // the canvas (Noir by default) instead of flashing a scrim color.
        val themePrefs = getSharedPreferences("ktest_android", Context.MODE_PRIVATE)
        val initialTheme = AppTheme.fromPref(themePrefs.getString("app_theme", null))
        val canvas = DesignTokens.colorsFor(initialTheme).canvas.toArgb()
        if (initialTheme == AppTheme.Light) {
            enableEdgeToEdge(
                statusBarStyle = SystemBarStyle.light(canvas, canvas),
                navigationBarStyle = SystemBarStyle.light(canvas, canvas)
            )
        } else {
            enableEdgeToEdge(
                statusBarStyle = SystemBarStyle.dark(canvas),
                navigationBarStyle = SystemBarStyle.dark(canvas)
            )
        }
        // With 3-button navigation Android otherwise paints a translucent scrim
        // over the bar; the app already draws its own gradient behind it.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) window.isNavigationBarContrastEnforced = false
        super.onCreate(savedInstanceState)
        val appState = ViewModelProvider(this)[KTestActivityState::class.java]
        setContent {
            // Hoisted theme state: the Settings switcher changes it live
            // and persists AppTheme.prefValue under "app_theme".
            var appTheme by remember { mutableStateOf(initialTheme) }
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
    val settings = SettingsState(application.getSharedPreferences("ktest_android", Context.MODE_PRIVATE))
    val routePlan = RoutePlanState()
    val routeTargets = RouteTargetsState()
    // Pending UI commands survive Activity recreation, just like the service.
    // These flags only describe command delivery, not actual tunnel health.
    var connecting by mutableStateOf(false)
    var disconnecting by mutableStateOf(false)
    var connectRequestedAt by mutableLongStateOf(0L)
    var disconnectRequestedAt by mutableLongStateOf(0L)
    var checkingRoute by mutableStateOf(false)
    var routeReport by mutableStateOf<JSONObject?>(null)
    var routeReportSession by mutableLongStateOf(0L)
    var error by mutableStateOf<String?>(null)
}


// A saved native method can disappear after a core upgrade or a mode change.
// Validate it against the same Go-owned method catalog used by the selector.
// Falling back to Auto never switches the user to another backend: Go's
// Aether/Psiphon/Tor mode policies enforce the actual permitted protocols.
private fun validNativeMethod(mode: String, saved: String): String {
    if (mode == "sni-spoof") return saved.takeUnless { it == "auto" }.orEmpty()
    if (mode == "lantern" || mode == "mozilla") return saved.trim().uppercase().takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } } ?: "auto"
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
    var routesSection by rememberSaveable { mutableStateOf(ROUTES_SECTION_PLAN) }
    var settingsCategory by rememberSaveable { mutableIntStateOf(-1) }
    var shapingEntry by rememberSaveable { mutableStateOf("sni") }
    var fromConnectTuning by rememberSaveable { mutableStateOf(false) }
    fun selectTab(next: Int) {
        if (fromConnectTuning || (next == TAB_SETTINGS && tab == TAB_SETTINGS)) {
            settingsCategory = -1
            fromConnectTuning = false
        }
        tab = next
    }
    BackHandler(enabled = tab != TAB_CONNECT) { selectTab(TAB_CONNECT) }
    val scrolls = listOf(rememberScrollState(), rememberScrollState(), rememberScrollState(), rememberScrollState())
    val pageState = rememberSaveableStateHolder()
    val keyboardVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    val wideNavigation = androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp >= 600
    // The floating tab bar sits above the system navigation bar (3-button mode
    // is taller than gesture mode), so scrolled content must clear both.
    var modeId by rememberSaveable { mutableStateOf((prefs.getString("mode", "aether") ?: "aether").let { saved ->
        if (saved == "serverless") "aether" else saved
    }) }
    LaunchedEffect(Unit) {
        if (prefs.getString("mode", null) == "serverless") prefs.edit().putString("mode", "aether").apply()
    }
    var upstream by remember { mutableStateOf(prefs.getString("upstream_$modeId", "") ?: "") }
    var nativeMethod by remember { mutableStateOf(validNativeMethod(modeId, prefs.getString("method_$modeId", "auto") ?: "auto")) }
    // Never call Go/JNI status APIs synchronously during composition: the VPN
    // capability check may inspect or recover native packet adapters.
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
    val settings = appState.settings
    val routePlan = appState.routePlan
    val routeTargets = appState.routeTargets
    val proxySnapshot by ProxyService.snapshot.collectAsStateWithLifecycle()
    val serviceConnectionState = proxySnapshot.connectionState
    val exitReport = proxySnapshot.verifiedExitReport
    val exitBusy = proxySnapshot.exitCheckInProgress
    val exitError = proxySnapshot.exitCheckError
    val serviceTransitioning = serviceConnectionState in setOf("connecting", "recovering", "verifying", "activating_vpn", "disconnecting")
    // A listening Go SOCKS port is not a verified exit. The owning service
    // distinguishes connected and limited after a real HTTPS IP preflight.
    val running = serviceConnectionState in setOf("connected", "limited")
    // Active service inputs take precedence over editable persisted settings.
    val activeMode = modes.firstOrNull { it.id == (proxySnapshot.activeSettings?.mode ?: modeId) } ?: modes.first()
    val effectiveCoverage = proxySnapshot.activeSettings?.let {
        it.requestedCoverage
    } ?: coverage
    val manualTesting = routePlan.manualBusy
    val scanBusy = tools.cdnMonitoring || tools.cdnStarting || tools.cdnStatus.optBoolean("running")
    val offline = !settings.connectionTaskBusy && !tools.networkTaskBusy && !scanBusy && !routeTargets.busy && !running && !connecting && !disconnecting && !connectAfterConsent && !routePlan.busy &&
        !serviceTransitioning && canStartNativeSession(proxySnapshot, vpnSnapshot)
    val routeStatusReady = routePlan.report != null && routePlan.readError == null
    val scanStatusReady = tools.cdnStatusLoaded && tools.cdnStatusError == null
    // Failure to read a diagnostic status must not make Fast unusable.
    // Go independently checks whether an active scan is incompatible with startup.
    val connectBlocked = routePlan.busy ||
        routeTargets.busy || scanBusy || settings.connectionTaskBusy || tools.networkTaskBusy ||
        proxySnapshot.cleanupPending || vpnSnapshot.cleanupPending
    // Recheck actual state at invocation, not only a potentially stale enabled flag.
    val canStartOffline: () -> Boolean = {
        !settings.connectionTaskBusy && !tools.networkTaskBusy && !tools.cdnStarting && !tools.cdnMonitoring &&
            !tools.cdnStatus.optBoolean("running") && !routePlan.busy && !routeTargets.busy &&
            !connecting && !disconnecting && !connectAfterConsent &&
            canStartNativeSession(ProxyService.snapshot.value, KTestVpnService.snapshot.value)
    }
    val canTestRoutes = offline && destinationFamily == "both" && routeStatusReady && !routeTargets.busy && !settings.caBusy &&
        !scanBusy && scanStatusReady && activeMode.id in listOf("balanced", "fast")
    val linkState = when {
        (proxySnapshot.cleanupPending && serviceConnectionState == "failed") ||
            (vpnSnapshot.cleanupPending && vpnState == "failed") -> LinkState.Unavailable
        disconnecting || serviceConnectionState == "disconnecting" ||
            proxySnapshot.cleanupPending || vpnSnapshot.cleanupPending -> LinkState.Disconnecting
        serviceConnectionState in setOf("connecting", "recovering", "verifying", "activating_vpn") -> LinkState.Connecting
        serviceConnectionState == "failed" && !connecting -> if (activeMode.available) LinkState.Idle else LinkState.Unavailable
        running -> LinkState.Active
        (connecting || connectAfterConsent) && !manualTesting -> LinkState.Connecting
        !activeMode.available -> LinkState.Unavailable
        else -> LinkState.Idle
    }

    val notificationConsent = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Connection continues if notifications are declined. */ }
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
                    putExtra(ProxyService.EXTRA_TITLE, activeMode.title)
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
    val selectProtocol: (String, String) -> Unit = { pickedMode, pickedMethod ->
        if (offline && !routeTargets.busy) {
            modeId = pickedMode
            upstream = prefs.getString("upstream_$pickedMode", "") ?: ""
            val resolved = validNativeMethod(pickedMode, pickedMethod)
            nativeMethod = resolved
            prefs.edit()
                .putString("mode", pickedMode)
                .putString("method_$pickedMode", resolved)
                .apply()
            settings.tls.quickError = ""
            settings.tls.quickMessage = ""
            error = null
            ProxyService.lastError = null
            selectTab(TAB_CONNECT)
        }
    }
    val openUrl: (String) -> Unit = { url ->
        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    }

    // Local flags bridge asynchronous Android command delivery only.
    // Service snapshots own actual connection state, not native diagnostic JSON.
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
                // ACTION_CONNECT has not yet been acknowledged.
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

    // One bounded timer per command, rather than repeating polls.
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

    // Settings gets one local report when opened or a session activates;
    // no recurring network probe or Settings polling is introduced.
    LaunchedEffect(tab, proxySnapshot.activeSettings) {
        if (tab == TAB_SETTINGS && proxySnapshot.activeSettings != null) {
            try { status = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.proxyStatus()) } }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { status = JSONObject() }
        }
    }

    // Native startup details and counters are display-only telemetry. The Go
    // bridge exposes a pull API for them. Never sample while idle or off-screen.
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
                // Sample fast during startup transitions; ease off to 10s while connected to save battery.
                delay(if (serviceTransitioning) 2_000L else 10_000L)
            }
        }
    }

    // Reconcile on entry/resume, tab changes, session transitions and local
    // commands. Read only the diagnostic that is actually still running;
    // a completed or idle diagnostic does not need periodic disk/JNI reads.
    key(tab, serviceConnectionState, routePlan.starting, routePlan.canceling,
        routePlan.changedProfileAt, tools.cdnStarting, tools.cdnMonitoring) {
        WhileVisible {
            var readRoute = !routePlan.starting && !routePlan.canceling
            var readCdn = !tools.cdnStarting && !tools.cdnMonitoring
            var routeRetry = true
            var cdnRetry = true
            while (isActive && (readRoute || readCdn)) {
                if (readRoute) {
                    try {
                        val report = withContext(Dispatchers.IO) {
                            JSONObject(Mobilebridge.routeTestStatus(privateDir, "balanced"))
                        }
                        if (!routePlan.starting && !routePlan.canceling) {
                            if (routePlan.report?.toString() != report.toString()) routePlan.report = report
                            routePlan.readError = null
                        }
                        readRoute = report.optBoolean("running")
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        routePlan.readError = e.message ?: "Could not read saved route observations"
                        readRoute = routePlan.busy || routeRetry
                        routeRetry = false
                    }
                }
                if (readCdn) {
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
                }
                if (readRoute || readCdn) delay(1_500L)
            }
        }
    }
    LaunchedEffect(proxySnapshot.connectedAt) {
        if (appState.routeReportSession != proxySnapshot.connectedAt) routeReport = null
    }
    LaunchedEffect(serviceConnectionState, tab) {
        if (serviceConnectionState == "failed" && tab == TAB_CONNECT) scrolls[TAB_CONNECT].animateScrollTo(0)
        if (!running && !serviceTransitioning) {
            routeReport = null
            status = JSONObject()
        }
    }

    val onTestRoutes: () -> Unit = {
        if (canTestRoutes && canStartOffline()) {
            routePlan.starting = true
            routePlan.error = null
            val mode = activeMode.id
            val testUpstream = connectionUpstream(mode, upstream)
            scope.launch {
                try {
                    val options = ConnectionOptions.read(appContext)
                    routePlan.report = withContext(Dispatchers.IO) {
                        val fronting = options.checkedFronting(privateDir)
                        ProxyService.prepareUnderlyingNetwork(appContext)
                        options.applyToBridge("both")
                        Mobilebridge.startRouteTest(mode, testUpstream,
                            appContext.applicationInfo.nativeLibraryDir, privateDir, fronting)
                        JSONObject(Mobilebridge.routeTestStatus(privateDir, mode))
                    }
                    routePlan.readError = null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    routePlan.error = e.message ?: "Could not start manual route test"
                } finally {
                    routePlan.starting = false
                }
            }
        }
    }
    val onCancelRouteTest: () -> Unit = {
        if (routePlan.manualBusy && !routePlan.starting && !routePlan.canceling) {
            routePlan.canceling = true
            scope.launch {
                try { withContext(Dispatchers.IO) { Mobilebridge.cancelRouteTest() } }
                catch (e: CancellationException) { throw e }
                catch (e: Exception) { routePlan.error = e.message ?: "Could not cancel manual route test" }
                finally { routePlan.canceling = false }
            }
        }
    }
    Box(Modifier.fillMaxSize().background(LocalNoirColors.current.canvas)) {
        val isGlass = LocalAppTheme.current == AppTheme.Glass
        val themeColors = LocalNoirColors.current
        // Layered liquid-glass ambient backdrop gives frosted cards real depth.
        val glow by animateColorAsState(
            when (linkState) {
                LinkState.Active -> themeColors.connected
                LinkState.Connecting -> themeColors.accent
                else -> if (isGlass) DesignTokens.glassAmbientTop else K.bgGlow
            },
            tween(280), label = "glow"
        )
        Box(Modifier.fillMaxWidth().height(500.dp).background(
            Brush.verticalGradient(listOf(glow.copy(alpha = when {
                linkState == LinkState.Active || linkState == LinkState.Connecting -> if (isGlass) .34f else .14f
                isGlass -> .58f
                else -> .9f
            }), Color.Transparent))
        ))
        if (isGlass) {
            // Rich layered chromatic lagoon orbs behind smoked translucent glass panes.
            val orbColor = if (linkState == LinkState.Active) themeColors.connected else DesignTokens.glassAmbientTop
            androidx.compose.foundation.Canvas(Modifier.fillMaxSize()) {
                drawCircle(
                    Brush.radialGradient(
                        listOf(orbColor.copy(alpha = 0.44f), Color.Transparent),
                        center = androidx.compose.ui.geometry.Offset(size.width * 0.18f, size.height * 0.14f),
                        radius = size.maxDimension * 0.56f
                    ),
                    radius = size.maxDimension * 0.56f,
                    center = androidx.compose.ui.geometry.Offset(size.width * 0.18f, size.height * 0.14f)
                )
                drawCircle(
                    Brush.radialGradient(
                        listOf(DesignTokens.glassAmbientMid.copy(alpha = 0.34f), Color.Transparent),
                        center = androidx.compose.ui.geometry.Offset(size.width * 0.88f, size.height * 0.46f),
                        radius = size.maxDimension * 0.50f
                    ),
                    radius = size.maxDimension * 0.50f,
                    center = androidx.compose.ui.geometry.Offset(size.width * 0.88f, size.height * 0.46f)
                )
                drawCircle(
                    Brush.radialGradient(
                        listOf(themeColors.accent.copy(alpha = 0.24f), Color.Transparent),
                        center = androidx.compose.ui.geometry.Offset(size.width * 0.32f, size.height * 0.90f),
                        radius = size.maxDimension * 0.48f
                    ),
                    radius = size.maxDimension * 0.48f,
                    center = androidx.compose.ui.geometry.Offset(size.width * 0.32f, size.height * 0.90f)
                )
            }
        }
        Row(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Top))) {
            if (wideNavigation) {
                NavigationRail(
                    modifier = Modifier.fillMaxHeight().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom)),
                    containerColor = K.surface,
                    windowInsets = WindowInsets(0, 0, 0, 0)
                ) {
                    for ((index, item) in navigationItems.withIndex()) {
                        NavigationRailItem(selected = tab == index, onClick = { selectTab(index) },
                            icon = { Icon(item.second, null) }, label = { Text(item.first) },
                            colors = NavigationRailItemDefaults.colors(
                                selectedIconColor = K.mint, selectedTextColor = K.mint,
                                indicatorColor = K.surfaceHigh, unselectedIconColor = K.muted, unselectedTextColor = K.muted))
                    }
                }
            }
            Column(Modifier.weight(1f).fillMaxHeight().then(
                if (wideNavigation) Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
                else Modifier
            )) {
            // Connect has its own large status title; a second pill there only repeats it.
            Header(linkState, proxySnapshot, vpnSnapshot, showStatus = tab != TAB_CONNECT)
            AnimatedContent(tab, Modifier.weight(1f).fillMaxWidth().imePadding(), label = "tab",
                contentAlignment = Alignment.TopCenter,
                transitionSpec = { fadeIn(tween(220)) togetherWith fadeOut(tween(150)) }) { page ->
                pageState.SaveableStateProvider(page) {
                BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                val gutter = if (maxWidth < 360.dp) 12.dp else 20.dp
                Column(
                    Modifier.widthIn(max = 720.dp).fillMaxSize().then(
                        if (page == TAB_SETTINGS) Modifier.padding(horizontal = gutter)
                        else Modifier.verticalScroll(scrolls[page]).padding(horizontal = gutter)
                            .padding(top = 8.dp, bottom = 24.dp)
                    )
                ) {
                    when (page) {
                        TAB_CONNECT -> ConnectScreen(
                            activeMode = activeMode, state = linkState, status = status,
                            exitReport = exitReport, exitBusy = exitBusy, exitError = exitError,
                            servicePhase = serviceConnectionState, connectedAt = proxySnapshot.connectedAt,
                            upstream = proxySnapshot.activeSettings?.requestedUpstream ?: connectionUpstream(activeMode.id, upstream),
                            onUpstream = { if (offline) { upstream = it; prefs.edit().putString("upstream_$modeId", it).apply() } },
                            nativeMethod = proxySnapshot.activeSettings?.requestedMethod ?: nativeMethod,
                            onNativeMethod = {
                                if (offline) {
                                    nativeMethod = it
                                    prefs.edit().putString("method_$modeId", it).apply()
                                    settings.tls.quickError = ""
                                    settings.tls.quickMessage = ""
                                }
                            },
                            error = error, onDismissError = { error = null; ProxyService.lastError = null },
                            routePlan = routePlan, connectBlocked = connectBlocked, scanBusy = scanBusy,
                            canTestRoutes = canTestRoutes,
                            onTestRoutes = onTestRoutes,
                            onCancelRouteTest = onCancelRouteTest,
                            routeReport = routeReport.takeIf { appState.routeReportSession == proxySnapshot.connectedAt && running }, checkingRoute = checkingRoute,
                            onCheckRoute = {
                                if (running && !checkingRoute && !routePlan.busy) {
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
                                            if (sameSession()) error = e.message ?: "Route check failed"
                                        } finally {
                                            checkingRoute = false
                                        }
                                    }
                                }
                            },
                            onMode = {
                                if (offline && !routeTargets.busy) {
                                    modeId = it
                                    upstream = prefs.getString("upstream_$it", "") ?: ""
                                    nativeMethod = validNativeMethod(it, prefs.getString("method_$it", "auto") ?: "auto")
                                    prefs.edit().putString("mode", it).apply()
                                    error = null
                                    ProxyService.lastError = null
                                }
                            },
                            coverage = effectiveCoverage, vpnActive = vpnState == "tun_running_unverified",
                            vpnReport = vpnCapability, ipv6RouteInstalled = vpnSnapshot.ipv6RouteInstalled,
                            destinationFamily = proxySnapshot.activeSettings?.family ?: destinationFamily,
                            onDestinationFamily = { value ->
                                if (offline) {
                                    destinationFamily = value
                                    prefs.edit().putString("destination_family", value).apply()
                                }
                            },
                            onCoverage = {
                                if (offline) {
                                    coverage = it
                                    prefs.edit().putString("coverage", it).apply()
                                }
                            },
                            onPower = {
                                error = null
                                when (linkState) {
                                    LinkState.Active, LinkState.Connecting -> {
                                        if (connectAfterConsent) {
                                            // Ignore a late permission grant after canceling the request.
                                            connectAfterConsent = false
                                        } else {
                                            // Animate immediately; service teardown runs asynchronously.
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
                                        if (activeMode.available && !connectBlocked && canStartOffline()) {
                                            val saved = startWithSavedAetherOptions(
                                                save = { activeMode.id != "aether" || settings.tls.saveQuickOptions(prefs, nativeMethod) },
                                                start = {
                                                    val consent = if (effectiveCoverage != "proxy") VpnService.prepare(context) else null
                                                    if (consent != null) {
                                                        connectAfterConsent = true
                                                        vpnConsent.launch(consent)
                                                    } else launchConnect()
                                                }
                                            )
                                            if (!saved) error = settings.tls.quickError
                                        } else if (connectBlocked) {
                                            error = "Finish the current route task before connecting."
                                        }
                                    }
                                }
                            },
                            onCopy = copy,
                            shaping = settings.tls,
                            onShaping = { axis ->
                                shapingEntry = axis
                                fromConnectTuning = true
                                settingsCategory = 10
                                tab = TAB_SETTINGS
                            },
                            onSaveAether = {
                                if (canStartOffline()) settings.tls.saveQuickOptions(prefs, nativeMethod)
                            },
                            onOpenRoutes = { section ->
                                routesSection = section
                                selectTab(TAB_ROUTES)
                            },
                            onSelectProtocol = selectProtocol
                        )
                        TAB_ROUTES -> RoutesScreen(
                            section = routesSection,
                            onSectionChange = { routesSection = it },
                            routePlan = routePlan,
                            connected = linkState == LinkState.Active,
                            connecting = linkState == LinkState.Connecting,
                            canTestRoutes = canTestRoutes,
                            onTestRoutes = onTestRoutes,
                            onCancelRouteTest = onCancelRouteTest,
                            planApplicable = (activeMode.id == "balanced" || activeMode.id == "fast") &&
                                destinationFamily == "both",
                            routeTargets = routeTargets, scope = scope, privateDir = privateDir,
                            targetsEditable = offline, canStart = canStartOffline,
                            caFingerprint = settings.caReport?.optString("fingerprint").orEmpty(),
                            onTargetsChanged = {
                                routePlan.changedProfileAt = routePlan.report?.optJSONObject("profile")?.optString("completed_at").orEmpty()
                            },
                            preferences = prefs,
                            activeMode = activeMode.id,
                            activeMethod = proxySnapshot.activeSettings?.requestedMethod ?: nativeMethod,
                            onSelectProtocol = selectProtocol
                        )
                        TAB_TOOLS -> ToolsScreen(tools, scope, copy, offlineAllowed = offline,
                            scanAllowed = offline && routeStatusReady && !routeTargets.busy,
                            canStart = canStartOffline)
                        else -> SettingsScreen(
                            s = settings, scope = scope,
                            routeTargets = routeTargets, targetsEditable = offline, canStart = canStartOffline,
                            manualTesting = manualTesting,
                            onTargetsChanged = {
                                routePlan.changedProfileAt = routePlan.report?.optJSONObject("profile")?.optString("completed_at").orEmpty()
                            },
                            nativeLibraryDir = context.applicationInfo.nativeLibraryDir,
                            active = proxySnapshot.activeSettings, coreStatus = status,
                            serviceState = serviceConnectionState,
                            onRefreshCore = {
                                scope.launch {
                                    try {
                                        status = withContext(Dispatchers.IO) { JSONObject(Mobilebridge.proxyStatus()) }
                                    } catch (e: CancellationException) { throw e }
                                    catch (_: Exception) { status = JSONObject() }
                                }
                            },
                            vpn = vpnCapability, vpnServiceState = vpnState, ipv6RouteInstalled = vpnSnapshot.ipv6RouteInstalled,
                            vpnError = vpnSnapshot.lastError,
                            openUrl = openUrl,
                            category = settingsCategory,
                            shapingEntry = shapingEntry,
                            fromConnectTuning = fromConnectTuning,
                            onCategoryChange = { next ->
                                if (next == -1 && fromConnectTuning) selectTab(TAB_CONNECT)
                                else {
                                    if (next == 10 && settingsCategory != 10) shapingEntry = "sni"
                                    settingsCategory = next
                                }
                            },
                            theme = appTheme,
                            onThemeChange = onThemeChange,
                            onOpenRoutes = { section ->
                                routesSection = section
                                selectTab(TAB_ROUTES)
                            }
                        )
                    }
                }
                }
                }
            }
            // Reserve the tab bar's actual measured height rather than overlaying
            // scrollable controls. It can grow with accessibility font scaling.
            if (!wideNavigation && !keyboardVisible) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    BottomNav(tab, { selectTab(it) }, Modifier.widthIn(max = 720.dp))
                }
            }
            }
        }
    }
}

@Composable
private fun Header(state: LinkState, proxy: ProxyServiceSnapshot, vpn: VpnServiceSnapshot, showStatus: Boolean) {
    val colors = LocalNoirColors.current
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        AppMark(34.dp)
        Spacer(Modifier.width(11.dp))
        Text("KTest", color = colors.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp,
            modifier = Modifier.weight(1f))
        if (showStatus) when (state) {
            LinkState.Active -> {
                val label = activeConnectionLabel(proxy, vpn)
                StatusPill(label, when (label) { "Connected", "VPN active" -> colors.connected; "Exit check failed", "VPN inactive" -> colors.error; else -> colors.probing })
            }
            LinkState.Connecting -> StatusPill(if (proxy.connectionState == "recovering") "Recovering" else "Connecting", colors.accent)
            LinkState.Disconnecting -> StatusPill("Disconnecting", colors.probing)
            LinkState.Unavailable -> StatusPill("Unavailable", colors.probing)
            LinkState.Idle -> if (proxy.lastError != null || vpn.lastError != null) StatusPill("Failed", colors.error) else StatusPill("Offline", colors.textSecondary)
        }
    }
}

private val navigationItems = appTabLabels.zip(
    listOf(KIcons.Power, KIcons.Route, KIcons.Wrench, KIcons.Settings))

@Composable
private fun BottomNav(selected: Int, onSelect: (Int) -> Unit, modifier: Modifier) {
    val colors = LocalNoirColors.current
    val isGlass = LocalAppTheme.current == AppTheme.Glass
    val shape = if (isGlass) CircleShape else RoundedCornerShape(26.dp)
    val itemShape = if (isGlass) CircleShape else RoundedCornerShape(20.dp)
    val containerMod = modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
        .padding(horizontal = 18.dp, vertical = 10.dp).fillMaxWidth()
        .selectableGroup().clip(shape).background(if (isGlass) colors.surface else K.surface)
    val rimMod = if (isGlass) {
        containerMod
            .background(DesignTokens.glassCardSheen)
            .glassInnerLip(shape)
            .border(DesignTokens.hairline, DesignTokens.glassRimBrush, shape)
            .padding(5.dp)
    } else {
        containerMod.border(1.dp, colors.border, shape).padding(5.dp)
    }
    BoxWithConstraints(rimMod) {
        val count = navigationItems.size.coerceAtLeast(1)
        val slotWidth = maxWidth / count
        val targetX = slotWidth * selected
        // Dual-edge elastic droplet indicator: front edge leads, back edge trails and snaps!
        val edgeA by androidx.compose.animation.core.animateDpAsState(
            targetValue = targetX,
            animationSpec = androidx.compose.animation.core.spring(dampingRatio = 0.62f, stiffness = 430f),
            label = "navDropA"
        )
        val edgeB by androidx.compose.animation.core.animateDpAsState(
            targetValue = targetX,
            animationSpec = androidx.compose.animation.core.spring(dampingRatio = 0.72f, stiffness = 195f),
            label = "navDropB"
        )
        val dropLeft = minOf(edgeA, edgeB)
        val dropWidth = (maxOf(edgeA, edgeB) - dropLeft) + slotWidth
        val isLight = LocalAppTheme.current == AppTheme.Light
        val activePillBg = when {
            isLight -> Color(0xFF14181E)
            isGlass -> Color(0xF0FFFFFF)
            else -> Color(0xFFF5F6FA)
        }
        // Elastic sliding capsule droplet behind the tab icons.
        Box(
            Modifier
                .offset(x = dropLeft)
                .width(dropWidth)
                .height(54.dp)
                .clip(itemShape)
                .background(activePillBg)
                .then(if (isGlass) Modifier.glassInnerLip(itemShape, Color(0x88FFFFFF)) else Modifier)
        )
        Row(Modifier.fillMaxWidth()) {
            for ((index, item) in navigationItems.withIndex()) {
                val active = index == selected
                val interaction = remember { MutableInteractionSource() }
                val activeFg = if (isLight) Color.White else Color(0xFF0A0D12)
                val fg by animateColorAsState(if (active) activeFg else colors.textSecondary, label = "navFg")
                Column(
                    Modifier.weight(1f).pressSpring(interaction, 0.94f).heightIn(min = 54.dp).clip(itemShape)
                        .selectable(selected = active, interactionSource = interaction, indication = null, role = Role.Tab) { onSelect(index) }
                        .padding(horizontal = 2.dp, vertical = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Icon(item.second, null, tint = fg, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.height(3.dp))
                    Text(item.first, color = fg, fontSize = 11.sp,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium)
                }
            }
        }
    }
}
