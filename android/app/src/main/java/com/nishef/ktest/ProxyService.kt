package com.nishef.ktest

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.IBinder
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.TimeoutCancellationException
import mobilebridge.Mobilebridge
import org.json.JSONObject
import java.io.File

/**
 * Android lifecycle adapter for the existing Go proxy.
 * No transport, Tor, VPN or routing policy lives in this Kotlin service.
 */
class ProxyService : Service() {
    companion object {
        const val ACTION_CONNECT = "com.nishef.ktest.CONNECT"
        const val ACTION_STOP = "com.nishef.ktest.DISCONNECT"
        private const val ACTION_RECONNECT = "com.nishef.ktest.RECONNECT_AFTER_NETWORK_CHANGE"
        private const val EXTRA_AUTOMATIC_RECOVERY = "automatic_recovery"
        private const val EXTRA_RECOVERY_EPOCH = "recovery_epoch"
        private const val MAX_AUTOMATIC_RECOVERIES = 2
        const val EXTRA_MODE = "mode"
        const val EXTRA_UPSTREAM = "upstream"
        const val EXTRA_METHOD = "method"
        const val EXTRA_TITLE = "title"
        const val EXTRA_VPN = "vpn"
        const val EXTRA_COVERAGE = "coverage"
        const val EXTRA_DESTINATION_FAMILY = "destination_family"
        // App-wide foreground notification shared with KTestVpnService.
        internal const val CHANNEL = "ktest_proxy"
        internal const val NOTIFICATION_ID = 42
        const val ACTION_VERIFY_EXIT = "com.nishef.ktest.VERIFY_EXIT"
        const val ACTION_REFRESH_NOTIFICATION = "com.nishef.ktest.REFRESH_STATUS"
        private val mutableSnapshot = MutableStateFlow(ProxyServiceSnapshot())
        internal val snapshot = mutableSnapshot.asStateFlow()
        // Outlives an individual Android Service only for bounded ownership
        // cleanup. The published gate prevents another owner from starting.
        private val destructionScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        var destinationFamily: String
            get() = mutableSnapshot.value.destinationFamily
            private set(value) { mutableSnapshot.update { it.copy(destinationFamily = value) } }
        var lastError: String?
            get() = mutableSnapshot.value.lastError
            set(value) { mutableSnapshot.update { it.copy(lastError = value) } }
        var connectionState: String
            get() = mutableSnapshot.value.connectionState
            private set(value) { mutableSnapshot.update {
                it.copy(connectionState = value,
                    activeSettings = if (value in setOf("connected", "limited")) it.activeSettings else null)
            } }
        var connectedAt: Long
            get() = mutableSnapshot.value.connectedAt
            set(value) { mutableSnapshot.update { it.copy(connectedAt = value) } }
        var verifiedExitIP: String
            get() = mutableSnapshot.value.verifiedExitIP
            private set(value) { mutableSnapshot.update { it.copy(verifiedExitIP = value) } }
        var verifiedExitCountry: String
            get() = mutableSnapshot.value.verifiedExitCountry
            private set(value) { mutableSnapshot.update { it.copy(verifiedExitCountry = value) } }
        var verifiedExitReport: String
            get() = mutableSnapshot.value.verifiedExitReport
            private set(value) { mutableSnapshot.update { it.copy(verifiedExitReport = value) } }
        var exitCheckError: String
            get() = mutableSnapshot.value.exitCheckError
            private set(value) { mutableSnapshot.update { it.copy(exitCheckError = value) } }
        var exitCheckInProgress: Boolean
            get() = mutableSnapshot.value.exitCheckInProgress
            private set(value) { mutableSnapshot.update { it.copy(exitCheckInProgress = value) } }

        /** Set a per-network cache key before connecting or measuring; no SSID/BSSID is stored. */
        internal fun prepareUnderlyingNetwork(context: Context) {
            val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
            val network = cm.activeNetwork ?: error("No underlying Android network available")
            val caps = cm.getNetworkCapabilities(network)
                ?: error("Android network capabilities are unavailable")
            // Before starting KTest VPN, an existing third-party VPN can be
            // the active network in proxy-only mode. Treat it as a distinct
            // transport instead of forbidding safe layered usage.
            val kind = when {
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }
            val boot = runCatching {
                android.provider.Settings.Global.getInt(context.contentResolver,
                    android.provider.Settings.Global.BOOT_COUNT, -1)
            }.getOrDefault(-1)
            Mobilebridge.setRouteNetworkToken("$kind:$boot:${network.networkHandle}")
            val links = cm.getLinkProperties(network)
            val hasV6Route = links?.routes?.any {
                it.destination.address is java.net.Inet6Address && it.destination.prefixLength == 0
            } == true
            Mobilebridge.setOuterIPv6Available(links != null, hasV6Route)
        }


    }

    private val worker = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var ownsCore = false
    private val mutex = Mutex()
    private val exitCheckMutex = Mutex()
    @Volatile private var sessionGeneration = 0L
    private var startup: Job? = null
    private var teardown: Job? = null
    @Volatile private var wanted = false
    @Volatile private var stopping = false
    @Volatile private var networkWatch: ConnectivityManager.NetworkCallback? = null
    @Volatile private var networkInvalidated = false
    @Volatile private var activeRequest: Intent? = null
    private var activeOptions: ConnectionOptions? = null
    @Volatile private var pendingReconnect: Intent? = null
    @Volatile private var pendingUnderlyingNetwork: Network? = null
    @Volatile private var reconnectJob: Job? = null
    @Volatile private var reconnectEpoch = 0
    private var automaticRecoveryAttempts = 0

    // A listening local proxy and an active TUN are not public Internet proof.
    // The HTTPS trace is requested through KTest's own SOCKS policy. A filtered
    // trace endpoint gives a limited status without blocking local traffic.
    private suspend fun verifyPublicExit(generation: Long, manual: Boolean = false): Boolean = exitCheckMutex.withLock {
        if (!wanted || generation != sessionGeneration || networkInvalidated) return@withLock false
        exitCheckInProgress = true
        try {
            // Explicitly measure both destination families through the live
            // SOCKS policy. A successful IPv4 trace cannot certify IPv6.
            val result = runCatching { JSONObject(Mobilebridge.publicIPForFamily(true, destinationFamily)) }
            if (!wanted || generation != sessionGeneration || networkInvalidated) return@withLock false
            val report = result.getOrNull()
            val ip = report?.optString("ip").orEmpty()
            if (ip.isNotBlank()) {
                mutableSnapshot.update {
                    it.copy(verifiedExitIP = ip, verifiedExitCountry = report?.optString("country").orEmpty(),
                        verifiedExitReport = report.toString(), exitCheckError = "")
                }
                true
            } else {
                // A successful check from minutes ago is not current reachability.
                // Keep the local listener up, but downgrade the displayed proof.
                mutableSnapshot.update {
                    it.copy(verifiedExitIP = "", verifiedExitCountry = "", verifiedExitReport = "",
                        exitCheckError = result.exceptionOrNull()?.message
                            ?: "Public IP check did not return a verifiable exit")
                }
                false
            }
        } finally {
            if (!manual && generation == sessionGeneration) exitCheckInProgress = false
        }
    }

    // Only add a newly proven IPv6 route via the serialized recovery path.
    // Do not tear down a dual-stack VPN on one transient trace failure;
    // its already-installed v6 route remains managed and can recover.
    private fun recoverNewIPv6Route(): Boolean {
        if (activeRequest?.getStringExtra(EXTRA_MODE) == "serverless") return false
        if (destinationFamily != "both" || activeRequest?.getBooleanExtra(EXTRA_VPN, false) != true ||
            KTestVpnService.state != "tun_running_unverified" || KTestVpnService.ipv6RouteInstalled) return false
        val proven = runCatching {
            JSONObject(verifiedExitReport).optJSONObject("ipv6")?.optString("ip").orEmpty().contains(':')
        }.getOrDefault(false)
        return proven && requestAutomaticRecovery()
    }

    // Reconnect after a network handover to refresh DNS and transport state.
    private fun prepareServerlessAssets(): String {
        val directory = File(filesDir, "xray-serverless-assets")
        if (Mobilebridge.serverlessAssetsValid(directory.canonicalPath)) return directory.canonicalPath
        check(directory.isDirectory || directory.mkdirs()) { "Cannot create private Xray asset directory" }
        // Copy only if absent or damaged; every private copy is checked by Go
        // against the pinned hashes derived from the signed APK Xray archive.
        for (name in listOf("geoip.dat", "geosite.dat")) {
            val output = File(directory, name)
            val staged = File.createTempFile("xray-", ".tmp", directory)
            try {
                assets.open("xray/$name").use { source ->
                    staged.outputStream().use { destination -> source.copyTo(destination) }
                }
                check(staged.renameTo(output)) { "Cannot stage verified Xray data" }
            } finally {
                staged.delete()
            }
        }
        check(Mobilebridge.serverlessAssetsValid(directory.canonicalPath)) {
            "Serverless GeoIP/GeoSite data failed packaged SHA-256 verification"
        }
        return directory.canonicalPath
    }

    @Synchronized private fun watchBalancedNetwork(expectedHandle: Long) {
        clearNetworkWatch()
        networkInvalidated = false
        val manager = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                // Our own TUN can briefly appear as a new default network on
                // some devices; it is not an underlying Wi-Fi/cellular handover.
                // KTest's own VPN is not a physical network handover. Keep
                // proxy-only compatibility with a user-managed third-party VPN.
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    (activeRequest?.getBooleanExtra(EXTRA_VPN, false) == true ||
                        KTestVpnService.state in setOf("starting", "preparing", "tun_running_unverified", "stopping"))) return
                if ((network.networkHandle != expectedHandle || networkInvalidated) &&
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    invalidateBalancedNetwork(network, this)
                }
            }
            override fun onLost(network: Network) {
                if (network.networkHandle != expectedHandle) return
                // onLost can mean "no longer default" rather than physically
                // gone. Check on the service worker, outside the callback.
                val watcher = this
                worker.launch {
                    delay(350)
                    val stillPresent = manager.allNetworks.any { it.networkHandle == expectedHandle }
                    if (!stillPresent) invalidateBalancedNetwork(null, watcher)
                }
            }
        }
        networkWatch = cb
        try {
            manager.registerDefaultNetworkCallback(cb)
        } catch (e: Exception) {
            networkWatch = null
            throw e
        }
    }

    /** Debounce network handovers, then rebuild the entire session on the new underlying network. */
    @Synchronized private fun invalidateBalancedNetwork(candidate: Network?, watcher: ConnectivityManager.NetworkCallback) {
        // Old callbacks can still arrive after unregister, including delayed onLost tasks.
        if (networkWatch !== watcher || !wanted || stopping || activeRequest == null) return
        // The callback already supplied capabilities; revalidate on the worker.
        if (candidate != null) pendingUnderlyingNetwork = candidate
        networkInvalidated = true
        connectionState = "recovering"
        lastError = null
        if (reconnectJob?.isActive == true) return
        val generation = sessionGeneration
        reconnectJob = worker.launch {
            val manager = getSystemService(ConnectivityManager::class.java)
            val deadline = SystemClock.elapsedRealtime() + 20_000L
            while (wanted && isActive && networkWatch === watcher && sessionGeneration == generation &&
                SystemClock.elapsedRealtime() < deadline) {
                // onLost can arrive without a replacement callback. Re-read the
                // actual default only during recovery, never start an active scan.
                if (pendingUnderlyingNetwork == null) {
                    val current = manager.activeNetwork
                    val caps = current?.let { manager.getNetworkCapabilities(it) }
                    val ownVpn = activeRequest?.getBooleanExtra(EXTRA_VPN, false) == true
                    if (current != null && caps != null &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        !(ownVpn && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))) {
                        synchronized(this@ProxyService) {
                            if (networkWatch === watcher && sessionGeneration == generation && pendingUnderlyingNetwork == null) {
                                pendingUnderlyingNetwork = current
                            }
                        }
                    }
                }
                val network = pendingUnderlyingNetwork
                if (network != null) {
                    val caps = manager.getNetworkCapabilities(network)
                    val stillPresent = manager.allNetworks.any { it.networkHandle == network.networkHandle }
                    if (caps != null && stillPresent &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                        delay(700)
                        val stableCaps = manager.getNetworkCapabilities(network)
                        val stable = manager.allNetworks.any { it.networkHandle == network.networkHandle }
                        if (wanted && stable && stableCaps != null &&
                            stableCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                            val scheduled = withContext(Dispatchers.Main) {
                                synchronized(this@ProxyService) {
                                    if (networkWatch !== watcher || sessionGeneration != generation || !wanted ||
                                        stopping || pendingUnderlyingNetwork != network) return@synchronized false
                                    val request = activeRequest?.let {
                                        Intent(it).apply {
                                            action = ACTION_CONNECT
                                            putExtra(EXTRA_AUTOMATIC_RECOVERY, true)
                                        }
                                    } ?: return@synchronized false
                                    pendingReconnect = request
                                    startService(Intent(this@ProxyService, ProxyService::class.java).apply {
                                        action = ACTION_RECONNECT
                                    })
                                    true
                                }
                            }
                            if (scheduled) return@launch
                        }
                    } else {
                        synchronized(this@ProxyService) {
                            if (networkWatch === watcher && pendingUnderlyingNetwork == network) pendingUnderlyingNetwork = null
                        }
                    }
                }
                delay(1_000)
            }
            withContext(Dispatchers.Main) {
                if (wanted && networkInvalidated && networkWatch === watcher && sessionGeneration == generation) {
                    lastError = "No stable replacement internet network appeared within 20 seconds."
                    startService(Intent(this@ProxyService, ProxyService::class.java).apply { action = ACTION_STOP })
                }
            }
        }
    }

    /**
     * Recover a session that was already active but lost its core or packet adapter.
     * Reuse the serialized reconnect path at most twice per user-started session.
     */
    private fun vpnConsentLost(request: Intent?): Boolean =
        request?.getBooleanExtra(EXTRA_VPN, false) == true &&
            (KTestVpnService.snapshot.value.permissionRevoked ||
                android.net.VpnService.prepare(this) != null)

    private fun requestAutomaticRecovery(): Boolean {
        if (vpnConsentLost(activeRequest)) return false
        if (!wanted || stopping || networkInvalidated || reconnectJob?.isActive == true || pendingReconnect != null) {
            return false
        }
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val power = getSystemService(android.os.PowerManager::class.java)
        val conserve = power.isPowerSaveMode ||
            (connectivity.isActiveNetworkMetered &&
                connectivity.restrictBackgroundStatus != ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED)
        val recoveryLimit = if (conserve) 1 else MAX_AUTOMATIC_RECOVERIES
        if (automaticRecoveryAttempts >= recoveryLimit) return false
        val request = activeRequest?.let {
            Intent(it).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_AUTOMATIC_RECOVERY, true)
            }
        } ?: return false
        automaticRecoveryAttempts++
        pendingReconnect = request
        connectionState = "recovering"
        lastError = null
        startService(Intent(this, ProxyService::class.java).apply { action = ACTION_RECONNECT })
        return true
    }

    @Synchronized private fun clearNetworkWatch() {
        val callback = networkWatch
        networkWatch = null
        if (callback != null) {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback) }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "KTest connection", NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> {
                if (snapshot.value.cleanupPending || KTestVpnService.snapshot.value.cleanupPending) {
                    if (!ownsCore) stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                if (wanted || stopping || startup?.isActive == true ||
                    KTestVpnService.state !in setOf("disconnected", "failed", "revoked")) return START_NOT_STICKY
                val automaticRecovery = intent.getBooleanExtra(EXTRA_AUTOMATIC_RECOVERY, false)
                // A queued reconnect must never resurrect a user-stopped session.
                if (automaticRecovery && (intent.getIntExtra(EXTRA_RECOVERY_EPOCH, -1) != reconnectEpoch ||
                    connectionState != "recovering" || activeOptions == null)) return START_NOT_STICKY
                if (automaticRecovery && vpnConsentLost(intent)) {
                    mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null,
                        lastError = "Android VPN permission was revoked. Reconnect manually to grant permission.") }
                    mutableSnapshot.update { it.copy(cleanupPending = ownsCore) }
                    stopping = true
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (!automaticRecovery) automaticRecoveryAttempts = 0
                val options = if (automaticRecovery) activeOptions ?: return START_NOT_STICKY
                    else ConnectionOptions.read(this)
                activeOptions = options
                val mode = intent.getStringExtra(EXTRA_MODE) ?: "balanced"
                val upstream = connectionUpstream(mode, intent.getStringExtra(EXTRA_UPSTREAM).orEmpty())
                val method = intent.getStringExtra(EXTRA_METHOD) ?: "auto"
                val title = intent.getStringExtra(EXTRA_TITLE) ?: mode.replaceFirstChar { it.uppercase() }
                val vpn = intent.getBooleanExtra(EXTRA_VPN, false)
                val requestedCoverage = if (vpn) "vpn" else "proxy"
                val family = intent.getStringExtra(EXTRA_DESTINATION_FAMILY) ?: "both"
                reconnectJob?.cancel()
                reconnectJob = null
                pendingReconnect = null
                pendingUnderlyingNetwork = null
                networkInvalidated = false
                activeRequest = Intent(intent)
                ownsCore = true
                wanted = true
                val generation = ++sessionGeneration
                mutableSnapshot.value = ProxyServiceSnapshot(destinationFamily = family, connectionState = "connecting")
                startForeground(NOTIFICATION_ID, notification(title))
                startup = worker.launch {
                    val began = SystemClock.elapsedRealtime()
                    var lastStage = began
                    fun recordStage(stage: String) {
                        val now = SystemClock.elapsedRealtime()
                        android.util.Log.i("KTestStartup", "mode=$mode stage=$stage elapsedMs=${now - lastStage} totalMs=${now - began}")
                        lastStage = now
                    }
                    try {
                        mutex.withLock {
                            if (wanted) {
                                // Set network identity before native profile selection and TLS-cache lookup.
                                prepareUnderlyingNetwork(this@ProxyService)
                                if (vpn && options.iranDirect && mode != "serverless") {
                                    runCatching { Mobilebridge.loadIranRules(filesDir.canonicalPath) }
                                }
                                options.applyToBridge(family, vpn, mode)
                                if (!wanted || generation != sessionGeneration) throw CancellationException("Connection canceled before native startup")
                                if (mode == "serverless") {
                                    // Upstream Serverless has its own DNS/outbound rules.
                                    // VPN consent controls device coverage, not the public exit IP.
                                    val net = getSystemService(ConnectivityManager::class.java).activeNetwork
                                        ?: error("Underlying network unavailable for Serverless")
                                    watchBalancedNetwork(net.networkHandle)
                                    prepareServerlessAssets()
                                    Mobilebridge.startAndroidServerlessProxy(method,
                                        applicationInfo.nativeLibraryDir, filesDir.canonicalPath)
                                } else if (mode in listOf("aether", "tor", "psiphon") &&
                                    (mode != "aether" || upstream.isBlank())) {
                                    // Wi-Fi <-> cellular handovers leave the native core's
                                    // QUIC/WireGuard socket on the dead interface: the process
                                    // lives but nothing flows. Rebuild the session on a handover,
                                    // exactly as Balanced and Fast do.
                                    runCatching {
                                        getSystemService(ConnectivityManager::class.java).activeNetwork
                                    }.getOrNull()?.let { watchBalancedNetwork(it.networkHandle) }
                                    // Psiphon and Tor need no WARP: by default they dial out
                                    // through Fast's local anti-DPI carrier.
                                    val viaFast = options.viaFast(mode)
                                    if (viaFast) Mobilebridge.startNativeModeViaFast(mode, method,
                                        applicationInfo.nativeLibraryDir,
                                        File(filesDir, "aether").absolutePath, filesDir.canonicalPath)
                                    else Mobilebridge.startNativeProxy(mode, method,
                                        applicationInfo.nativeLibraryDir,
                                        File(filesDir, "aether").absolutePath)
                                } else if (mode == "balanced" || mode == "fast") {
                                    val privateDir = filesDir.canonicalPath
                                    val net = getSystemService(ConnectivityManager::class.java).activeNetwork
                                        ?: error("Underlying network disappeared before connection")
                                    watchBalancedNetwork(net.networkHandle)
                                    val enabled = destinationFamily == "both" && options.checkedFronting(privateDir)
                                    if (enabled) {
                                        // The user must explicitly opt in, and the exact CA must
                                        // still be in Android's user store at *each* session start.
                                        // App-specific pinning can still prevent this takeover.
                                        Mobilebridge.startAndroidProxyWithFronting(mode, upstream,
                                            applicationInfo.nativeLibraryDir, privateDir)
                                    } else {
                                        Mobilebridge.startAndroidProxyWithXray(mode, upstream,
                                            applicationInfo.nativeLibraryDir, privateDir)
                                    }
                                } else {
                                    Mobilebridge.startAndroidProxyWithUpstream(mode, upstream, filesDir.canonicalPath)
                                }
                            }
                        }
                        recordStage("core_start")
                        if (wanted && generation == sessionGeneration) {
                            // Native startup has already proved the selected carrier;
                            // the public-IP display probe is diagnostic, not TUN admission.
                            // Activate coverage before spending time on that probe.
                            if (!wanted || generation != sessionGeneration || networkInvalidated) {
                                throw CancellationException("Connection changed before VPN activation")
                            }
                            // A live local proxy does not prove a device-wide VPN. Wait
                            // until VpnService establishes and attaches its selected
                            // packet adapter; fail instead of claiming device-wide coverage.
                            if (vpn) {
                                connectionState = "activating_vpn"
                                // Clear a previous session's failed/revoked state first, or the
                                // event-driven wait below can observe it before the new start runs.
                                withContext(Dispatchers.Main) {
                                    if (!wanted || generation != sessionGeneration || networkInvalidated) {
                                        throw CancellationException("Connection changed before VPN activation")
                                    }
                                    check(android.net.VpnService.prepare(this@ProxyService) == null) {
                                        "Android VPN permission was revoked. Reconnect manually."
                                    }
                                    val token = KTestVpnService.markStarting()
                                    try {
                                        startVpn(token, mode, options)
                                    } catch (e: Exception) {
                                        KTestVpnService.cancelPendingStart(e.message ?: "Android VPN start failed")
                                        throw e
                                    }
                                }
                                withTimeout(20_000L) {
                                    val result = KTestVpnService.snapshot.first {
                                        it.state in setOf("tun_running_unverified", "failed", "revoked")
                                    }
                                    check(result.state == "tun_running_unverified") {
                                        result.lastError ?: "Android VPN did not start"
                                    }
                                }
                            }
                            if (vpn) recordStage("tun_activation")
                            if (!wanted || generation != sessionGeneration) error("Connection stopped during VPN startup")
                            val observed = Mobilebridge.proxyStatus()
                            check(JSONObject(observed).optBoolean("running")) { "Core stopped before session activation" }
                            withContext(Dispatchers.Main) {
                                if (!wanted || generation != sessionGeneration || networkInvalidated) {
                                    throw CancellationException("Connection changed before activation")
                                }
                                check(!vpn || KTestVpnService.state == "tun_running_unverified") {
                                    "VPN stopped before session activation"
                                }
                                // Publish usable coverage separately from external-IP proof.
                                // Reserve the single initial check before showing the UI.
                                mutableSnapshot.update {
                                    it.copy(connectedAt = SystemClock.elapsedRealtime(),
                                        connectionState = if (it.verifiedExitIP.isNotBlank()) "connected" else "limited",
                                        exitCheckInProgress = mode != "serverless",
                                        activeSettings = ActiveConnectionSettings(
                                            options, mode, method, vpn, family, observed, requestedCoverage, upstream))
                                }
                                getSystemService(NotificationManager::class.java).notify(
                                    NOTIFICATION_ID,
                                    notification(title, verifiedExitIP.isNotBlank(), limited = verifiedExitIP.isBlank())
                                )
                            }
                            recordStage("session_published")
                            if (vpn && options.iranDirect && mode != "serverless") {
                                Mobilebridge.startIranRulesAuto(filesDir.canonicalPath)
                            }
                            if (mode != "serverless") launch {
                                val probeBegan = SystemClock.elapsedRealtime()
                                try {
                                    val verified = verifyPublicExit(generation, manual = true)
                                    withContext(Dispatchers.Main) {
                                        if (!wanted || generation != sessionGeneration || networkInvalidated ||
                                            connectionState !in setOf("connected", "limited") ||
                                            (vpn && KTestVpnService.state != "tun_running_unverified")) return@withContext
                                        connectionState = if (verified) "connected" else "limited"
                                        getSystemService(NotificationManager::class.java).notify(
                                            NOTIFICATION_ID, notification(title, verified, limited = !verified))
                                    }
                                } finally {
                                    if (generation == sessionGeneration) exitCheckInProgress = false
                                    android.util.Log.i("KTestStartup", "mode=$mode stage=post_activation_exit_check elapsedMs=${SystemClock.elapsedRealtime() - probeBegan}")
                                }
                            }
                        }
                        while (wanted && isActive) {
                            if (!Mobilebridge.proxyRunning()) {
                                val status = JSONObject(Mobilebridge.proxyStatus())
                                if (status.optBoolean("running")) continue
                                val reason = status.optString("error").takeIf { it.isNotBlank() }
                                    ?: "Connection stopped unexpectedly"
                                // Network handover recovery already owns this failure if pending.
                                if (networkInvalidated || reconnectJob?.isActive == true || pendingReconnect != null) break
                                if (requestAutomaticRecovery()) break
                                lastError = reason
                                mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null, cleanupPending = true) }
                                wanted = false
                                break
                            }
                            val vpnStatus = KTestVpnService.snapshot.value
                            if (vpn && vpnStatus.permissionRevoked) {
                                // Permission loss is not a transport failure. Cancel
                                // a pending network handover rather than retrying it.
                                withContext(Dispatchers.Main) {
                                    if (wanted && generation == sessionGeneration) {
                                        reconnectJob?.cancel()
                                        pendingReconnect = null
                                        lastError = vpnStatus.lastError ?: "Android VPN permission was revoked"
                                        startService(Intent(this@ProxyService, ProxyService::class.java).apply { action = ACTION_STOP })
                                    }
                                }
                                break
                            }
                            if (vpn && vpnStatus.state != "tun_running_unverified") {
                                val reason = vpnStatus.lastError
                                    ?: "Android VPN stopped after startup (${vpnStatus.state})"
                                if (networkInvalidated || reconnectJob?.isActive == true || pendingReconnect != null) break
                                if (requestAutomaticRecovery()) break
                                lastError = reason
                                mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null, cleanupPending = true) }
                                wanted = false
                                break
                            }
                            // Keep the native watchdog, but wake immediately on a VPN
                            // lifecycle event instead of waiting for its next health tick.
                            // Neither branch performs periodic HTTPS/IP verification.
                            if (vpn) {
                                withTimeoutOrNull(5_000L) {
                                    KTestVpnService.snapshot.first { it.state != "tun_running_unverified" }
                                }
                            } else delay(5_000L)
                        }
                    } catch (e: TimeoutCancellationException) {
                        // withTimeout reports expiry as a cancellation; it is a real failure.
                        if (wanted) {
                            lastError = "Android VPN did not start within 20 seconds"
                            mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null, cleanupPending = true) }
                        }
                        wanted = false
                    } catch (_: CancellationException) {
                        // A user-initiated stop is not a connection failure.
                    } catch (e: Exception) {
                        if (wanted) {
                            lastError = e.message ?: "Could not start connection"
                            mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null, cleanupPending = true) }
                        }
                        wanted = false
                    } finally {
                        if (!wanted) {
                            clearNetworkWatch()
                            connectedAt = 0
                            withContext(NonCancellable + Dispatchers.Main) { stopVpn() }
                            withContext(NonCancellable + Dispatchers.IO) {
                                mutex.withLock { Mobilebridge.stopProxy() }
                                withContext(Dispatchers.Main) {
                                    // STOP/RECONNECT own final teardown. A canceled startup must
                                    // not remove their foreground notification or stop the service.
                                    if (!stopping) {
                                        stopping = true
                                        mutableSnapshot.update { it.copy(cleanupPending = true) }
                                        stopForeground(STOP_FOREGROUND_REMOVE)
                                        stopSelf()
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ACTION_REFRESH_NOTIFICATION -> {
                if (!ownsCore) {
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                // When the VPN-only foreground owner stops, keep the proxy's
                // shared notification visible and restore the correct action.
                if (wanted || stopping) {
                    val title = activeRequest?.getStringExtra(EXTRA_TITLE) ?: "KTest"
                    getSystemService(NotificationManager::class.java).notify(
                        NOTIFICATION_ID,
                        notification(title, connectionState == "connected" && verifiedExitIP.isNotBlank(),
                            limited = connectionState == "limited")
                    )
                }
            }
            ACTION_VERIFY_EXIT -> {
                if (!ownsCore) {
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                if (wanted && connectionState in setOf("connected", "limited") && !exitCheckInProgress) {
                    val generation = sessionGeneration
                    val title = activeRequest?.getStringExtra(EXTRA_TITLE) ?: "KTest"
                    // Reserve before dispatch: rapid taps must not queue duplicate HTTPS probes.
                    exitCheckInProgress = true
                    worker.launch {
                        try {
                            val verified = verifyPublicExit(generation, manual = true)
                            withContext(Dispatchers.Main) {
                                if (!wanted || generation != sessionGeneration || networkInvalidated ||
                                    connectionState !in setOf("connected", "limited") ||
                                    (snapshot.value.activeSettings?.vpn == true &&
                                        KTestVpnService.state != "tun_running_unverified")) return@withContext
                                if (recoverNewIPv6Route()) return@withContext
                                connectionState = if (verified) "connected" else "limited"
                                getSystemService(NotificationManager::class.java).notify(
                                    NOTIFICATION_ID,
                                    notification(title, verified, limited = !verified)
                                )
                            }
                        } finally {
                            if (generation == sessionGeneration) exitCheckInProgress = false
                        }
                    }
                }
            }
            ACTION_RECONNECT -> {
                val request = pendingReconnect
                if (request == null || stopping) return START_NOT_STICKY
                pendingReconnect = null
                connectionState = "recovering"
                val epoch = ++reconnectEpoch
                clearNetworkWatch()
                reconnectJob?.cancel()
                reconnectJob = null
                wanted = false
                connectedAt = 0
                sessionGeneration++
                exitCheckInProgress = false
                verifiedExitIP = ""
                verifiedExitCountry = ""
                verifiedExitReport = ""
                exitCheckError = ""
                stopVpn()
                stopping = true
                startForeground(NOTIFICATION_ID, notification(request.getStringExtra(EXTRA_TITLE) ?: "KTest"))
                val oldStartup = startup
                oldStartup?.cancel()
                Mobilebridge.cancelProxyStart()
                teardown = worker.launch {
                    // Wait for the canceled session's finally block to finish
                    // before starting another Go session; otherwise stale cleanup
                    // could stop the replacement immediately after it connects.
                    oldStartup?.join()
                    mutex.withLock { Mobilebridge.stopProxy() }
                    var vpnStopped = true
                    if (request.getBooleanExtra(EXTRA_VPN, false)) {
                        try {
                            withTimeout(8_000L) {
                                KTestVpnService.snapshot.first {
                                    !it.cleanupPending && it.state in setOf("disconnected", "failed", "revoked")
                                }
                            }
                        } catch (_: TimeoutCancellationException) {
                            vpnStopped = false
                        }
                    }
                    withContext(Dispatchers.Main) {
                        // A user disconnect or newer session invalidates this restart.
                        if (epoch != reconnectEpoch) {
                            // A newer user action owns shutdown; preserve its service state.
                            return@withContext
                        }
                        stopping = false
                        if (vpnStopped && vpnConsentLost(request)) {
                            mutableSnapshot.update { it.copy(connectionState = "failed", activeSettings = null,
                                lastError = "Android VPN permission was revoked. Reconnect manually to grant permission.") }
                            activeRequest = null
                            activeOptions = null
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopping = true
                            mutableSnapshot.update { it.copy(cleanupPending = true) }
                            stopSelf()
                        } else if (vpnStopped) {
                            // Keep the foreground service alive until ACTION_CONNECT
                            // refreshes its notification, avoiding background-start
                            // restrictions during an automatic handover.
                            request.putExtra(EXTRA_RECOVERY_EPOCH, epoch)
                            try {
                                startService(request)
                            } catch (e: Exception) {
                                stopping = true
                                mutableSnapshot.update { it.copy(connectionState = "failed", cleanupPending = true,
                                    lastError = e.message ?: "Android refused automatic reconnect") }
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                stopSelf()
                            }
                        } else {
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            lastError = "The old VPN did not shut down cleanly; automatic reconnect was stopped."
                            connectionState = "failed"
                            activeRequest = null
                            activeOptions = null
                            stopping = true
                            mutableSnapshot.update { it.copy(cleanupPending = true) }
                            stopSelf()
                        }
                    }
                }
            }
            ACTION_STOP -> {
                if (!ownsCore) {
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                if (connectionState == "disconnecting") return START_NOT_STICKY
                connectionState = "disconnecting"
                // A previous teardown may have cleared activeRequest while
                // Android still owns the old TUN. Retrying STOP must wait too.
                val wasVpn = activeRequest?.getBooleanExtra(EXTRA_VPN, false) == true ||
                    KTestVpnService.state !in setOf("disconnected", "failed", "revoked")
                reconnectEpoch++
                clearNetworkWatch()
                reconnectJob?.cancel()
                reconnectJob = null
                pendingReconnect = null
                pendingUnderlyingNetwork = null
                networkInvalidated = false
                activeRequest = null
                activeOptions = null
                wanted = false
                connectedAt = 0
                sessionGeneration++
                exitCheckInProgress = false
                verifiedExitIP = ""
                verifiedExitCountry = ""
                verifiedExitReport = ""
                exitCheckError = ""
                stopVpn()
                stopping = true
                val oldStartup = startup
                oldStartup?.cancel()
                // Invalidate a blocked/slow Go startup immediately.
                Mobilebridge.cancelProxyStart()
                val previousTeardown = teardown
                teardown = worker.launch {
                    // Stop supersedes recovery; wait for its cleanup before
                    // another teardown touches the native session.
                    previousTeardown?.join()
                    // Do not mark the service ready for a new connect until the
                    // canceled startup has completed its own cleanup.
                    oldStartup?.join()
                    mutex.withLock { Mobilebridge.stopProxy() }
                    var vpnStopped = true
                    if (wasVpn) {
                        try {
                            withTimeout(8_000L) {
                                KTestVpnService.snapshot.first {
                                    !it.cleanupPending && it.state in setOf("disconnected", "failed", "revoked")
                                }
                            }
                        } catch (_: TimeoutCancellationException) {
                            vpnStopped = false
                        }
                    }
                    withContext(Dispatchers.Main) {
                        if (vpnStopped) {
                            // Do not publish Offline until onDestroy has joined
                            // every worker, including any outstanding IP check.
                            mutableSnapshot.update { it.copy(cleanupPending = true) }
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        } else {
                            // Fail closed: do not accept another session while
                            // Android may still have the old TUN interface open.
                            lastError = "The old VPN did not shut down cleanly; reconnect is blocked."
                            connectionState = "failed"
                            // The CONNECT guard still rejects a nonterminal VPN,
                            // but a later completed shutdown must permit retry.
                            stopping = false
                            getSystemService(NotificationManager::class.java)
                                .notify(NOTIFICATION_ID, notification("VPN shutdown needs attention"))
                        }
                    }
                }
            }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        MemoryTrim.onTrim(level)
    }

    override fun onDestroy() {
        // A service created by an obsolete notification/STOP must not stop
        // a global Go diagnostic or another service's native session.
        if (!ownsCore) {
            worker.cancel()
            super.onDestroy()
            return
        }
        stopping = true
        val previous = snapshot.value
        val error = previous.lastError ?: if (wanted && previous.connectionState != "failed")
            "Connection service stopped unexpectedly" else null
        mutableSnapshot.update {
            it.copy(cleanupPending = true, connectionState = "disconnecting",
                activeSettings = null, connectedAt = 0, verifiedExitIP = "",
                verifiedExitCountry = "", verifiedExitReport = "", exitCheckInProgress = false,
                exitCheckError = "", lastError = error)
        }
        wanted = false
        sessionGeneration++
        reconnectEpoch++
        clearNetworkWatch()
        reconnectJob?.cancel()
        pendingReconnect = null
        activeRequest = null
        activeOptions = null
        stopVpn()
        Mobilebridge.cancelProxyStart()
        val oldWorkers = worker.coroutineContext[Job]
        worker.cancel()
        destructionScope.launch {
            // Joining the entire old scope also waits for its NonCancellable
            // finally blocks. No previous job can run after the gate opens.
            oldWorkers?.join()
            val failure = runCatching { mutex.withLock { Mobilebridge.stopProxy() } }.exceptionOrNull()
            withContext(Dispatchers.Main) {
                mutableSnapshot.update {
                    it.copy(connectionState = if (error != null || failure != null) "failed" else "disconnected",
                        lastError = failure?.let { "Native cleanup failed; restart KTest: ${it.message}" } ?: error,
                        cleanupPending = failure != null)
                }
            }
        }
        super.onDestroy()
    }

    private fun startVpn(token: Long, mode: String, options: ConnectionOptions) {
        // Errors must propagate to the active connection, not leave the UI
        // showing a functioning device VPN when only local SOCKS is live.
        val underlyingHandle = getSystemService(ConnectivityManager::class.java).activeNetwork?.networkHandle ?: -1L
        startForegroundService(Intent(this, KTestVpnService::class.java).apply {
            action = KTestVpnService.ACTION_START
            putExtra(KTestVpnService.EXTRA_UNDERLYING_NETWORK_HANDLE, underlyingHandle)
            putExtra(KTestVpnService.EXTRA_START_TOKEN, token)
            putExtra(EXTRA_MODE, mode)
            putExtra(KTestVpnService.EXTRA_SPLIT_MODE, options.splitMode)
            putStringArrayListExtra(KTestVpnService.EXTRA_SPLIT_PACKAGES, ArrayList(options.splitPackages.sorted()))
        })
    }

    private fun stopVpn() {
        // The first stop request moves the service to "stopping" immediately.
        // Do not enqueue a second ACTION_STOP from the canceled startup's finally block.
        if (KTestVpnService.cancelPendingStart()) return
        if (KTestVpnService.state in setOf("disconnected", "stopping", "failed", "revoked")) return
        runCatching {
            startService(Intent(this, KTestVpnService::class.java).apply {
                action = KTestVpnService.ACTION_STOP
                putExtra(KTestVpnService.EXTRA_START_TOKEN, KTestVpnService.currentStartToken())
            })
        }
    }

    private fun notification(title: String, active: Boolean = false, limited: Boolean = false): Notification {
        val current = snapshot.value
        val healthy = current.connectionState in setOf("connected", "limited") &&
            activeConnectionLabel(current, KTestVpnService.snapshot.value) == "Connected"
        val label = when {
            current.cleanupPending || current.connectionState == "disconnecting" -> "Disconnecting"
            current.connectionState == "recovering" -> "Recovering"
            current.connectionState == "failed" -> "Connection failed"
            healthy -> "Connected"
            current.connectionState in setOf("connected", "limited") ->
                activeConnectionLabel(current, KTestVpnService.snapshot.value)
            else -> "Connecting"
        }
        val open = PendingIntent.getActivity(
            this, 1, Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 2, Intent(this, ProxyService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_ktest)
            .setColor(0xFF5EF2C4.toInt())
            .setContentTitle("$label · $title")
            .setContentText(when (label) {
                "Connected" -> "Public HTTPS exit verified"
                "Unverified" -> "Local route active; public Internet not confirmed"
                "Serverless ready" -> "ISP route active; check HTTPS endpoints separately"
                "VPN inactive" -> "Requested device VPN is not active"
                "Disconnecting" -> "Releasing network resources"
                "Recovering" -> "Restoring the connection"
                "Connection failed" -> current.lastError ?: "Connection stopped"
                else -> "Starting and verifying the route…"
            })
            .setShowWhen(healthy)
            .setUsesChronometer(healthy)
            .setWhen(System.currentTimeMillis() -
                if (healthy) (SystemClock.elapsedRealtime() - current.connectedAt).coerceAtLeast(0L) else 0L)
            .setContentIntent(open)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, if (healthy || limited) "Disconnect" else "Cancel", stop).build())
            .build()
    }
}
