package com.nishef.ktest

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import mobilebridge.Mobilebridge
import org.json.JSONObject

/**
 * Android-only OS adapter for the existing KTest Go core.
 *
 * All packet-routing decisions remain in Go. In particular, this service
 * MUST NOT claim the VPN is active just because Builder.establish() returned
 * a TUN fd; a real, healthy Go-selected packet adapter is required first.
 *
 * Go owns route policy and SOCKS. The service registers HEV as a fallback;
 * the Go core tries its checksum-pinned Xray TUN inbound first and switches
 * to HEV automatically if Xray cannot start or exits.
 */
class KTestVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.nishef.ktest.VPN_START"
        const val ACTION_STOP = "com.nishef.ktest.VPN_STOP"
        const val EXTRA_UNDERLYING_NETWORK_HANDLE = "underlying_network_handle"
        internal const val EXTRA_START_TOKEN = "vpn_start_token"
        internal const val EXTRA_SPLIT_MODE = "vpn_split_mode"
        internal const val EXTRA_SPLIT_PACKAGES = "vpn_split_packages"
        @Volatile private var startToken = 0L
        internal fun currentStartToken(): Long = startToken
        // Share the foreground notification with ProxyService: one status icon.
        private const val CHANNEL = ProxyService.CHANNEL
        private const val NOTIFICATION_ID = ProxyService.NOTIFICATION_ID
        private val mutableSnapshot = MutableStateFlow(VpnServiceSnapshot())
        internal val snapshot = mutableSnapshot.asStateFlow()
        private val destructionScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        var state: String
            get() = mutableSnapshot.value.state
            private set(value) { mutableSnapshot.update {
                it.copy(state = value, capabilityReport = if (value == "tun_running_unverified") it.capabilityReport else "")
            } }
        var lastError: String?
            get() = mutableSnapshot.value.lastError
            private set(value) { mutableSnapshot.update { it.copy(lastError = value) } }
        var ipv6RouteInstalled: Boolean
            get() = mutableSnapshot.value.ipv6RouteInstalled
            private set(value) { mutableSnapshot.update { it.copy(ipv6RouteInstalled = value) } }

        /** Called by ProxyService right before ACTION_START so stale state is never observed. */
        fun markStarting(): Long {
            check(!snapshot.value.cleanupPending && state in setOf("disconnected", "failed", "revoked"))
            startToken++
            mutableSnapshot.value = VpnServiceSnapshot(state = "starting")
            return startToken
        }

        // Called on Main, before the queued ACTION_START can run. No adapter
        // has been acquired while the state is still "starting".
        internal fun cancelPendingStart(error: String? = null): Boolean {
            if (state != "starting") return false
            startToken++
            mutableSnapshot.value = VpnServiceSnapshot(
                state = if (error == null) "disconnected" else "failed", lastError = error)
            return true
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var ownsTunnel = false
    @Volatile private var pending: Job? = null
    @Volatile private var startGeneration = 0L
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var stopping = false
    private var stopJob: Job? = null
    private var stopTargetState = "disconnected"
    private var stopTargetError: String? = null

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun onCreate() {
        super.onCreate()
        // Register Xray's app-private/native paths before registering HEV as
        // fallback. Go owns selection and keeps both adapters on the same SOCKS policy.
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "KTest connection", NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                if (snapshot.value.cleanupPending || state != "starting" ||
                    intent.getLongExtra(EXTRA_START_TOKEN, -1L) != currentStartToken()) {
                    if (!ownsTunnel) stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                if (pending != null || tun != null || stopping) return START_NOT_STICKY
                ownsTunnel = true
                state = "preparing"
                lastError = null
                // Android requires foreground promotion immediately, before
                // any slow Go/OS operation that could exceed the start limit.
                startForeground(NOTIFICATION_ID, notification("Checking Go core readiness"))
                val underlyingHandle = intent.getLongExtra(EXTRA_UNDERLYING_NETWORK_HANDLE, -1L)
                val runGeneration = ++startGeneration
                val job = scope.launch(start = CoroutineStart.LAZY) {
                    var adapterStopped = false
                    try {
                        Mobilebridge.setAndroidXrayTunPaths(applicationInfo.nativeLibraryDir, filesDir.canonicalPath)
                        Mobilebridge.setAndroidVpnPacketAdapter(HevPacketAdapter(applicationContext))
                        val capability = JSONObject(Mobilebridge.vpnCapability())
                        require(capability.optBoolean("available")) {
                            capability.optString("reason", "Go packet transport is not available")
                        }
                        require(prepare(this@KTestVpnService) == null) {
                            "Android VPN permission is required"
                        }

                        // The application owns its own upstream Go sockets.
                        // Excluding only this UID prevents accidental recursion
                        // through its TUN; it does NOT bypass unrelated apps.
                        val plan = JSONObject(Mobilebridge.vpnTunPlan())
                        val family = ProxyService.destinationFamily
                        require(family in setOf("ipv4", "both", "ipv6")) { "Invalid destination family" }
                        val serverless = intent.getStringExtra(ProxyService.EXTRA_MODE) == "serverless"
                        val split = vpnAppPolicy(intent.getStringExtra(EXTRA_SPLIT_MODE) ?: "all",
                            intent.getStringArrayListExtra(EXTRA_SPLIT_PACKAGES).orEmpty().toSet(), packageName)
                        fun builderFor(ipv6: Boolean): Builder {
                            val builder = Builder()
                                .setSession("KTest")
                                .setMtu(plan.getInt("mtu"))
                                .setMetered(false)
                            // Never silently broaden coverage if an allowlisted package vanished.
                            // Both the initial builder and the IPv4 retry use the same snapshot.
                            if (split.include) split.packages.forEach { builder.addAllowedApplication(it) }
                            else split.packages.forEach { builder.addDisallowedApplication(it) }
                            if (family != "ipv6") {
                                builder.addAddress(plan.getString("ipv4_address"), plan.getInt("ipv4_prefix"))
                                    .addRoute(plan.getString("ipv4_route"), 0)
                                    .addDnsServer(plan.getString("ipv4_dns"))
                            }
                            if (ipv6) {
                                builder.addAddress(plan.getString("ipv6_address"), plan.getInt("ipv6_prefix"))
                                    .addRoute(plan.getString("ipv6_route"), 0)
                                    .addDnsServer(plan.getString("ipv6_dns"))
                            }
                            return builder
                        }
                        var enableIPv6 = shouldInstallIpv6(family, serverless, verifiedProxyIPv6())
                        val tunDevice = try {
                            builderFor(enableIPv6).establish()
                                ?: error("Android did not establish the TUN interface")
                        } catch (e: Exception) {
                            // Both can retry once if Android refuses IPv6.
                            // Explicit IPv6-only never silently downgrades.
                            if (!serverless || family != "both" || !enableIPv6 ||
                                e is SecurityException || e is CancellationException) throw e
                            enableIPv6 = false
                            builderFor(false).establish()
                                ?: error("Android did not establish the IPv4 fallback TUN")
                        }
                        // Attaching the packet adapter is time-critical: Android
                        // has already switched routes after Builder.establish().
                        tun = tunDevice
                        ipv6RouteInstalled = enableIPv6
                        // Go prefers the pinned Xray TUN inbound and falls back
                        // to HEV if startup fails. Both feed the same adaptive
                        // Go SOCKS policy; Kotlin never selects site routes.
                        Mobilebridge.attachVpnTun(tunDevice.fd.toLong())
                        // Set network metadata AFTER the TUN packet path is live.
                        if (underlyingHandle > 0) {
                            runCatching {
                                val underlying = android.net.Network.fromNetworkHandle(underlyingHandle)
                                val manager = getSystemService(android.net.ConnectivityManager::class.java)
                                if (manager.getNetworkCapabilities(underlying)?.hasCapability(
                                        android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET
                                    ) == true) {
                                    setUnderlyingNetworks(arrayOf(underlying))
                                }
                            }
                        }
                        if (!isActive || startGeneration != runGeneration) {
                            Mobilebridge.stopVpnTun()
                            throw CancellationException("VPN startup canceled")
                        }
                        val report = JSONObject(Mobilebridge.vpnCapability())
                        check(report.optBoolean("active")) {
                            "Go packet engine did not confirm an active TUN adapter"
                        }
                        withContext(Dispatchers.Main) {
                            if (!isActive || startGeneration != runGeneration) {
                                throw CancellationException("VPN startup canceled")
                            }
                            mutableSnapshot.update {
                                it.copy(state = "tun_running_unverified", capabilityReport = report.toString())
                            }
                            startForeground(NOTIFICATION_ID, notification(
                                "System tunnel active; destination routes adapt automatically"
                            ))
                        }
                        // Fail closed if the Go proxy or both packet adapters stop.
                        // VpnCapability() attempts automatic Xray -> HEV recovery
                        // before reporting the packet path inactive.
                        while (isActive) {
                            delay(3000)
                            val capabilityReport = Mobilebridge.vpnCapability()
                            if (!JSONObject(capabilityReport).optBoolean("active")) {
                                adapterStopped = true
                                break
                            }
                            // Reuse the existing native health report; no extra JNI
                            // call or UI timer is needed to observe adapter fallback.
                            if (mutableSnapshot.value.capabilityReport != capabilityReport) {
                                withContext(Dispatchers.Main) {
                                    if (startGeneration == runGeneration && state == "tun_running_unverified") {
                                        mutableSnapshot.update { it.copy(capabilityReport = capabilityReport) }
                                    }
                                }
                            }
                        }
                        withContext(NonCancellable + Dispatchers.IO) { closeTunnel() }
                        withContext(NonCancellable + Dispatchers.Main) {
                            if (startGeneration == runGeneration) {
                                stopTargetState = if (adapterStopped) "failed" else "disconnected"
                                stopTargetError = if (adapterStopped) "Connection stopped; VPN packet adapter became unhealthy" else null
                                stopping = true
                                mutableSnapshot.update { it.copy(state = "stopping", cleanupPending = true,
                                    capabilityReport = "", lastError = stopTargetError) }
                                releaseForegroundNotification()
                                stopSelf()
                            }
                        }
                    } catch (e: CancellationException) {
                        // User or Android revoked the service while checking.
                        throw e
                    } catch (e: Exception) {
                        val errorMessage = e.message ?: "VPN adapter unavailable"
                        withContext(NonCancellable + Dispatchers.IO) { closeTunnel() }
                        withContext(NonCancellable + Dispatchers.Main) {
                            if (startGeneration == runGeneration) {
                                stopTargetState = "failed"
                                stopTargetError = errorMessage
                                stopping = true
                                mutableSnapshot.update { it.copy(state = "stopping", cleanupPending = true,
                                    capabilityReport = "", lastError = errorMessage) }
                                releaseForegroundNotification()
                                stopSelf()
                            }
                        }
                    } finally {
                        if (startGeneration == runGeneration) pending = null
                    }
                }
                pending = job
                job.start()
            }
            ACTION_STOP -> {
                if (intent.hasExtra(EXTRA_START_TOKEN) &&
                    intent.getLongExtra(EXTRA_START_TOKEN, -1L) != currentStartToken()) {
                    if (!ownsTunnel) stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                // A stop can arrive before the queued start; invalidate it.
                if (!ownsTunnel) {
                    cancelPendingStart()
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                requestTunnelStop("disconnected", null)
            }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        // Android may call onRevoke off the main thread. Serialize it with
        // ACTION_START/STOP and the terminal publication on Main.
        scope.launch(Dispatchers.Main.immediate) {
            if (ownsTunnel) requestTunnelStop("revoked", "Android revoked the VPN permission")
            else if (state == "starting") {
                mutableSnapshot.value = VpnServiceSnapshot(state = "revoked",
                    lastError = "Android revoked the VPN permission", permissionRevoked = true)
                stopSelf()
            }
        }
    }

    override fun onDestroy() {
        if (!ownsTunnel) {
            scope.cancel()
            super.onDestroy()
            return
        }
        startGeneration++
        val terminal = if (snapshot.value.permissionRevoked || stopTargetState == "revoked") "revoked"
            else if (stopTargetState == "failed" || !stopping) "failed" else "disconnected"
        val error = stopTargetError ?: if (!stopping) "Android VPN service stopped unexpectedly" else null
        mutableSnapshot.update { it.copy(state = "stopping", cleanupPending = true, capabilityReport = "") }
        val oldWorkers = scope.coroutineContext[Job]
        scope.cancel()
        destructionScope.launch {
            // A cancelled JNI attach can finish late. Join before closing its
            // descriptor, and publish terminal state only after native cleanup.
            oldWorkers?.join()
            val failure = runCatching { closeTunnel() }.exceptionOrNull()
            withContext(Dispatchers.Main) {
                mutableSnapshot.update {
                    it.copy(state = if (failure != null) "failed" else terminal,
                        lastError = failure?.let { "VPN cleanup failed; restart KTest: ${it.message}" } ?: error,
                        ipv6RouteInstalled = false, capabilityReport = "",
                        permissionRevoked = terminal == "revoked", cleanupPending = failure != null)
                }
            }
        }
        super.onDestroy()
    }

    private fun verifiedProxyIPv6(): Boolean = runCatching {
        val ipv6 = JSONObject(ProxyService.verifiedExitReport).optJSONObject("ipv6")
            ?.optString("ip").orEmpty()
        // The Go trace parser already validates global-unicast IPv6 and
        // certificate-verified HTTPS. This guards against old/empty reports.
        ipv6.contains(':') && ProxyService.connectionState in
            setOf("verifying", "activating_vpn", "connected", "limited")
    }.getOrDefault(false)


    /** Stop packet forwarding off the main thread; native process teardown can block. */
    private fun requestTunnelStop(finalState: String, error: String?) {
        startGeneration++
        val starting = pending
        starting?.cancel()
        pending = null
        // A concurrent normal stop must not erase a permission revocation.
        if (!stopping || finalState == "revoked") {
            stopTargetState = finalState
            stopTargetError = error
        }
        if (finalState == "revoked") {
            mutableSnapshot.update {
                it.copy(state = "stopping", lastError = error, capabilityReport = "", permissionRevoked = true)
            }
        }
        if (stopping) return
        stopping = true
        state = "stopping"
        stopJob = scope.launch {
            // JNI attach or Builder.establish may finish after cancellation.
            // Wait for the startup owner before closing its fd and publishing stopped.
            starting?.join()
            closeTunnel()
            withContext(Dispatchers.Main) {
                mutableSnapshot.update {
                    it.copy(state = "stopping", lastError = stopTargetError,
                        capabilityReport = "", permissionRevoked = stopTargetState == "revoked", cleanupPending = true)
                }
                releaseForegroundNotification()
                stopSelf()
            }
        }
    }

    @Synchronized private fun closeTunnel() {
        // A service instance that no longer owns a TUN fd must not stop
        // the process-global Go adapter: a replacement instance may already
        // have attached a new TUN during a recovery or permission handoff.
        if (tun == null) return
        Mobilebridge.stopVpnTun()
        runCatching { setUnderlyingNetworks(null) }
        runCatching { tun?.close() }
        tun = null
        ipv6RouteInstalled = false
    }

    // A foreground notification may be associated with both running services.
    // Detach it when the proxy still owns the session; removing it here could
    // accidentally hide the remaining foreground proxy notification.
    private fun releaseForegroundNotification() {
        if (ProxyService.connectionState in setOf(
                "connecting", "verifying", "activating_vpn", "connected", "limited", "recovering", "disconnecting"
            )) {
            stopForeground(STOP_FOREGROUND_DETACH)
            runCatching {
                startService(Intent(this, ProxyService::class.java).apply {
                    action = ProxyService.ACTION_REFRESH_NOTIFICATION
                })
            }
        } else {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun notification(detail: String): Notification {
        val open = PendingIntent.getActivity(this, 1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stopIntent = if (ProxyService.connectionState in setOf(
                "connecting", "verifying", "activating_vpn", "connected", "limited", "recovering"
            )) {
            Intent(this, ProxyService::class.java).apply { action = ProxyService.ACTION_STOP }
        } else {
            Intent(this, KTestVpnService::class.java).apply { action = ACTION_STOP }
        }
        val stop = PendingIntent.getService(this, 2, stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_ktest)
            .setContentTitle("KTest connection")
            .setContentText(detail)
            .setContentIntent(open)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
            .build()
    }
}
