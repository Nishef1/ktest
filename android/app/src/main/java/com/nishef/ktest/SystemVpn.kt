package com.nishef.ktest

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Ikev2VpnProfile
import android.net.NetworkCapabilities
import android.net.VpnManager
import android.net.VpnProfileState
import android.os.Build
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONObject
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal const val IKEV2 = "ikev2"

internal enum class SystemVpnPhase { Off, Connecting, On }

internal class SystemVpn(private val context: Context) {
    var phase by mutableStateOf(SystemVpnPhase.Off)
        private set
    var connectedAt by mutableLongStateOf(0L)
        private set
    private var requestedAt = 0L

    val supported: Boolean
        get() = Build.VERSION.SDK_INT >= 30 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_IPSEC_TUNNELS)

    fun prepare(raw: String): Intent? {
        check(supported) { "This phone has no IKEv2 support. Android 11 or newer is needed." }
        return if (Build.VERSION.SDK_INT >= 30) provision(raw) else null
    }

    @RequiresApi(30)
    private fun provision(raw: String): Intent? {
        val profile = JSONObject(raw)
        val host = profile.getString("host")
        val user = profile.optString("user")
        val shared = profile.optString("shared")
        val authority = profile.optString("certificate").takeIf { it.isNotBlank() }?.let { text ->
            CertificateFactory.getInstance("X.509").generateCertificate(text.byteInputStream()) as X509Certificate
        }
        val identity = profile.optString("identity").ifBlank { user.ifBlank { "ktest" } }
        val builder = Ikev2VpnProfile.Builder(host, identity).setBypassable(false).setMetered(false)
        if (shared.isNotBlank()) builder.setAuthPsk(shared.toByteArray())
        else builder.setAuthUsernamePassword(user, profile.optString("password"), authority)
        return manager().provisionVpnProfile(builder.build())
    }

    @RequiresApi(30)
    private fun manager(): VpnManager = context.getSystemService(VpnManager::class.java)

    fun start() {
        if (Build.VERSION.SDK_INT < 30) return
        if (Build.VERSION.SDK_INT >= 33) manager().startProvisionedVpnProfileSession() else startOlder()
        requestedAt = SystemClock.elapsedRealtime()
        connectedAt = 0L
        phase = SystemVpnPhase.Connecting
    }

    @Suppress("DEPRECATION")
    @RequiresApi(30)
    private fun startOlder() = manager().startProvisionedVpnProfile()

    fun stop() {
        phase = SystemVpnPhase.Off
        connectedAt = 0L
        if (Build.VERSION.SDK_INT >= 30) runCatching { manager().stopProvisionedVpnProfile() }
    }

    fun refresh(): String? {
        if (!supported) return null
        val waited = SystemClock.elapsedRealtime() - requestedAt
        val state = if (Build.VERSION.SDK_INT >= 33) runCatching { manager().provisionedVpnProfileState?.state }.getOrNull() else null
        val on = when {
            state != null -> state == VpnProfileState.STATE_CONNECTED
            phase == SystemVpnPhase.Off || Build.VERSION.SDK_INT >= 33 -> false
            else -> anyVpn()
        }
        if (on) {
            if (phase != SystemVpnPhase.On) connectedAt = SystemClock.elapsedRealtime()
            phase = SystemVpnPhase.On
            return null
        }
        if (phase == SystemVpnPhase.Off) {
            if (state == VpnProfileState.STATE_CONNECTING) {
                requestedAt = SystemClock.elapsedRealtime()
                phase = SystemVpnPhase.Connecting
            }
            return null
        }
        if (phase == SystemVpnPhase.On) {
            if (state == VpnProfileState.STATE_CONNECTING) {
                requestedAt = SystemClock.elapsedRealtime()
                phase = SystemVpnPhase.Connecting
                return null
            }
            stop()
            return "The IKEv2 connection ended."
        }
        val refused = state == VpnProfileState.STATE_FAILED || (state == VpnProfileState.STATE_DISCONNECTED && waited > 3_000L)
        if (!refused && waited < 40_000L) return null
        stop()
        return if (refused) "Android could not connect to this IKEv2 server. Check the address, the username and password, and the server's certificate."
            else "The IKEv2 server did not answer. This network may block IKEv2, which needs UDP ports 500 and 4500."
    }

    private fun anyVpn(): Boolean {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        return manager.getNetworkCapabilities(manager.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
}
