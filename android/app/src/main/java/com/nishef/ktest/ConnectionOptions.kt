package com.nishef.ktest

import android.content.Context
import mobilebridge.Mobilebridge

/** Immutable snapshot of saved engine preferences. Automatic recovery reuses
 * the snapshot, not a mixture of settings saved at different times. */
internal data class ConnectionOptions(
    val dns: String,
    val fingerprint: String,
    val sni: String,
    val fragmentation: String,
    val psiphonRegion: String,
    val nativeViaAether: Boolean,
    val aetherViaFast: Boolean,
    val nativeViaFast: Boolean,
    val socksPort: Int,
    val httpPort: Int,
    val fronting: Boolean
) {
    companion object {
        fun read(context: Context): ConnectionOptions = from(
            context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE).all
        )

        internal fun from(values: Map<String, *>): ConnectionOptions {
            fun string(key: String, default: String) = values[key] as? String ?: default
            fun flag(key: String, default: Boolean) = values[key] as? Boolean ?: default
            fun port(key: String, default: Int) = values[key] as? Int ?: default
            return ConnectionOptions(
                dns = string("dns_override", ""),
                fingerprint = string("aether_fingerprint", "auto"),
                sni = string("masque_sni", "auto"),
                fragmentation = string("aether_fragment", "auto"),
                psiphonRegion = string("psiphon_region", ""),
                nativeViaAether = flag("native_via_aether", false),
                aetherViaFast = flag("aether_via_fast", false),
                nativeViaFast = flag("native_via_fast", true),
                socksPort = port("listener_socks_port", 10808),
                httpPort = port("listener_http_port", 10809),
                fronting = flag("fronting_opt_in", false)
            )
        }
    }

    fun viaFast(mode: String): Boolean = when (mode) {
        "aether" -> aetherViaFast
        "psiphon", "tor" -> nativeViaFast
        else -> false
    }

    /** Used only before starting an offline measurement or connection. Do not
     * silently overwrite saved values or inherit stale native globals on error. */
    fun applyToBridge() {
        require(socksPort in 1024..65535 && httpPort in 1024..65535 && socksPort != httpPort) {
            "Invalid saved local proxy ports. Change them in Settings."
        }
        fun setting(label: String, apply: () -> Unit) {
            try {
                apply()
            } catch (e: Exception) {
                throw IllegalStateException("Invalid saved $label. Check the connection settings: ${e.message.orEmpty()}", e)
            }
        }
        setting("DNS") { Mobilebridge.setDNSOverride(dns) }
        setting("TLS options") { Mobilebridge.setAetherTLS(fingerprint, sni, fragmentation) }
        setting("Psiphon country") { Mobilebridge.setPsiphonRegion(psiphonRegion) }
        Mobilebridge.setNativeViaAether(nativeViaAether)
        setting("proxy ports") { Mobilebridge.setLocalProxyPorts(socksPort.toLong(), httpPort.toLong()) }
    }

    fun checkedFronting(privateDir: String): Boolean {
        if (fronting && LocalCaTrust.inspect(privateDir).state != "installed_user") {
            error("Fronting is enabled but the exact KTest CA is not installed. Check the CA in Settings or disable fronting.")
        }
        return fronting
    }
}
