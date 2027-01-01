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
    val fronting: Boolean,
    val splitMode: String = "all",
    val splitPackages: Set<String> = emptySet(),
    val splitDomains: String = "",
    val splitCIDRs: String = "",
    val splitLAN: Boolean = false,
    val iranDirect: Boolean = true,
    val handshakeVia: String = "off",
    val nat64: String = "auto",
    val h3Opener: String = "auto",
    val goolExitLoc: String = "auto",
    val aetherRoutes: String = "{}",
    val sharedExitCountry: String = "",
    val splitBlockedDomains: String = "",
    val splitBlockedCIDRs: String = "",
    val mozillaViaFast: Boolean = false,
    val fastWarp: Boolean = true,
    val fastTor: Boolean = false,
    val core: CoreOptions = CoreOptions()
) {
    companion object {
        const val DEFAULT_DNS = "94.140.14.14:53"

        fun read(context: Context, mode: String = "", method: String = ""): ConnectionOptions = forProtocol(
            context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE).all, mode, method
        )

        internal fun forProtocol(values: Map<String, *>, mode: String, method: String): ConnectionOptions {
            val shared = from(values)
            if (mode != "aether" || sharedMethod(method)) return shared
            val own = (values[protocolPrefKey(method)] as? String)?.let { ProtocolValues.parse(it) }
            return shared.withProtocolValues((own ?: ProtocolValues.shared(shared)).supportedBy(method))
        }

        internal fun from(values: Map<String, *>): ConnectionOptions {
            fun string(key: String, default: String) = values[key] as? String ?: default
            fun flag(key: String, default: Boolean) = values[key] as? Boolean ?: default
            fun port(key: String, default: Int) = values[key] as? Int ?: default
            return ConnectionOptions(
                dns = string("dns_override", DEFAULT_DNS),
                fingerprint = string("aether_fingerprint", "auto"),
                sni = string("masque_sni", "auto"),
                fragmentation = string("aether_fragment", "auto"),
                psiphonRegion = string("psiphon_region", ""),
                nativeViaAether = flag("native_via_aether", false),
                aetherViaFast = flag("aether_via_fast", false),
                nativeViaFast = flag("native_via_fast", true),
                socksPort = port("listener_socks_port", 10808),
                httpPort = port("listener_http_port", 10809),
                fronting = flag("fronting_opt_in", false),
                splitMode = string("split_mode", "all"),
                splitPackages = string("split_packages", "").lineSequence().map { it.trim() }
                    .filter { it.isNotEmpty() }.toSet(),
                splitDomains = string("split_domains", ""),
                splitCIDRs = string("split_cidrs", ""),
                splitLAN = flag("split_lan", false),
                iranDirect = flag("iran_direct", true),
                handshakeVia = string("aether_handshake_via", "off"),
                nat64 = string("aether_nat64", "auto"),
                h3Opener = string("aether_h3_opener", "auto"),
                goolExitLoc = string("aether_gool_exit_loc", "auto"),
                aetherRoutes = string("aether_route_options", "{}"),
                sharedExitCountry = string(SHARED_EXIT_COUNTRY, ""),
                splitBlockedDomains = string("split_block_domains", ""),
                splitBlockedCIDRs = string("split_block_cidrs", ""),
                mozillaViaFast = flag("mozilla_via_fast", false),
                fastWarp = flag("fast_use_warp", true),
                fastTor = flag("fast_use_tor", false),
                core = CoreOptions.parse(values[CoreOptions.PREFERENCE] as? String)
            )
        }
    }

    fun viaFast(mode: String): Boolean = when (mode) {
        "aether" -> aetherViaFast
        "psiphon", "tor" -> nativeViaFast
        "mozilla" -> mozillaViaFast
        else -> false
    }

    /** Used only before starting an offline measurement or connection. Do not
     * silently overwrite saved values or inherit stale native globals on error. */
    fun applyToBridge(family: String, vpn: Boolean = false, mode: String = "") {
        Mobilebridge.configureCore(core.json(), if (core.trustDevice) userCertificates() else "")
        Mobilebridge.setWholeDevice(vpn)
        Mobilebridge.setFastExit(fastWarp)
        Mobilebridge.setFastTor(fastTor)
        Mobilebridge.configureConnectionRouting(family, dns, fingerprint, sni, fragmentation,
            psiphonRegion, nativeViaAether, socksPort.toLong(), httpPort.toLong(),
            if (vpn) Mobilebridge.iranDirectDomains(splitDomains, iranDirect) else "",
            if (vpn) splitCIDRs else "", vpn && splitLAN, handshakeVia, nat64, h3Opener, goolExitLoc,
            routesWithSharedCountry(aetherRoutes, sharedExitCountry),
            if (vpn) splitBlockedDomains else "", if (vpn) splitBlockedCIDRs else "")
    }

    fun checkedFronting(privateDir: String): Boolean {
        if (fronting && LocalCaTrust.inspect(privateDir).state != "installed_user") {
            error("Fronting is enabled but the exact KTest CA is not installed. Check the CA in Settings or disable fronting.")
        }
        return fronting
    }
}
