package com.nishef.ktest

import android.content.Context
import android.util.Base64
import mobilebridge.Mobilebridge
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.KeyStore
import java.security.SecureRandom

internal data class CoreOptions(
    val sniffing: Boolean = true,
    val routeOnly: Boolean = false,
    val logLevel: String = "warning",
    val domainResolution: String = "hosts",
    val trustDevice: Boolean = false,
    val localProxy: Boolean = true,
    val lan: Boolean = false,
    val lanPort: Int = 10880,
    val lanAuth: Boolean = false,
    val lanUser: String = "",
    val lanPassword: String = "",
    val socksUdp: Boolean = true,
    val directDns: String = "localhost",
    val localDns: Boolean = false,
    val localDnsServer: String = "178.22.122.100",
    val hosts: String = "",
    val mux: Boolean = false,
    val muxConcurrency: Int = 8,
    val fragment: Boolean = false,
    val fragmentPackets: String = "tlshello",
    val fragmentLength: String = "50-100",
    val fragmentInterval: String = "10-20",
    val antiDpi: Boolean = false
) {
    fun json(): String = JSONObject()
        .put("sniffing", sniffing).put("route_only", routeOnly).put("log_level", logLevel)
        .put("domain_resolution", domainResolution).put("trust_device", trustDevice)
        .put("local_proxy", localProxy).put("lan", lan).put("lan_port", lanPort)
        .put("lan_auth", lanAuth).put("lan_user", lanUser).put("lan_password", lanPassword)
        .put("socks_udp", socksUdp).put("direct_dns", directDns).put("local_dns", localDns)
        .put("local_dns_server", localDnsServer).put("hosts", hosts)
        .put("mux", mux).put("mux_concurrency", muxConcurrency).put("fragment", fragment)
        .put("fragment_packets", fragmentPackets).put("fragment_length", fragmentLength)
        .put("fragment_interval", fragmentInterval).put("anti_dpi", antiDpi).toString()

    fun sharesLike(other: CoreOptions): Boolean = lan == other.lan && lanPort == other.lanPort &&
        lanAuth == other.lanAuth && lanUser == other.lanUser && lanPassword == other.lanPassword

    companion object {
        const val PREFERENCE = "core_settings"

        fun parse(raw: String?): CoreOptions {
            if (raw.isNullOrBlank()) return CoreOptions()
            val saved = runCatching { JSONObject(raw) }.getOrNull() ?: return CoreOptions()
            val base = CoreOptions()
            return CoreOptions(
                sniffing = saved.optBoolean("sniffing", base.sniffing),
                routeOnly = saved.optBoolean("route_only", base.routeOnly),
                logLevel = saved.optString("log_level", base.logLevel),
                domainResolution = saved.optString("domain_resolution", base.domainResolution),
                trustDevice = saved.optBoolean("trust_device", base.trustDevice),
                localProxy = saved.optBoolean("local_proxy", base.localProxy),
                lan = saved.optBoolean("lan", base.lan),
                lanPort = saved.optInt("lan_port", base.lanPort),
                lanAuth = saved.optBoolean("lan_auth", base.lanAuth),
                lanUser = saved.optString("lan_user", base.lanUser),
                lanPassword = saved.optString("lan_password", base.lanPassword),
                socksUdp = saved.optBoolean("socks_udp", base.socksUdp),
                directDns = saved.optString("direct_dns", base.directDns),
                localDns = saved.optBoolean("local_dns", base.localDns),
                localDnsServer = saved.optString("local_dns_server", base.localDnsServer),
                hosts = saved.optString("hosts", base.hosts),
                mux = saved.optBoolean("mux", base.mux),
                muxConcurrency = saved.optInt("mux_concurrency", base.muxConcurrency),
                fragment = saved.optBoolean("fragment", base.fragment),
                fragmentPackets = saved.optString("fragment_packets", base.fragmentPackets),
                fragmentLength = saved.optString("fragment_length", base.fragmentLength),
                fragmentInterval = saved.optString("fragment_interval", base.fragmentInterval),
                antiDpi = saved.optBoolean("anti_dpi", base.antiDpi)
            )
        }

        fun withPassword(options: CoreOptions): CoreOptions = options.copy(
            lanAuth = true,
            lanUser = options.lanUser.ifBlank { "ktest" },
            lanPassword = options.lanPassword.ifBlank { newPassword() }
        )

        private fun newPassword(): String {
            val letters = "abcdefghjkmnpqrstuvwxyz23456789"
            val random = SecureRandom()
            return (1..8).map { letters[random.nextInt(letters.length)] }.joinToString("")
        }
    }
}

internal fun saveCoreOptions(context: Context, before: CoreOptions, next: CoreOptions): String? = try {
    val raw = next.json()
    Mobilebridge.validateCoreSettings(raw)
    context.getSharedPreferences("ktest_android", Context.MODE_PRIVATE).edit()
        .putString(CoreOptions.PREFERENCE, raw).apply()
    if (!next.sharesLike(before)) Mobilebridge.shareConnection(raw)
    null
} catch (e: Exception) {
    e.message ?: "This value could not be saved"
}

internal fun userCertificates(): String = runCatching {
    val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
    store.aliases().toList().filter { it.startsWith("user:") }.mapNotNull { store.getCertificate(it) }
        .joinToString("\n") {
            "-----BEGIN CERTIFICATE-----\n${Base64.encodeToString(it.encoded, Base64.DEFAULT).trim()}\n-----END CERTIFICATE-----"
        }
}.getOrDefault("")

private val privateLinks = listOf("rmnet", "ccmni", "tun", "ppp", "pdp", "v4-", "clat", "dummy", "lo", "ipsec")
private val sharedLinks = listOf("wlan", "swlan", "ap", "eth", "rndis", "usb", "bt-pan")

internal fun rankSharedAddresses(found: List<Pair<String, String>>): List<String> =
    found.filter { (name, _) -> privateLinks.none { name.startsWith(it) } }
        .sortedBy { (name, _) -> sharedLinks.indexOfFirst { name.startsWith(it) }.let { if (it < 0) sharedLinks.size else it } }
        .map { it.second }.distinct()

internal fun sharedAddresses(): List<String> = runCatching {
    rankSharedAddresses(NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback }.flatMap { link ->
        link.inetAddresses.toList().filterIsInstance<Inet4Address>().filter { it.isSiteLocalAddress }
            .mapNotNull { address -> address.hostAddress?.let { link.name to it } }
    })
}.getOrDefault(emptyList())
