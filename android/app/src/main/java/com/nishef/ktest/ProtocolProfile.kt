package com.nishef.ktest

import android.content.SharedPreferences
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal enum class FieldKind { Text, Number, Choice, ServerName, Country, ExitCountry }

internal data class ProtocolField(
    val key: String,
    val label: String,
    val kind: FieldKind,
    val section: String,
    val options: List<Pair<String, String>> = emptyList(),
    val hint: String = ""
)

internal val coreFieldPrefs: Map<String, Pair<String, String>> = linkedMapOf(
    "sni" to ("masque_sni" to "auto"),
    "fingerprint" to ("aether_fingerprint" to "auto"),
    "fragment" to ("aether_fragment" to "auto"),
    "opener" to ("aether_h3_opener" to "auto"),
    "handshake_via" to ("aether_handshake_via" to "off"),
    "nat64" to ("aether_nat64" to "auto"),
    "gool_exit_loc" to ("aether_gool_exit_loc" to "auto")
)

internal const val SECTION_SHAPING = "Handshake"
internal const val SECTION_ROUTE = "Exit"
internal const val SECTION_TLS = "Advanced"

private val autoOnly = listOf("auto" to "Auto")

internal val protocolFields: List<ProtocolField> = listOf(
    ProtocolField("anti_dpi", "Hide from filtering (anti-DPI)", FieldKind.Choice, SECTION_SHAPING,
        listOf("auto" to "Auto", "manual" to "Manual", "off" to "Off")),
    ProtocolField("sni", "Server name (SNI)", FieldKind.ServerName, SECTION_SHAPING,
        hint = "auto, a hostname, or a comma-separated list"),
    ProtocolField("fingerprint", "TLS fingerprint", FieldKind.Choice, SECTION_SHAPING,
        autoOnly + listOf("none" to "Core default", "chrome" to "Chrome", "firefox" to "Firefox",
            "semi-python" to "Semi-Python", "go" to "Go")),
    ProtocolField("fragment", "TLS fragmentation", FieldKind.Text, SECTION_SHAPING,
        hint = "auto, off, or size/delay such as 8-16/2-10"),
    ProtocolField("opener", "First packet (HTTP/3)", FieldKind.Choice, SECTION_SHAPING,
        autoOnly + listOf("stun" to "STUN", "quic-v2" to "QUIC v2", "off" to "Off")),
    ProtocolField("handshake_via", "HTTP/3 handshake through Psiphon", FieldKind.Text, SECTION_TLS,
        hint = "off, or a Psiphon country such as DE"),
    ProtocolField("h3_helper_region", "Also try an HTTP/3 helper country", FieldKind.Text, SECTION_TLS,
        hint = "Also tries going through Psiphon. off or DE"),
    ProtocolField("sni_spoof_domain", "SNI spoof decoy domain", FieldKind.Text, SECTION_TLS,
        hint = "A harmless domain the filter sees. Blank is off"),
    ProtocolField("masque_country", "MASQUE: accept only this country", FieldKind.ExitCountry, SECTION_ROUTE),
    ProtocolField("wg_country", "WireGuard: accept only this country", FieldKind.ExitCountry, SECTION_ROUTE),
    ProtocolField("mim_country", "MASQUE-in-MASQUE: accept only this country", FieldKind.ExitCountry, SECTION_ROUTE),
    ProtocolField("wiw_country", "WARP-in-WARP: accept only this country", FieldKind.ExitCountry, SECTION_ROUTE),
    ProtocolField("gool_exit_loc", "Gool exit country", FieldKind.ExitCountry, SECTION_ROUTE),
    ProtocolField("nat64", "Gool NAT64", FieldKind.Choice, SECTION_TLS,
        autoOnly + listOf("off" to "Off", "NL" to "NL", "GB" to "GB", "FI" to "FI", "US" to "US")),
    ProtocolField("exit_seconds", "Recheck the exit every (seconds)", FieldKind.Number, SECTION_TLS, hint = "60 to 86400"),
    ProtocolField("masque_peer", "Endpoint", FieldKind.Text, SECTION_TLS, hint = "IP:port, IPv6 in brackets"),
    ProtocolField("wg_peer", "WireGuard endpoint", FieldKind.Text, SECTION_TLS, hint = "IP:port, IPv6 in brackets"),
    ProtocolField("gool_peer", "Gool endpoint", FieldKind.Text, SECTION_TLS, hint = "IP:port, IPv6 in brackets"),
    ProtocolField("mim_peers", "MASQUE-in-MASQUE endpoints", FieldKind.Text, SECTION_TLS, hint = "Up to two IP:port"),
    ProtocolField("wiw_peers", "WARP-in-WARP endpoints", FieldKind.Text, SECTION_TLS, hint = "Up to two IP:port"),
    ProtocolField("masque_mtu", "Tunnel MTU", FieldKind.Number, SECTION_TLS, hint = "1280 to 1500"),
    ProtocolField("gool_mtu", "Gool tunnel MTU", FieldKind.Number, SECTION_TLS, hint = "1280 to 1500"),
    ProtocolField("mim_mtu", "MASQUE-in-MASQUE MTU", FieldKind.Number, SECTION_TLS, hint = "1280 to 1500"),
    ProtocolField("h2_upstream", "HTTP/2 upstream proxy", FieldKind.Text, SECTION_TLS, hint = "socks5://host:port"),
    ProtocolField("ech_mode", "Encrypted ClientHello", FieldKind.Choice, SECTION_TLS,
        autoOnly + listOf("on" to "Required", "off" to "Off")),
    ProtocolField("ech_domain", "ECH domain", FieldKind.Text, SECTION_TLS, hint = "Only with ECH required"),
    ProtocolField("ech_dns", "ECH DNS URL", FieldKind.Text, SECTION_TLS, hint = "Only with ECH required"),
    ProtocolField("tls_verify", "Certificate verification", FieldKind.Choice, SECTION_TLS,
        autoOnly + listOf("on" to "Required")),
    ProtocolField("tls_groups", "TLS groups", FieldKind.Text, SECTION_TLS, hint = "X25519:P-256"),
    ProtocolField("tls_key_shares", "TLS key shares", FieldKind.Text, SECTION_TLS, hint = "Colon-separated"),
    ProtocolField("tls_sigalgs", "TLS signature algorithms", FieldKind.Text, SECTION_TLS, hint = "Colon-separated"),
    ProtocolField("tls_compress", "Certificate compression", FieldKind.Text, SECTION_TLS, hint = "zlib:brotli:zstd")
)

private val tlsKeys = listOf("ech_mode", "ech_domain", "ech_dns", "tls_verify", "tls_groups",
    "tls_key_shares", "tls_sigalgs", "tls_compress")

internal fun protocolFieldKeys(method: String): Set<String> {
    val handshake = listOf("anti_dpi", "sni", "fingerprint")
    val h2 = handshake + "fragment"
    val h3 = handshake + "opener"
    val keys: List<String> = when (method) {
        "masque-h2" -> h2 + listOf("sni_spoof_domain", "masque_country", "masque_peer", "masque_mtu",
            "exit_seconds", "h2_upstream") + tlsKeys
        "masque-h3" -> h3 + listOf("handshake_via", "h3_helper_region", "sni_spoof_domain", "masque_country",
            "masque_peer", "masque_mtu", "exit_seconds") + tlsKeys
        "wireguard" -> listOf("wg_country", "wg_peer", "exit_seconds")
        "gool-h2" -> h2 + listOf("gool_exit_loc", "nat64", "gool_peer", "gool_mtu", "exit_seconds",
            "h2_upstream") + tlsKeys
        "gool-h3" -> h3 + listOf("gool_exit_loc", "nat64", "gool_peer", "gool_mtu", "exit_seconds") + tlsKeys
        "mim-h2" -> h2 + listOf("mim_country", "mim_peers", "mim_mtu", "exit_seconds", "h2_upstream") + tlsKeys
        "mim-h3" -> h3 + listOf("mim_country", "mim_peers", "mim_mtu", "exit_seconds") + tlsKeys
        "wiw" -> listOf("wiw_country", "wiw_peers", "exit_seconds")
        else -> protocolFields.map { it.key }
    }
    return keys.toSet()
}

internal val goolCountries = listOf("NL", "GB", "FI", "US")

internal fun exitCountryNote(method: String): String = when {
    method.startsWith("gool") -> "Gool can leave from these four countries."
    method == "masque-h3" || sharedMethod(method) -> "WARP usually exits in your own country and cannot be told to move. " +
        "For one country, HTTP/3 also tries a Psiphon helper there. Exits elsewhere are refused, so connecting can fail."
    else -> "WARP usually exits in your own country and cannot be told to move. This only refuses other exits, so connecting can fail."
}

internal fun sharedMethod(method: String): Boolean = method.isEmpty() || method == "auto"

internal fun protocolPrefKey(method: String): String = "protocol_$method"

internal fun coreDefault(key: String): String = coreFieldPrefs[key]?.second ?: ""

internal data class ProtocolValues(val core: Map<String, String>, val routes: String) {
    fun get(key: String): String {
        if (key in coreFieldPrefs) return core[key] ?: coreDefault(key)
        return routeObject()?.optString(key).orEmpty()
    }

    fun routeObject(): JSONObject? = runCatching { JSONObject(routes) }.getOrNull()

    fun with(key: String, value: String): ProtocolValues {
        if (key in coreFieldPrefs) return copy(core = core + (key to value))
        val next = routeObject() ?: JSONObject()
        if (value.isBlank() || value.equals("auto", true) || (key == "h3_helper_region" && value == "off")) next.remove(key)
        else next.put(key, value)
        if (key == "ech_mode" && value != "on") {
            next.remove("ech_domain")
            next.remove("ech_dns")
        }
        val updated = copy(routes = next.toString())
        return if (key == "ech_mode" && value == "on") updated.with("sni", "auto") else updated
    }

    fun supportedBy(method: String): ProtocolValues {
        val keys = protocolFieldKeys(method)
        return copy(core = coreFieldPrefs.keys.associateWith { if (it in keys) get(it) else coreDefault(it) })
    }

    fun cleared(method: String): ProtocolValues {
        var next = this
        for (key in listOf("sni", "fingerprint", "fragment", "opener")) next = next.with(key, coreDefault(key))
        val sizes = if (sharedMethod(method)) listOf("masque_mtu", "gool_mtu", "mim_mtu") else listOfNotNull(mtuKey(method))
        for (key in sizes) next = next.with(key, "")
        if (next.get("anti_dpi") == "manual") next = next.with("anti_dpi", "auto")
        return next
    }

    fun toJson(): String = JSONObject().apply {
        for ((key, value) in core) put(key, value)
        put("routes", routeObject() ?: JSONObject())
    }.toString()

    companion object {
        fun shared(options: ConnectionOptions) = ProtocolValues(
            linkedMapOf(
                "sni" to options.sni,
                "fingerprint" to options.fingerprint,
                "fragment" to options.fragmentation,
                "opener" to options.h3Opener,
                "handshake_via" to options.handshakeVia,
                "nat64" to options.nat64,
                "gool_exit_loc" to options.goolExitLoc
            ), options.aetherRoutes
        )

        fun parse(raw: String): ProtocolValues? = runCatching {
            val json = JSONObject(raw)
            ProtocolValues(
                coreFieldPrefs.keys.associateWith { json.optString(it, coreDefault(it)) },
                (json.optJSONObject("routes") ?: JSONObject()).toString()
            )
        }.getOrNull()
    }
}

internal fun mtuKey(method: String): String? = when (method) {
    "masque-h2", "masque-h3" -> "masque_mtu"
    "gool-h2", "gool-h3" -> "gool_mtu"
    "mim-h2", "mim-h3" -> "mim_mtu"
    else -> null
}

internal fun ConnectionOptions.withProtocolValues(values: ProtocolValues): ConnectionOptions = copy(
    sni = values.get("sni"),
    fingerprint = values.get("fingerprint"),
    fragmentation = values.get("fragment"),
    h3Opener = values.get("opener"),
    handshakeVia = values.get("handshake_via"),
    nat64 = values.get("nat64"),
    goolExitLoc = values.get("gool_exit_loc"),
    aetherRoutes = values.routes
)

internal fun loadProtocolValues(preferences: SharedPreferences, method: String): ProtocolValues {
    val shared = ProtocolValues.shared(ConnectionOptions.from(preferences.all))
    if (sharedMethod(method)) return shared
    val own = preferences.getString(protocolPrefKey(method), null)?.let { ProtocolValues.parse(it) }
    return (own ?: shared).supportedBy(method)
}

internal fun validateProtocolValues(values: ProtocolValues, method: String, socksPort: Int, httpPort: Int): ProtocolValues {
    var next = values
    for (key in coreFieldPrefs.keys) next = next.with(key, next.get(key).trim().ifEmpty { coreDefault(key) })
    val sni = next.get("sni").lowercase().split(',').joinToString(",") { it.trim() }
    next = next.with("sni", sni)
    Mobilebridge.validateAetherTLS(next.get("fingerprint"), sni, next.get("fragment"))
    if (sni.contains(",")) Mobilebridge.validateAetherMultiSNI(sni)
    Mobilebridge.validateAetherTransportLocation(next.get("handshake_via"), next.get("nat64"),
        next.get("opener"), next.get("gool_exit_loc"))
    Mobilebridge.validateAetherTransportForMethod(method.ifEmpty { "auto" }, next.get("handshake_via"),
        next.get("nat64"), next.get("opener"))
    val routes = Mobilebridge.normalizeAetherRouteSettings(next.routes, sni, socksPort.toLong(), httpPort.toLong())
    return next.copy(routes = routes)
}

internal fun saveProtocolValues(preferences: SharedPreferences, method: String, values: ProtocolValues): ProtocolValues {
    val options = ConnectionOptions.from(preferences.all)
    val checked = validateProtocolValues(values.supportedBy(method.ifEmpty { "auto" }), method,
        options.socksPort, options.httpPort)
    val editor = preferences.edit()
    if (sharedMethod(method)) {
        for ((key, pref) in coreFieldPrefs) editor.putString(pref.first, checked.get(key))
        editor.putString("aether_route_options", checked.routes)
    } else {
        editor.putString(protocolPrefKey(method), checked.toJson())
    }
    editor.apply()
    return checked
}
