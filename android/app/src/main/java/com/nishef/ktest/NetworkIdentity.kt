package com.nishef.ktest

import android.content.Context
import android.net.LinkProperties
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.security.MessageDigest

internal fun networkIdentity(kind: String, operator: String, gateways: List<String>, servers: List<String>,
    domains: String, momentary: String): String {
    if (kind == "cellular" && operator.isNotBlank() && operator.all { it.isDigit() }) return "$kind:$operator"
    val router = gateways.sorted() + servers.sorted() + domains
    if ((kind == "wifi" || kind == "ethernet") && router.any { it.isNotBlank() }) {
        val digest = MessageDigest.getInstance("SHA-256").digest(router.joinToString("|").toByteArray())
        return "$kind:" + digest.take(16).joinToString("") { "%02x".format(it) }
    }
    return "$kind:$momentary"
}

internal fun networkIdentity(context: Context, kind: String, links: LinkProperties?, momentary: String): String {
    val operator = if (kind != "cellular") "" else runCatching {
        context.getSystemService(TelephonyManager::class.java)
            ?.createForSubscriptionId(SubscriptionManager.getDefaultDataSubscriptionId())?.networkOperator
    }.getOrNull().orEmpty()
    val gateways = links?.routes.orEmpty().filter { it.isDefaultRoute }
        .mapNotNull { it.gateway?.takeIf { address -> !address.isAnyLocalAddress }?.hostAddress }
    val servers = links?.dnsServers.orEmpty().mapNotNull { it.hostAddress }
    return networkIdentity(kind, operator, gateways, servers, links?.domains.orEmpty(), momentary)
}
