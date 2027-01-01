package com.nishef.ktest

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.SystemClock
import java.util.Locale

internal data class TrafficSample(
    val down: Long = 0L, val up: Long = 0L, val downRate: Long = 0L, val upRate: Long = 0L
)

internal fun nextTraffic(before: TrafficSample?, down: Long, up: Long, elapsedMs: Long): TrafficSample {
    if (before == null || elapsedMs <= 0L || down < before.down || up < before.up) return TrafficSample(down, up)
    return TrafficSample(down, up, (down - before.down) * 1000L / elapsedMs, (up - before.up) * 1000L / elapsedMs)
}

internal fun formatBytes(bytes: Long): String {
    val units = listOf("KB", "MB", "GB", "TB")
    var value = bytes / 1000.0
    var unit = 0
    while (value >= 999.5 && unit < units.lastIndex) {
        value /= 1000.0
        unit++
    }
    return String.format(Locale.US, if (unit == 0 || value >= 99.95) "%.0f %s" else "%.1f %s", value, units[unit])
}

internal fun connectionNotification(service: Service): Notification {
    val proxy = ProxyService.snapshot.value
    val vpn = KTestVpnService.snapshot.value
    val traffic = ProxyService.traffic.value
    val up = proxy.connectionState in setOf("connected", "limited")
    val label = when {
        proxy.cleanupPending || proxy.connectionState == "disconnecting" -> "Disconnecting"
        proxy.connectionState == "recovering" -> "Recovering"
        proxy.connectionState == "failed" -> "Connection failed"
        up -> activeConnectionLabel(proxy, vpn)
        else -> "Connecting"
    }
    val healthy = up && label in setOf("Connected", "VPN active")
    val usage = "↓ ${formatBytes(traffic.down)}   ↑ ${formatBytes(traffic.up)}"
    val speed = "Now  ↓ ${formatBytes(traffic.downRate)}/s   ↑ ${formatBytes(traffic.upRate)}/s"
    val problem = when (label) {
        "Unverified" -> "Internet through it is not confirmed"
        "VPN inactive" -> "The Android VPN is not on"
        "Not responding" -> "The tunnel stopped answering; checking again"
        else -> ""
    }
    val text = when {
        problem.isNotEmpty() -> problem
        up -> usage
        label == "Disconnecting" -> "Closing the connection"
        label == "Recovering" -> "Restoring the connection"
        label == "Connection failed" -> proxy.lastError ?: "Connection stopped"
        else -> "Starting and checking the connection"
    }
    val open = PendingIntent.getActivity(
        service, 1, Intent(service, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )
    val ownedByProxy = proxy.connectionState in setOf(
        "connecting", "verifying", "activating_vpn", "connected", "limited", "recovering", "disconnecting"
    )
    val stopIntent = if (ownedByProxy || service is ProxyService) {
        Intent(service, ProxyService::class.java).setAction(ProxyService.ACTION_STOP)
    } else {
        Intent(service, KTestVpnService::class.java).setAction(KTestVpnService.ACTION_STOP)
    }
    val stop = PendingIntent.getService(service, 2, stopIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    val builder = Notification.Builder(service, ProxyService.CHANNEL)
        .setSmallIcon(R.drawable.ic_stat_ktest)
        .setColor(0xFF5EF2C4.toInt())
        .setContentTitle("$label · ${ProxyService.sessionTitle}")
        .setContentText(text)
        .setShowWhen(healthy)
        .setUsesChronometer(healthy)
        .setWhen(System.currentTimeMillis() -
            if (healthy) (SystemClock.elapsedRealtime() - proxy.connectedAt).coerceAtLeast(0L) else 0L)
        .setContentIntent(open)
        .setOngoing(true)
        .setVisibility(Notification.VISIBILITY_PRIVATE)
        .setCategory(Notification.CATEGORY_SERVICE)
        .setOnlyAlertOnce(true)
    if (up) builder.setStyle(Notification.BigTextStyle().bigText(
        listOf(problem, usage, speed).filter { it.isNotEmpty() }.joinToString("\n")))
    if (label != "Disconnecting") {
        builder.addAction(Notification.Action.Builder(null, if (up) "Disconnect" else "Cancel", stop).build())
    }
    return builder.build()
}
