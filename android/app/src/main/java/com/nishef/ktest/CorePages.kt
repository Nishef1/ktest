package com.nishef.ktest

import android.content.SharedPreferences
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import java.util.Base64

private val logLevels = listOf("none", "error", "warning", "info", "debug").map { it to it }
private val resolutions = listOf(
    "none" to "Do not resolve", "hosts" to "Resolve and add to DNS hosts", "replace" to "Resolve and replace domain"
)

@Composable
private fun rememberSharedAddresses(): List<String> {
    var found by remember { mutableStateOf(emptyList<String>()) }
    WhileVisible {
        while (true) {
            found = withContext(Dispatchers.IO) { sharedAddresses() }
            delay(3_000L)
        }
    }
    return found
}

private fun portValue(text: String, used: List<Int>): Int? = text.toIntOrNull()?.takeIf { it in 1024..65535 && it !in used }

private const val PORT_PROBLEM = "Choose a port from 1024 to 65535 that is not used above or below."

@Composable
internal fun CorePage(
    saved: ConnectionOptions, usesVpn: Boolean, connected: Boolean, preferences: SharedPreferences,
    onCopy: (String) -> Unit, onPage: (SettingsPage) -> Unit
) {
    val context = LocalContext.current.applicationContext
    val core = saved.core
    var error by remember { mutableStateOf<String?>(null) }
    fun save(next: CoreOptions): String? = saveCoreOptions(context, core, next)
    fun set(next: CoreOptions) { error = save(next) }
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        if (connected) Note("LAN sharing changes at once. Everything else applies the next time you connect.")
        error?.let { Banner(it, Tone.Danger) { error = null } }
        RowGroup {
            SwitchRow("Enable sniffing", "Detect destination domains from traffic", core.sniffing) { set(core.copy(sniffing = it)) }
            GroupDivider()
            SwitchRow("Enable routeOnly", "Use the sniffed domain for routing only, keep the IP as target", core.routeOnly,
                enabled = core.sniffing) { set(core.copy(routeOnly = it)) }
            GroupDivider()
            ChoiceRow("Log level", core.logLevel, logLevels) { set(core.copy(logLevel = it)) }
            GroupDivider()
            LinkRow("Core log", "What the core has written since the app started") { onPage(SettingsPage.Log) }
            GroupDivider()
            ChoiceRow("Outbound domain resolution", core.domainResolution, resolutions) { set(core.copy(domainResolution = it)) }
            GroupDivider()
            SwitchRow("Trust this device's certificates", "Also accept certificate authorities you installed on this phone. Turn on only if you installed your own.",
                core.trustDevice) { set(core.copy(trustDevice = it)) }
        }
        RowGroup {
            SwitchRow("Enable local proxy", if (usesVpn) "SOCKS5 and HTTP ports for apps on this phone" else "Needed in Proxy only mode",
                core.localProxy || !usesVpn, enabled = usesVpn) { set(core.copy(localProxy = it)) }
            GroupDivider()
            val ports = listOf(saved.socksPort, saved.httpPort, core.lanPort)
            EditRow("Local proxy port", saved.socksPort.toString(), "The SOCKS5 port on this phone.",
                enabled = core.localProxy || !usesVpn, keyboardType = KeyboardType.Number) { text ->
                portValue(text, ports - saved.socksPort)?.let { preferences.edit().putInt("listener_socks_port", it).apply(); null } ?: PORT_PROBLEM
            }
            GroupDivider()
            EditRow("Local HTTP proxy port", saved.httpPort.toString(), "The HTTP port on this phone.",
                enabled = core.localProxy || !usesVpn, keyboardType = KeyboardType.Number) { text ->
                portValue(text, ports - saved.httpPort)?.let { preferences.edit().putInt("listener_http_port", it).apply(); null } ?: PORT_PROBLEM
            }
            GroupDivider()
            SharingRows(saved, connected, onCopy, { error = it })
            GroupDivider()
            SwitchRow("SOCKS5 UDP", "Calls and games need it. SOCKS5 authentication is not fully secure with UDP.",
                core.socksUdp) { set(core.copy(socksUdp = it)) }
        }
        RowGroup {
            LinkRow("Remote DNS", saved.dns.ifBlank { "Automatic" }) { onPage(SettingsPage.Dns) }
            GroupDivider()
            EditRow("Direct DNS", core.directDns, "For sites that skip the connection. Use localhost for this network's own DNS, or an address such as 178.22.122.100.",
                keyboardType = KeyboardType.Uri) { save(core.copy(directDns = it.ifBlank { "localhost" })) }
            GroupDivider()
            SwitchRow("Local DNS for direct sites", "Domestic sites resolve through ${if (core.localDnsServer == "178.22.122.100") "Shecan · " else ""}${core.localDnsServer}, so they get local servers",
                core.localDns) { set(core.copy(localDns = it)) }
            GroupDivider()
            EditRow("Local DNS server", core.localDnsServer, "Used while the switch above is on.", enabled = core.localDns,
                keyboardType = KeyboardType.Uri) { save(core.copy(localDnsServer = it)) }
            GroupDivider()
            EditRow("DNS host mappings", core.hosts, "Format: domain:address, comma separated", core.hosts.ifBlank { "Format: domain:address, comma separated" },
                keyboardType = KeyboardType.Uri, singleLine = false) { save(core.copy(hosts = it)) }
        }
    }
}

@Composable
private fun SharingRows(saved: ConnectionOptions, connected: Boolean, onCopy: (String) -> Unit, onError: (String?) -> Unit) {
    val context = LocalContext.current.applicationContext
    val core = saved.core
    val addresses = rememberSharedAddresses()
    fun save(next: CoreOptions): String? = saveCoreOptions(context, core, next)
    SwitchRow("Allow connections from the LAN", "Other devices on this network can use the connection of this phone", core.lan) {
        onError(save(core.copy(lan = it)))
    }
    if (core.lan) {
        GroupDivider()
        val address = addresses.firstOrNull()?.let { "$it:${core.lanPort}" }
        InfoRow("Connect other devices to", listOfNotNull(
            address?.let { "HTTP or SOCKS5  $it" } ?: "Join a Wi-Fi network or turn on the hotspot first",
            if (core.lanAuth) "Username ${core.lanUser} · password ${core.lanPassword}" else "No username or password",
            if (connected) null else "Works while KTest is connected"
        ), address?.let { { onCopy(it) } })
    }
    GroupDivider()
    EditRow("LAN sharing port", core.lanPort.toString(), "The one port other devices use, for both HTTP and SOCKS5.",
        keyboardType = KeyboardType.Number) { text ->
        portValue(text, listOf(saved.socksPort, saved.httpPort))?.let { save(core.copy(lanPort = it)) } ?: PORT_PROBLEM
    }
    GroupDivider()
    SwitchRow("Require a username and password", "When this is off, anyone on the same network can use the shared proxy.", core.lanAuth) {
        onError(save(if (it) CoreOptions.withPassword(core) else core.copy(lanAuth = false)))
    }
    GroupDivider()
    EditRow("LAN sharing username", core.lanUser, enabled = core.lanAuth, shown = core.lanUser.ifBlank { "Not set" }) { save(core.copy(lanUser = it)) }
    GroupDivider()
    EditRow("LAN sharing password", core.lanPassword, enabled = core.lanAuth,
        shown = if (core.lanPassword.isBlank()) "Not set" else "••••••") { save(core.copy(lanPassword = it)) }
}

@Composable
internal fun SharePage(saved: ConnectionOptions, connected: Boolean, onCopy: (String) -> Unit) {
    val context = LocalContext.current.applicationContext
    val colors = LocalNoirColors.current
    val core = saved.core
    val addresses = rememberSharedAddresses()
    var error by remember { mutableStateOf<String?>(null) }
    var copied by remember { mutableStateOf(false) }
    var code by rememberSaveable { mutableStateOf(QR_APP) }
    fun set(next: CoreOptions) { error = saveCoreOptions(context, core, next) }
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        error?.let { Banner(it, Tone.Danger) { error = null } }
        RowGroup {
            SwitchRow("Share this connection", "For computers, TVs and phones on the same Wi-Fi or this phone's hotspot", core.lan) { set(core.copy(lan = it)) }
            GroupDivider()
            SwitchRow("Ask for a password", "When this is off, anyone on the same network can use it.", core.lanAuth) {
                set(if (it) CoreOptions.withPassword(core) else core.copy(lanAuth = false))
            }
        }
        if (core.lan) {
            val host = addresses.firstOrNull()
            Panel {
                if (host == null) Note("Join a Wi-Fi network or turn on this phone's hotspot. The address appears here.", Tone.Warn)
                else {
                    SectionLabel("Enter this on the other device")
                    ShareValue("Address", host)
                    ShareValue("Port", core.lanPort.toString())
                    if (core.lanAuth) {
                        ShareValue("Username", core.lanUser)
                        ShareValue("Password", core.lanPassword)
                    }
                    SecondaryButton(if (copied) "Copied" else "Copy address and port", { onCopy("$host:${core.lanPort}"); copied = true },
                        Modifier.fillMaxWidth(), icon = if (copied) KIcons.Check else KIcons.Copy)
                    if (addresses.size > 1) Note("If it does not answer, try ${addresses.drop(1).joinToString(" or ")} instead.")
                }
                if (!connected) Note("It starts working when KTest is connected.", Tone.Warn)
                else if (host != null) {
                    Segmented(listOf(QR_APP to "Proxy app", QR_BROWSER to "Browser"), code, { code = it })
                    if (code == QR_APP) {
                        QrImage(shareProxyLink(core, host), "QR code that adds this connection to a proxy app")
                        Note("Scan it inside v2rayNG, NekoBox, Hiddify or KTest. It adds this phone as a SOCKS5 server.", Tone.Good)
                    } else {
                        QrImage("http://$host:${core.lanPort}", "QR code of the help page")
                        Note("Scan it with the camera, or open http://$host:${core.lanPort} in the other device's browser, to see that it is reachable and how to set it up.", Tone.Good)
                    }
                }
            }
            Panel {
                SectionLabel("Where to enter it")
                ShareStep("Windows", "Settings, Network & internet, Proxy, Use a proxy server: turn it on.")
                ShareStep("Android", "Wi-Fi, this network's settings, Proxy: Manual.")
                ShareStep("iPhone and Mac", "Wi-Fi, this network's details, Configure Proxy: Manual.")
                ShareStep("Telegram", "Settings, Data and Storage, Proxy: SOCKS5.")
                Note("The same port takes HTTP and SOCKS5. Some apps, such as games, ignore the system proxy and need their own proxy setting.")
            }
        } else Text("Turn it on and this phone shows an address to type into the other device. Nothing is installed there.",
            color = colors.textSecondary, fontSize = 14.sp, lineHeight = 20.sp, modifier = Modifier.padding(horizontal = 16.dp))
    }
}

private const val QR_APP = "app"
private const val QR_BROWSER = "browser"

internal fun shareProxyLink(core: CoreOptions, host: String): String {
    val credentials = if (core.lanAuth) "${core.lanUser}:${core.lanPassword}" else ":"
    val encoded = Base64.getEncoder().encodeToString(credentials.toByteArray()).replace("/", "%2F")
    return "socks://$encoded@$host:${core.lanPort}#KTest"
}

@Composable
private fun ShareValue(label: String, value: String) {
    val colors = LocalNoirColors.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = colors.textSecondary, fontSize = 16.sp, lineHeight = 30.sp)
        SelectionContainer {
            Text(value, color = colors.textPrimary, fontSize = 22.sp, lineHeight = 30.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun ShareStep(where: String, how: String) {
    Column {
        Text(where, color = K.text, fontSize = 15.sp, fontWeight = FontWeight.Medium)
        Text(how, color = K.muted, fontSize = 14.sp, lineHeight = 19.sp)
    }
}

@Composable
internal fun MuxPage(core: CoreOptions) {
    val context = LocalContext.current.applicationContext
    var error by remember { mutableStateOf<String?>(null) }
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        error?.let { Banner(it, Tone.Danger) { error = null } }
        RowGroup {
            SwitchRow("Enable multiplexing", "Carries many requests in one connection to the server", core.mux) {
                error = saveCoreOptions(context, core, core.copy(mux = it))
            }
            GroupDivider()
            EditRow("Requests per connection", core.muxConcurrency.toString(), "From 1 to 128.", enabled = core.mux,
                keyboardType = KeyboardType.Number) { text ->
                text.toIntOrNull()?.let { saveCoreOptions(context, core, core.copy(muxConcurrency = it)) } ?: "Enter a number from 1 to 128."
            }
        }
        Note("For VLESS and VMess servers you added yourself. Fewer new connections can help on networks that slow them down, but one stalled connection then holds up everything in it.")
    }
}

@Composable
internal fun FragmentPage(core: CoreOptions) {
    val context = LocalContext.current.applicationContext
    var error by remember { mutableStateOf<String?>(null) }
    fun save(next: CoreOptions): String? = saveCoreOptions(context, core, next)
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        error?.let { Banner(it, Tone.Danger) { error = null } }
        RowGroup {
            SwitchRow("Anti-DPI", "Hides how each of your servers starts its connection", core.antiDpi) { error = save(core.copy(antiDpi = it)) }
        }
        Note("TLS and REALITY servers use the same methods as Fast. SSH, Shadowsocks and other servers send their first packets in small pieces. " +
            "WireGuard and mKCP send random packets first. In a chain it covers the first server. IKEv2 runs in Android and is not covered.")
        SectionLabel("Manual fragmenting")
        RowGroup {
            SwitchRow("Enable fragmenting", if (core.antiDpi) "Anti-DPI chooses this itself" else "Splits the first packet so the filter cannot read the site's name in one piece",
                core.fragment, enabled = !core.antiDpi) {
                error = save(core.copy(fragment = it))
            }
            GroupDivider()
            EditRow("Packets", core.fragmentPackets, "tlshello splits only the TLS greeting. A range such as 1-3 splits the first packets.",
                enabled = core.fragment && !core.antiDpi) { save(core.copy(fragmentPackets = it)) }
            GroupDivider()
            EditRow("Length", core.fragmentLength, "Bytes in each piece, such as 50-100.", enabled = core.fragment && !core.antiDpi) { save(core.copy(fragmentLength = it)) }
            GroupDivider()
            EditRow("Interval", core.fragmentInterval, "Milliseconds between pieces, such as 10-20.", enabled = core.fragment && !core.antiDpi) {
                save(core.copy(fragmentInterval = it))
            }
        }
        Note("For servers you added yourself. Fast, Balanced and WARP choose their own fragmenting.")
    }
}

@Composable
private fun PreferenceRow(preferences: SharedPreferences, key: String, default: Boolean, title: String, detail: String) {
    var checked by remember(key) { mutableStateOf(preferences.getBoolean(key, default)) }
    SwitchRow(title, detail, checked) {
        checked = it
        preferences.edit().putBoolean(key, it).apply()
    }
}

@Composable
internal fun TestingPage(preferences: SharedPreferences) {
    Column(verticalArrangement = Arrangement.spacedBy(18.dp)) {
        RowGroup {
            InfoRow("How a server is tested", listOf("KTest opens www.gstatic.com/generate_204 through the server and times the answer. No answer in 8 seconds is a Timeout. 16 servers are tested at once."))
        }
        RowGroup {
            PreferenceRow(preferences, "servers_auto_update", true, "Update subscriptions automatically", "When the app opens and 12 hours have passed")
            GroupDivider()
            PreferenceRow(preferences, "servers_test_after_update", false, "Test after an update", "Checks the new servers straight away")
            GroupDivider()
            PreferenceRow(preferences, "servers_sort", true, "Best ping first", "Sorts your servers by the last test")
            GroupDivider()
            PreferenceRow(preferences, "servers_delete_failed", false, "Delete servers that time out", "After a test. Nothing is deleted when none of them answers")
        }
    }
}

@Composable
internal fun CoreLogPage(level: String, onCopy: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    WhileVisible {
        while (true) {
            text = withContext(Dispatchers.IO) { Mobilebridge.coreLog() }
            delay(1_500L)
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton("Copy", { onCopy(text) }, Modifier.weight(1f), enabled = text.isNotBlank(), icon = KIcons.Copy)
            SecondaryButton("Clear", { Mobilebridge.clearCoreLog(); text = "" }, Modifier.weight(1f), enabled = text.isNotBlank(), icon = KIcons.Close)
        }
        Note(if (level == "none") "Logging is off. Choose a log level in Core and local proxy."
            else "Level: $level. Kept in memory only. It can contain the names of sites you open.")
        if (text.isNotBlank()) Panel {
            SelectionContainer {
                Text(text.lines().takeLast(400).joinToString("\n"), color = K.muted, fontSize = 11.sp, lineHeight = 15.sp, fontFamily = K.mono)
            }
        } else if (level != "none") Note("Nothing written yet.")
    }
}
