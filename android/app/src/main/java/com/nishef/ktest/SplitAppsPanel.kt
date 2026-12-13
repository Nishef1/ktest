package com.nishef.ktest

import android.content.Intent
import android.content.SharedPreferences
import android.util.LruCache
import androidx.core.graphics.drawable.toBitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.material3.Icon
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Text
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import org.json.JSONObject
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import mobilebridge.Mobilebridge

internal data class VpnAppPolicy(val include: Boolean, val packages: Set<String>)

internal fun vpnAppPolicy(mode: String, selected: Set<String>, self: String): VpnAppPolicy {
    require(mode in setOf("all", "exclude", "include")) { "Invalid app routing mode" }
    val apps = if (mode == "all") emptySet() else selected - self
    require(apps.all { it.matches(Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")) }) { "Invalid app package name" }
    return when (mode) {
        "all" -> VpnAppPolicy(false, setOf(self))
        "exclude" -> VpnAppPolicy(false, apps + self)
        else -> {
            require(apps.isNotEmpty()) { "Select at least one app for VPN-only coverage" }
            VpnAppPolicy(true, apps)
        }
    }
}

@Composable
internal fun SplitAppsPanel(saved: ConnectionOptions, editable: Boolean, canStart: () -> Boolean,
                            preferences: SharedPreferences) {
    val context = LocalContext.current.applicationContext
    val open = true
    var mode by rememberSaveable(saved.splitMode) { mutableStateOf(saved.splitMode) }
    var selectedText by rememberSaveable(saved.splitPackages) { mutableStateOf(saved.splitPackages.sorted().joinToString("\n")) }
    val selected = remember(selectedText) { selectedText.lineSequence().filter { it.isNotBlank() }.toSet() }
    var apps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    val iconPixels = with(LocalDensity.current) { 40.dp.roundToPx() }
    val iconCache = remember(context, iconPixels) { LruCache<String, ImageBitmap>(96) }
    var search by rememberSaveable { mutableStateOf("") }
    var domains by rememberSaveable(saved.splitDomains) { mutableStateOf(saved.splitDomains) }
    var cidrs by rememberSaveable(saved.splitCIDRs) { mutableStateOf(saved.splitCIDRs) }
    var lan by rememberSaveable(saved.splitLAN) { mutableStateOf(saved.splitLAN) }
    var blockedDomains by rememberSaveable(saved.splitBlockedDomains) { mutableStateOf(saved.splitBlockedDomains) }
    var blockedCIDRs by rememberSaveable(saved.splitBlockedCIDRs) { mutableStateOf(saved.splitBlockedCIDRs) }
    val dirty = mode != saved.splitMode || selected != saved.splitPackages || domains != saved.splitDomains ||
        cidrs != saved.splitCIDRs || lan != saved.splitLAN || blockedDomains != saved.splitBlockedDomains || blockedCIDRs != saved.splitBlockedCIDRs
    val scope = rememberCoroutineScope()
    var iranSummary by remember { mutableStateOf("") }
    var iranUpdating by remember { mutableStateOf(false) }
    var iranMessage by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(open) {
        if (open) iranSummary = withContext(Dispatchers.IO) {
            runCatching { Mobilebridge.loadIranRules(context.filesDir.canonicalPath) }
            Mobilebridge.iranRulesCheckSummary(context.filesDir.canonicalPath)
        }
    }
    var listError by remember { mutableStateOf<String?>(null) }
    var appsLoaded by remember { mutableStateOf(false) }
    var saveError by remember { mutableStateOf<String?>(null) }
    var savedNotice by remember { mutableStateOf(false) }
    LaunchedEffect(mode, selected, domains, cidrs, lan, blockedDomains, blockedCIDRs) { savedNotice = false; saveError = null }
    LaunchedEffect(open, mode) {
        if (open && mode != "all" && !appsLoaded) try {
            listError = null
            apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                .map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
                .filter { it.first != context.packageName }.distinctBy { it.first }.sortedBy { it.second.lowercase() }
            }
            appsLoaded = true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listError = "Could not load installed apps."
        }
    }
    Panel {
        SectionLabel("Split tunneling")
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(
            value = saved.iranDirect, enabled = editable, role = Role.Checkbox,
            onValueChange = { checked ->
                if (canStart()) preferences.edit().putBoolean("iran_direct", checked).apply()
            }), verticalAlignment = Alignment.CenterVertically) {
            Checkbox(saved.iranDirect, onCheckedChange = null, enabled = editable)
            Column(Modifier.weight(1f)) {
                Text("Iran direct", color = K.text, fontSize = 14.sp)
                Text("Full Iran Hosted Domains + .ir · next VPN connection", color = K.muted, fontSize = 11.sp)
            }
        }
        Note("Direct traffic uses your ordinary IP. Rules check automatically after connecting (daily; retry after 6 hours). Updates apply on the next connection. Automatically inactive in Serverless.")
        if (open) {
            if (iranSummary.isNotBlank()) Note(iranSummary)
            SecondaryButton(if (iranUpdating) "Updating rules..." else "Update Iran domains", {
                if (canStart() && !iranUpdating) {
                    iranUpdating = true
                    scope.launch {
                        try {
                            iranSummary = withContext(Dispatchers.IO) {
                                Mobilebridge.updateIranRules(context.filesDir.canonicalPath)
                                Mobilebridge.iranRulesCheckSummary(context.filesDir.canonicalPath)
                            }
                            iranMessage = "Updated for the next VPN connection"
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            iranMessage = e.message ?: "Update failed; previous rules retained"
                        } finally {
                            iranUpdating = false
                        }
                    }
                }
            }, Modifier.fillMaxWidth(), enabled = editable && !iranUpdating)
            iranMessage?.let { Note(it) }
        }
        val appSummary = when (saved.splitMode) {
            "include" -> "Only ${saved.splitPackages.size} selected apps"
            "exclude" -> "${saved.splitPackages.size} apps bypass VPN"
            else -> "All apps"
        }
        KeyValue("Saved app coverage", appSummary)
        KeyValue("Direct destinations", (saved.splitDomains.split(Regex("[,\\s]+")) + saved.splitCIDRs.split(Regex("[,\\s]+"))).count { it.isNotBlank() }.toString())
        KeyValue("Blocked destinations", (saved.splitBlockedDomains.split(Regex("[,\\s]+")) + saved.splitBlockedCIDRs.split(Regex("[,\\s]+"))).count { it.isNotBlank() }.toString())
        if (dirty) Note("Unsaved routing changes", Tone.Warn)
        if (open) {
            SectionLabel("App coverage")
            listError?.let { Note(it, Tone.Warn) }
            listOf("all" to "All apps", "exclude" to "Bypass selected apps", "include" to "Only selected apps use VPN").forEach { (id, title) ->
                SecondaryButton(title, { mode = id }, Modifier.fillMaxWidth(), enabled = editable,
                    tint = if (mode == id) K.mint else K.text)
            }
            if (mode != "all") {
                KField(search, { search = it }, "Search apps", enabled = editable)
                val rows = remember(apps, selected, search) {
                    (apps + (selected - apps.map { it.first }.toSet()).map { it to it })
                        .distinctBy { it.first }
                        .filter { it.first.contains(search, true) || it.second.contains(search, true) }
                }
                Text("${selected.size} selected · ${rows.size} matches", color = K.muted, fontSize = 12.sp)
                if (rows.isEmpty()) {
                    Note(when {
                        listError != null -> "App list unavailable. Return to Settings and reopen Split tunneling to retry."
                        !appsLoaded -> "Loading installed apps…"
                        else -> "No matching apps."
                    })
                } else {
                LazyColumn(Modifier.fillMaxWidth().heightIn(max = 288.dp)) {
                items(rows, key = { it.first }) { (pkg, title) ->
                    val appIcon by produceState<ImageBitmap?>(iconCache.get(pkg), pkg, iconPixels) {
                        value = iconCache.get(pkg) ?: withContext(Dispatchers.IO) {
                            runCatching {
                                context.packageManager.getApplicationIcon(pkg)
                                    .toBitmap(iconPixels, iconPixels).asImageBitmap()
                            }.getOrNull()?.also { iconCache.put(pkg, it) }
                        }
                    }
                    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).toggleable(
                        value = pkg in selected, enabled = editable, role = Role.Checkbox,
                        onValueChange = { checked -> selectedText = (if (checked) selected + pkg else selected - pkg).sorted().joinToString("\n") }),
                        verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(pkg in selected, onCheckedChange = null, enabled = editable)
                        val icon = appIcon
                        if (icon != null) Image(icon, contentDescription = null,
                            modifier = Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)))
                        else Icon(KIcons.Chip, contentDescription = null, tint = K.muted, modifier = Modifier.size(40.dp))
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(title, color = K.text, fontSize = 14.sp)
                            Text(pkg, color = K.muted, fontSize = 11.sp)
                        }
                    }
                }
                }
                }
            }
            SectionLabel("Direct destinations")
            KField(domains, { domains = it }, "Direct domains (one per line; *.example.org)", enabled = editable, singleLine = false)
            KField(cidrs, { cidrs = it }, "Direct IP prefixes (CIDR)", enabled = editable, singleLine = false)
            SectionLabel("Block destinations")
            KField(blockedDomains, { blockedDomains = it }, "Blocked domains", enabled = editable, singleLine = false)
            KField(blockedCIDRs, { blockedCIDRs = it }, "Blocked IP prefixes (CIDR)", enabled = editable, singleLine = false)
            Note("Block takes priority over Direct for captured destinations. Bypassed apps are outside VPN control; use IP prefixes to block literal IPs. Unmatched traffic follows the selected connection mode.")
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).toggleable(
                value = lan, enabled = editable, role = Role.Checkbox, onValueChange = { lan = it }),
                verticalAlignment = Alignment.CenterVertically) {
                Checkbox(lan, onCheckedChange = null, enabled = editable)
                Text("Bypass private LAN addresses", color = K.text, fontSize = 14.sp)
            }
            Note("Domain rules require ordinary VPN DNS or a named SOCKS destination. Serverless retains its own DNS: clear domain/IP rules before using that mode. App-level Block is not supported on Android.")
            if (dirty) SecondaryButton("Discard routing changes", {
                mode = saved.splitMode; selectedText = saved.splitPackages.sorted().joinToString("\n")
                domains = saved.splitDomains; cidrs = saved.splitCIDRs; lan = saved.splitLAN
                blockedDomains = saved.splitBlockedDomains; blockedCIDRs = saved.splitBlockedCIDRs
            }, Modifier.fillMaxWidth(), enabled = editable)
            SecondaryButton("Save split routing", {
                if (canStart()) {
                    saveError = runCatching {
                        vpnAppPolicy(mode, selected, context.packageName)
                        Mobilebridge.validateSplitBlock(domains, cidrs, lan, blockedDomains, blockedCIDRs)
                        preferences.edit().putString("split_mode", mode)
                            .putString("split_packages", selected.sorted().joinToString("\n"))
                            .putString("split_domains", domains).putString("split_cidrs", cidrs)
                            .putBoolean("split_lan", lan).putString("split_block_domains", blockedDomains)
                            .putString("split_block_cidrs", blockedCIDRs).apply()
                    }.exceptionOrNull()?.message
                    savedNotice = saveError == null
                }
            }, Modifier.fillMaxWidth(), enabled = editable && (mode != "include" || selected.isNotEmpty()) &&
                dirty)
            saveError?.let { Note(it, Tone.Warn) }
            if (savedNotice) Note("Saved for the next connection.", Tone.Good)
            Note("VPN mode only. Changes apply on the next manual connection. Bypassed apps use your ordinary Internet and DNS; apps sharing an Android UID cannot be isolated from one another.")
            if (dirty) Note("Save or discard changes before switching profiles.", Tone.Warn)
            SplitRoutingProfiles(saved, editable && !dirty, { !dirty && canStart() }, preferences, context.packageName)
        }
    }
}

@Composable
private fun SplitRoutingProfiles(saved: ConnectionOptions, editable: Boolean, canStart: () -> Boolean,
                                 preferences: SharedPreferences, self: String) {
    val key = "split_profiles_v1"
    var raw by remember(preferences) { mutableStateOf(preferences.getString(key, "{}") ?: "{}") }
    var name by rememberSaveable { mutableStateOf("") }
    var chosen by rememberSaveable { mutableStateOf("") }
    var expanded by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val profiles = remember(raw) { runCatching { JSONObject(raw) }.getOrNull() }
    val names = remember(raw) { profiles?.keys()?.asSequence()?.toList()?.sorted().orEmpty() }
    fun write(value: JSONObject) {
        require(value.length() <= 32) { "At most 32 profiles" }
        val encoded = value.toString()
        require(preferences.edit().putString(key, encoded).commit()) { "Could not save profiles" }
        raw = encoded
    }
    SectionLabel("Routing profiles")
    Note("Save a snapshot of the saved rules, then load it for the next VPN connection.")
    KField(name, { name = it }, "New profile name", enabled = editable)
    SecondaryButton("Save current rules as profile", {
        if (canStart()) error = runCatching {
            val label = name.trim()
            require(label.isNotEmpty() && label.length <= 40 && !label.contains('\n')) { "Invalid name" }
            require(names.none { it.equals(label, ignoreCase = true) }) { "Name already used" }
            vpnAppPolicy(saved.splitMode, saved.splitPackages, self)
            Mobilebridge.validateSplitBlock(saved.splitDomains, saved.splitCIDRs, saved.splitLAN, saved.splitBlockedDomains, saved.splitBlockedCIDRs)
            val value = JSONObject(raw)
            value.put(label, JSONObject().put("mode", saved.splitMode)
                .put("packages", saved.splitPackages.sorted().joinToString("\n"))
                .put("domains", saved.splitDomains).put("cidrs", saved.splitCIDRs)
                .put("lan", saved.splitLAN).put("iran", saved.iranDirect)
                .put("block_domains", saved.splitBlockedDomains).put("block_cidrs", saved.splitBlockedCIDRs))
            write(value)
            chosen = label
            name = ""
        }.exceptionOrNull()?.message
    }, Modifier.fillMaxWidth(), enabled = editable && profiles != null && name.isNotBlank() && names.size < 32)
    if (names.isNotEmpty()) {
        Box {
            SecondaryButton(chosen.ifEmpty { "Select saved profile" }, { expanded = true }, Modifier.fillMaxWidth())
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                names.forEach { entry ->
                    DropdownMenuItem(text = { Text(entry) }, onClick = { chosen = entry; expanded = false })
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SecondaryButton("Load", {
                if (canStart()) error = runCatching {
                    val p = JSONObject(raw).getJSONObject(chosen)
                    val mode = p.getString("mode")
                    val packages = p.getString("packages")
                    val domains = p.getString("domains")
                    val cidrs = p.getString("cidrs")
                    val lan = p.getBoolean("lan")
                    vpnAppPolicy(mode, packages.lineSequence().filter { it.isNotBlank() }.toSet(), self)
                    val blockedDomains = p.optString("block_domains")
                    val blockedCIDRs = p.optString("block_cidrs")
                    Mobilebridge.validateSplitBlock(domains, cidrs, lan, blockedDomains, blockedCIDRs)
                    require(preferences.edit().putString("split_mode", mode).putString("split_packages", packages)
                        .putString("split_domains", domains).putString("split_cidrs", cidrs)
                        .putBoolean("split_lan", lan).putBoolean("iran_direct", p.getBoolean("iran"))
                        .putString("split_block_domains", blockedDomains).putString("split_block_cidrs", blockedCIDRs).commit()) {
                        "Could not load profile"
                    }
                }.exceptionOrNull()?.message
            }, Modifier.weight(1f), enabled = editable && chosen in names)
            SecondaryButton("Delete", {
                if (canStart()) error = runCatching {
                    val value = JSONObject(raw)
                    value.remove(chosen)
                    write(value)
                    chosen = ""
                }.exceptionOrNull()?.message
            }, Modifier.weight(1f), enabled = editable && chosen in names)
        }
    }
    if (profiles == null) Note("Saved profiles are unreadable; retained without modification.", Tone.Warn)
    error?.let { Note(it, Tone.Warn) }
}
