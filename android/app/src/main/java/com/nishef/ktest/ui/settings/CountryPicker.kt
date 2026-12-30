package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale
import kotlinx.coroutines.launch

private const val SEARCH_THRESHOLD = 12

private fun isCountryCode(code: String) = code.length == 2 && code.all { it in 'A'..'Z' }

internal fun countryName(code: String): String {
    val normalized = code.trim().uppercase(Locale.ROOT)
    return if (isCountryCode(normalized)) Locale("", normalized).getDisplayCountry(Locale.getDefault()) else code
}

internal fun countryLabel(code: String): String {
    val normalized = code.uppercase(Locale.ROOT)
    return if (isCountryCode(normalized)) "${flagOf(normalized)} ${countryName(normalized)} ($normalized)" else code
}

internal fun countrySummary(value: String, defaultValue: String): String {
    if (value.isBlank() || value.equals(defaultValue, true) || value.equals("auto", true)) return "Automatic"
    return value.split(",").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(", ") {
        if (it.startsWith("!")) "not ${countryName(it.drop(1))}" else countryName(it)
    }
}

internal fun matchingCountries(codes: List<String>, query: String): List<String> {
    val wanted = query.trim()
    return if (wanted.isEmpty()) codes
        else codes.filter { countryName(it).contains(wanted, true) || it.equals(wanted, true) }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CountryPicker(value: String, onChange: (String) -> Unit, label: String,
                           enabled: Boolean, defaultValue: String = "auto", allowPolicy: Boolean = false,
                           allowed: List<String>? = null, automaticDetail: String = "The service picks the country") {
    var open by remember { mutableStateOf(false) }
    val summary = countrySummary(value, defaultValue)
    val code = value.trim().uppercase(Locale.ROOT).takeIf(::isCountryCode)
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(14.dp))
        .background(K.surfaceHigh).clickable(enabled = enabled, role = Role.Button) { open = true }
        .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        CountryMark(code)
        Column(Modifier.weight(1f)) {
            Text(label, color = K.muted, fontSize = 12.sp, lineHeight = 16.sp)
            Text(summary, color = if (enabled) K.text else K.muted, fontSize = 15.sp, lineHeight = 20.sp,
                fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        if (enabled) Icon(KIcons.ExpandMore, null, tint = K.muted, modifier = Modifier.size(22.dp))
    }
    if (open) {
        val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val scope = rememberCoroutineScope()
        val choose: (String) -> Unit = { picked ->
            onChange(picked)
            scope.launch { sheet.hide() }.invokeOnCompletion { open = false }
        }
        ModalBottomSheet(
            onDismissRequest = { open = false },
            sheetState = sheet,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            containerColor = K.surface,
            contentColor = K.text
        ) {
            CountrySheet(value, label, defaultValue, allowPolicy, allowed, automaticDetail, choose)
        }
    }
}

@Composable
private fun ColumnScope.CountrySheet(value: String, label: String, defaultValue: String, allowPolicy: Boolean,
                                     allowed: List<String>?, automaticDetail: String, choose: (String) -> Unit) {
    val codes = remember(allowed) {
        (allowed ?: Locale.getISOCountries().toList()).distinct().sortedBy { countryName(it) }
    }
    val policyValue = value.contains(',') || value.startsWith("!")
    val selected = value.trim().uppercase(Locale.ROOT)
    val automatic = countrySummary(value, defaultValue) == "Automatic"
    var query by remember { mutableStateOf("") }
    var policy by remember { mutableStateOf(allowPolicy && policyValue) }
    var policyText by remember { mutableStateOf(if (policyValue) value else "") }
    val shown = remember(codes, query) { matchingCountries(codes, query) }

    Text(label, color = K.text, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 12.dp).semantics { heading() })
    if (policy) {
        Column(Modifier.padding(horizontal = 20.dp).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            KField(policyText, { policyText = it }, "Country codes", enabled = true, mono = true,
                supporting = "NL,GB allows only these two. !IR allows any country except Iran.")
            PrimaryButton("Use these countries", { choose(policyText.trim()) }, Modifier.fillMaxWidth(),
                enabled = policyText.isNotBlank())
            SecondaryButton("Pick one country instead", { policy = false }, Modifier.fillMaxWidth())
        }
        return
    }
    if (codes.size > SEARCH_THRESHOLD) CountrySearch(query) { query = it }
    val list = rememberLazyListState(
        initialFirstVisibleItemIndex = (codes.indexOf(selected) - 1).coerceAtLeast(0)
    )
    LaunchedEffect(query) { if (query.isNotEmpty()) list.scrollToItem(0) }
    LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false), state = list,
        contentPadding = PaddingValues(bottom = 16.dp)) {
        if (query.isBlank()) item(key = "automatic") {
            CountryRow(null, "Automatic", automaticDetail, automatic) { choose(defaultValue) }
        }
        items(shown, key = { it }) { code ->
            CountryRow(code, countryName(code), null, code == selected) { choose(code) }
        }
        if (shown.isEmpty()) item(key = "none") {
            Text("No country matches \u201C${query.trim()}\u201D", color = K.muted, fontSize = 15.sp,
                textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 32.dp))
        }
    }
    if (allowPolicy) {
        HorizontalDivider(color = K.stroke)
        SecondaryButton("Allow or exclude several", { policy = true },
            Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp))
    }
}

@Composable
private fun CountryMark(code: String?) {
    Box(Modifier.size(32.dp), contentAlignment = Alignment.Center) {
        if (code != null) Text(flagOf(code), fontSize = 24.sp)
        else Icon(KIcons.Globe, null, tint = K.cyan, modifier = Modifier.size(24.dp))
    }
}

@Composable
private fun CountryRow(code: String?, name: String, detail: String?, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp).heightIn(min = 52.dp)
            .clip(RoundedCornerShape(14.dp))
            .then(if (selected) Modifier.background(K.cyan.copy(alpha = 0.12f)) else Modifier)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        CountryMark(code)
        Column(Modifier.weight(1f)) {
            Text(name, color = K.text, fontSize = 16.sp, lineHeight = 21.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
            if (detail != null) Text(detail, color = K.muted, fontSize = 13.sp, lineHeight = 17.sp)
        }
        if (selected) Icon(KIcons.Check, null, tint = K.cyan, modifier = Modifier.size(22.dp))
    }
}

@Composable
private fun CountrySearch(query: String, onQuery: (String) -> Unit) {
    BasicTextField(
        query, onQuery,
        Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(bottom = 8.dp)
            .semantics { contentDescription = "Search countries" },
        singleLine = true,
        textStyle = TextStyle(color = K.text, fontSize = 16.sp),
        cursorBrush = SolidColor(K.cyan)
    ) { field ->
        Row(Modifier.fillMaxWidth().height(48.dp).clip(CircleShape).background(K.surfaceHigh)
            .padding(start = 14.dp, end = 2.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(KIcons.Search, null, tint = K.muted, modifier = Modifier.size(20.dp))
            Box(Modifier.weight(1f)) {
                if (query.isEmpty()) Text("Search countries", color = K.muted, fontSize = 16.sp)
                field()
            }
            if (query.isNotEmpty()) IconButton({ onQuery("") }) {
                Icon(KIcons.Close, "Clear search", tint = K.muted, modifier = Modifier.size(18.dp))
            }
        }
    }
}
