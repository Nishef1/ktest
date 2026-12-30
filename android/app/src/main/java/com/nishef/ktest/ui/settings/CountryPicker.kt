package com.nishef.ktest

// Phase B2 modularization: this file lives under ui/ for organization but
// deliberately keeps package com.nishef.ktest. All declarations it uses
// (K, Panel, state classes, panels) are internal to the module, so keeping
// one package avoids import churn and visibility changes during the move;
// only moved declarations that are referenced from their original file were
// promoted from private to internal. Names and signatures are unchanged.

import android.content.SharedPreferences
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.material3.Icon
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.FilterChip
import androidx.compose.material3.AlertDialog
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.TextButton
import java.util.Locale
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobilebridge.Mobilebridge
import org.json.JSONObject

internal fun countryLabel(code: String): String {
    val normalized = code.uppercase(Locale.ROOT)
    if (normalized.length != 2 || normalized.any { it !in 'A'..'Z' }) return code
    val flag = String(Character.toChars(0x1F1E6 + (normalized[0] - 'A'))) +
        String(Character.toChars(0x1F1E6 + (normalized[1] - 'A')))
    return "$flag ${Locale("", normalized).getDisplayCountry(Locale.getDefault())} ($normalized)"
}

@Composable
internal fun CountryPicker(value: String, onChange: (String) -> Unit, label: String,
                           enabled: Boolean, defaultValue: String = "auto", allowPolicy: Boolean = false,
                           allowed: List<String>? = null) {
    var open by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var custom by remember { mutableStateOf(false) }
    val codes = remember(allowed) {
        (allowed ?: Locale.getISOCountries().toList()).sortedBy { Locale("", it).getDisplayCountry(Locale.getDefault()) }
    }
    val display = if (value.isBlank() || value.equals(defaultValue, true)) defaultValue.ifBlank { "auto" }.replaceFirstChar { it.uppercase() }
        else value.split(",").joinToString(", ") { countryLabel(it.trim()) }
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).clip(RoundedCornerShape(14.dp))
        .background(K.surfaceHigh).clickable(enabled = enabled, role = Role.Button) {
            query = ""; custom = false; open = true
        }.padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        IconTile(KIcons.Globe, K.cyan)
        Column(Modifier.weight(1f)) {
            Text(label, color = K.muted, fontSize = 12.sp)
            Text(display, color = if (enabled) K.text else K.muted, fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold)
        }
        if (enabled) Icon(KIcons.ExpandMore, null, tint = K.cyan)
    }
    if (open) AlertDialog(
        onDismissRequest = { open = false },
        title = { Text(label) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(),
                    label = { Text(if (custom) "Country policy, e.g. NL,GB or !IR" else "Search countries") }, singleLine = true)
                if (!custom) LazyColumn(Modifier.fillMaxWidth().heightIn(max = 320.dp)) {
                    item {
                        TextButton({ onChange(defaultValue); open = false }, Modifier.fillMaxWidth()) {
                            Text(defaultValue.ifBlank { "auto" }.replaceFirstChar { it.uppercase() })
                        }
                    }
                    items(codes.filter { countryLabel(it).contains(query, true) }) { code ->
                        TextButton({ onChange(code); open = false }, Modifier.fillMaxWidth()) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(countryLabel(code), Modifier.weight(1f), color = K.text)
                                if (code.equals(value, true)) Icon(KIcons.Check, null, tint = K.mint)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (custom) TextButton({ onChange(query.trim()); open = false }, enabled = query.isNotBlank()) { Text("Use policy") }
            else if (allowPolicy) TextButton({ custom = true; query = value }) { Text("Multiple / exclude") }
        },
        dismissButton = { TextButton({ open = false }) { Text("Cancel") } }
    )
}
