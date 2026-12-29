package com.nishef.ktest

// Phase B2: copyable/filterable mono log console for Tools. There is no
// log service contract to read from, so this renders only the existing
// activity/status text already held in ToolsState (errors, messages and
// running states assembled by ToolsScreen). No new data flow is introduced.

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Case-insensitive substring filter; blank filter keeps every line. */
internal fun filterToolLogLines(lines: List<String>, filter: String): List<String> {
    val needle = filter.trim()
    if (needle.isEmpty()) return lines
    return lines.filter { it.contains(needle, ignoreCase = true) }
}

@Composable
internal fun ToolLogConsole(lines: List<String>, onCopy: (String) -> Unit) {
    var filter by rememberSaveable { mutableStateOf("") }
    val visible = filterToolLogLines(lines, filter)
    Panel {
        SectionLabel("Activity log")
        KField(filter, { filter = it }, "Filter log")
        SelectionContainer(Modifier.fillMaxWidth()) {
            Text(
                if (visible.isEmpty()) {
                    if (lines.isEmpty()) "No tool activity yet. Run a test above; errors and results will appear here."
                    else "No log lines match the filter."
                } else visible.joinToString("\n"),
                color = K.muted, fontFamily = K.mono, fontSize = 12.sp, lineHeight = 18.sp,
                modifier = Modifier.fillMaxWidth()
            )
        }
        SecondaryButton("Copy log", { onCopy(visible.joinToString("\n")) },
            Modifier.fillMaxWidth(), enabled = visible.isNotEmpty(), icon = KIcons.Copy)
    }
}
