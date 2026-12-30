package com.nishef.ktest

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun ToolLogConsole(lines: List<String>, onCopy: (String) -> Unit) {
    Panel {
        SectionLabel("Activity log")
        SelectionContainer(Modifier.fillMaxWidth()) {
            Text(
                lines.joinToString("\n"),
                color = K.muted, fontFamily = K.mono, fontSize = 12.sp, lineHeight = 18.sp,
                modifier = Modifier.fillMaxWidth()
            )
        }
        SecondaryButton("Copy log", { onCopy(lines.joinToString("\n")) },
            Modifier.fillMaxWidth(), icon = KIcons.Copy)
    }
}
