package com.nishef.ktest

// Appearance theme switcher. State is hoisted in MainActivity (NoirTheme +
// persisted "app_theme" preference); this control only reports the chosen
// AppTheme. Segment values are enum names.

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme

@Composable
internal fun ThemeSwitcher(theme: AppTheme, onThemeChange: (AppTheme) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            "APPEARANCE",
            color = K.muted,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.8.sp,
            modifier = Modifier.padding(start = 16.dp, top = 4.dp)
        )
        Panel(padding = 12.dp) {
            Segmented(
                AppTheme.values().map { it.name to it.name },
                theme.name,
                { onThemeChange(AppTheme.valueOf(it)) }
            )
        }
    }
}
