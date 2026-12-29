package com.nishef.ktest

// Phase B2: Appearance theme switcher. State is hoisted in MainActivity
// (NoirTheme + persisted "app_theme" preference); this control only reports
// the chosen AppTheme. Segment values are enum names so no persisted
// prefValue spelling is assumed here.

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.AppTheme

@Composable
internal fun ThemeSwitcher(theme: AppTheme, onThemeChange: (AppTheme) -> Unit) {
    Panel {
        SectionLabel("Appearance")
        Text("Theme", color = K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        Text("Glass is the default iOS-style translucent liquid-glass theme with floating pill navigation. Noir, Dark and Light remain available.",
            color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        Segmented(
            AppTheme.values().map { it.name to it.name },
            theme.name,
            { onThemeChange(AppTheme.valueOf(it)) }
        )
    }
}
