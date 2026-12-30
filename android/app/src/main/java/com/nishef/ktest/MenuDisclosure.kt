package com.nishef.ktest

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.Motion

@Composable
internal fun MenuDisclosure(
    title: String, expanded: Boolean, subtitle: String = "", onToggle: () -> Unit, content: @Composable () -> Unit
) {
    Column {
        MenuDisclosureHeader(title, expanded, subtitle, onToggle)
        MenuDisclosureBody(expanded, content)
    }
}

@Composable
private fun MenuDisclosureHeader(title: String, expanded: Boolean, subtitle: String = "", onToggle: () -> Unit) {
    val rotation by animateFloatAsState(if (expanded) 180f else 0f, Motion.bouncy(), label = "menu arrow")
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(RoundedCornerShape(10.dp))
            .clickable(role = Role.Button, onClick = onToggle)
            .semantics { stateDescription = if (expanded) "Expanded" else "Collapsed" }
            .padding(horizontal = 8.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, color = if (expanded) K.cyan else K.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            if (subtitle.isNotBlank()) Text(subtitle, color = K.muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
        Icon(KIcons.ExpandMore, null, modifier = Modifier.rotate(rotation), tint = if (expanded) K.cyan else K.muted)
    }
}

@Composable
private fun MenuDisclosureBody(expanded: Boolean, content: @Composable () -> Unit) {
    AnimatedVisibility(
        visible = expanded,
        enter = expandVertically(Motion.bouncy(), expandFrom = Alignment.Top) + fadeIn(Motion.smooth()),
        exit = shrinkVertically(Motion.smooth(), shrinkTowards = Alignment.Top) + fadeOut(Motion.smooth(0.2f))
    ) {
        Column(Modifier.fillMaxWidth().padding(start = 8.dp, top = 6.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Hairline()
            content()
        }
    }
}
