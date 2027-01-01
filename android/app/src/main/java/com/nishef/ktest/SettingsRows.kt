package com.nishef.ktest

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.nishef.ktest.ui.theme.LocalNoirColors

private val rowInset = 16.dp

@Composable
internal fun RowGroup(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().glassCard(), content = content)
}

@Composable
internal fun GroupDivider(inset: androidx.compose.ui.unit.Dp = rowInset) = RowSeparator(inset)

@Composable
private fun RowScopeText(title: String, detail: String, modifier: Modifier, mono: Boolean = false) {
    val colors = LocalNoirColors.current
    Column(modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, color = colors.textPrimary, fontSize = 17.sp, lineHeight = 22.sp)
        if (detail.isNotBlank()) Text(detail, color = colors.textSecondary, fontSize = 13.sp, lineHeight = 18.sp,
            fontFamily = if (mono) K.mono else null)
    }
}

@Composable
internal fun SwitchRow(title: String, detail: String, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 58.dp)
            .toggleable(value = checked, enabled = enabled, role = Role.Switch, onValueChange = onChange)
            .graphicsLayer { alpha = if (enabled) 1f else 0.5f }
            .padding(start = rowInset, end = 14.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RowScopeText(title, detail, Modifier.weight(1f))
        Spacer(Modifier.width(12.dp))
        IosSwitch(checked, null)
    }
}

@Composable
internal fun LinkRow(title: String, detail: String, enabled: Boolean = true, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = 58.dp).clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .graphicsLayer { alpha = if (enabled) 1f else 0.5f }
            .padding(start = rowInset, end = 14.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RowScopeText(title, detail, Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(20.dp))
    }
}

@Composable
internal fun EditRow(
    title: String, value: String, explanation: String = "", shown: String = value, enabled: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text, singleLine: Boolean = true, onSave: (String) -> String?
) {
    var editing by rememberSaveable { mutableStateOf(false) }
    LinkRow(title, shown, enabled) { editing = true }
    if (editing) TextDialog(title, value, explanation, keyboardType, singleLine, "Save", { editing = false }, onSave)
}

@Composable
internal fun TextDialog(
    title: String, value: String, explanation: String, keyboardType: KeyboardType, singleLine: Boolean, action: String,
    onDismiss: () -> Unit, onSave: (String) -> String?
) {
    val colors = LocalNoirColors.current
    var draft by rememberSaveable { mutableStateOf(value) }
    var problem by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = colors.sheet, shape = RoundedCornerShape(26.dp),
        title = { Text(title, fontSize = 19.sp, fontWeight = FontWeight.SemiBold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (explanation.isNotBlank()) Text(explanation, color = colors.textSecondary, fontSize = 14.sp, lineHeight = 19.sp)
                KField(draft, { draft = it; problem = null }, title, singleLine = singleLine, keyboardType = keyboardType,
                    minLines = if (singleLine) 1 else 3)
                problem?.let { Note(it, Tone.Danger) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                problem = onSave(draft.trim())
                if (problem == null) onDismiss()
            }) { Text(action, fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
internal fun ConfirmDialog(title: String, body: String, action: String, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    val colors = LocalNoirColors.current
    AlertDialog(
        onDismissRequest = onDismiss, containerColor = colors.sheet, shape = RoundedCornerShape(26.dp),
        title = { Text(title, fontSize = 19.sp, fontWeight = FontWeight.SemiBold) },
        text = { Text(body, color = colors.textSecondary, fontSize = 15.sp, lineHeight = 21.sp) },
        confirmButton = {
            TextButton(onClick = { onConfirm(); onDismiss() }) { Text(action, color = colors.error, fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
internal fun ChoiceRow(
    title: String, value: String, choices: List<Pair<String, String>>, enabled: Boolean = true,
    leading: (@Composable () -> Unit)? = null, onPick: (String) -> Unit
) {
    val colors = LocalNoirColors.current
    var open by remember { mutableStateOf(false) }
    Box {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 54.dp)
                .clickable(enabled = enabled, role = Role.DropdownList) { open = true }
                .graphicsLayer { alpha = if (enabled) 1f else 0.5f }
                .padding(start = if (leading == null) rowInset else 12.dp, end = 14.dp, top = 10.dp, bottom = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (leading != null) {
                leading()
                Spacer(Modifier.width(13.dp))
            }
            Text(title, color = colors.textPrimary, fontSize = 17.sp, lineHeight = 22.sp, modifier = Modifier.weight(1f))
            Spacer(Modifier.width(10.dp))
            Text(choices.firstOrNull { it.first == value }?.second ?: value, color = colors.textSecondary, fontSize = 16.sp,
                maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = 170.dp))
            Spacer(Modifier.width(6.dp))
            Icon(KIcons.UpDown, null, tint = colors.textSecondary, modifier = Modifier.size(20.dp))
        }
        Box(Modifier.align(Alignment.BottomEnd)) {
            GlassMenu(open, { open = false }) {
                for ((id, label) in choices) MenuRow(label, if (id == value) KIcons.Check else null) { open = false; onPick(id) }
            }
        }
    }
}

@Composable
internal fun GlassMenu(open: Boolean, onDismiss: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    DropdownMenu(expanded = open, onDismissRequest = onDismiss, shape = RoundedCornerShape(20.dp),
        containerColor = LocalNoirColors.current.sheet, content = content)
}

@Composable
internal fun MenuRow(label: String, icon: ImageVector? = null, danger: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    val tint = if (danger) colors.error else colors.textPrimary
    DropdownMenuItem(
        text = { Text(label, fontSize = 16.sp, color = if (enabled) tint else colors.textSecondary) }, onClick = onClick, enabled = enabled,
        trailingIcon = icon?.let { { Icon(it, null, tint = if (danger) colors.error else colors.accent, modifier = Modifier.size(20.dp)) } }
    )
}

@Composable
internal fun InfoRow(title: String, lines: List<String>, onClick: (() -> Unit)? = null) {
    val colors = LocalNoirColors.current
    Row(
        Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(role = Role.Button, onClickLabel = "Copy", onClick = onClick) else Modifier)
            .padding(horizontal = rowInset, vertical = 12.dp),
        verticalAlignment = Alignment.Top
    ) {
        Box(Modifier.size(22.dp).background(colors.accent, CircleShape), contentAlignment = Alignment.Center) {
            Text("i", color = Color.White, fontSize = 14.sp, lineHeight = 16.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, color = colors.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            lines.forEach { Text(it, color = colors.textSecondary, fontSize = 14.sp, lineHeight = 19.sp) }
        }
        if (onClick != null) Icon(KIcons.Copy, null, tint = colors.accent, modifier = Modifier.size(20.dp))
    }
}

@Composable
internal fun ColorTile(icon: ImageVector, tint: Color) {
    Box(
        Modifier.size(30.dp).clip(RoundedCornerShape(8.dp))
            .background(Brush.verticalGradient(listOf(lerp(tint, Color.White, 0.22f), tint))),
        contentAlignment = Alignment.Center
    ) { Icon(icon, null, tint = Color.White, modifier = Modifier.size(19.dp)) }
}

@Composable
internal fun TileRow(title: String, icon: ImageVector, tint: Color, value: String = "", onClick: () -> Unit) {
    val colors = LocalNoirColors.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable(role = Role.Button, onClick = onClick)
            .padding(start = 12.dp, end = 14.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        ColorTile(icon, tint)
        Spacer(Modifier.width(13.dp))
        Text(title, color = colors.textPrimary, fontSize = 17.sp, lineHeight = 22.sp, modifier = Modifier.weight(1f))
        if (value.isNotBlank()) {
            Spacer(Modifier.width(8.dp))
            Text(value, color = colors.textSecondary, fontSize = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = 150.dp))
        }
        Spacer(Modifier.width(6.dp))
        Icon(KIcons.ChevronRight, null, tint = colors.textSecondary, modifier = Modifier.size(20.dp))
    }
}
