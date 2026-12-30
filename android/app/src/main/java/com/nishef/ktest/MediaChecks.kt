package com.nishef.ktest

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONArray

internal data class MediaItem(val kind: String, val state: String, val detail: String) {
    val open: Boolean get() = state == "open"
    val blocked: Boolean get() = state == "blocked"
}

internal data class MediaPlatform(val name: String, val items: List<MediaItem>) {
    val blocked: Boolean get() = items.any { it.blocked }
}

internal fun parseMedia(raw: JSONArray?): List<MediaPlatform> = (0 until (raw?.length() ?: 0)).mapNotNull { index ->
    raw?.optJSONObject(index)?.let { platform ->
        val items = platform.optJSONArray("items")
        MediaPlatform(platform.optString("name"), (0 until (items?.length() ?: 0)).mapNotNull {
            items?.optJSONObject(it)?.let { item ->
                MediaItem(item.optString("kind"), item.optString("state"), item.optString("detail"))
            }
        })
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun MediaChecks(platforms: List<MediaPlatform>) {
    if (platforms.isEmpty()) return
    var details by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        SectionLabel("Profiles, photos and videos")
        platforms.forEach { platform ->
            Row(Modifier.fillMaxWidth()) {
                Text(platform.name, color = K.text, fontSize = 13.sp, fontWeight = FontWeight.Medium,
                    modifier = Modifier.width(84.dp))
                FlowRow(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    platform.items.forEach { item ->
                        val tone = if (item.open) K.mint else if (item.blocked) K.red else K.muted
                        val spoken = if (item.open) "open" else if (item.blocked) "not open" else "not confirmed"
                        Row(Modifier.semantics(mergeDescendants = true) {
                            contentDescription = "${platform.name} ${item.kind}, $spoken"
                        }, verticalAlignment = Alignment.CenterVertically) {
                            Icon(if (item.open) KIcons.Check else if (item.blocked) KIcons.Close else KIcons.Info, null,
                                tint = tone, modifier = Modifier.size(13.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(item.kind, color = if (item.open) K.text else tone, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
        MenuDisclosure("What each check found", details, onToggle = { details = !details }) {
            platforms.forEach { platform ->
                platform.items.forEach { item ->
                    Text("${platform.name} ${item.kind}: ${item.detail}", color = K.muted, fontSize = 12.sp,
                        lineHeight = 16.sp)
                }
            }
        }
    }
}
