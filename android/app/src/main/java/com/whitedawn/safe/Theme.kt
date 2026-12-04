// WhiteDawn Vault (Android) — тёмная тема в цветах Windows-версии и общие элементы интерфейса.
package com.whitedawn.safe

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.whitedawn.safe.core.Entry
import com.whitedawn.safe.core.EntryKind
import com.whitedawn.safe.core.Mail

object C {
    val Bg = Color(0xFF0F1117)
    val Panel = Color(0xFF151824)
    val Card = Color(0xFF1C2030)
    val Input = Color(0xFF11141D)
    val Line = Color(0xFF2A2F42)
    val Text = Color(0xFFECEDF3)
    val Muted = Color(0xFF8C91A6)
    val Faint = Color(0xFF5D6276)
    val Accent = Color(0xFFF08A3C)
    val AccentSoft = Color(0x2EF08A3C)
    val Good = Color(0xFF3CCB7F)
    val Warn = Color(0xFFF2B33D)
    val Bad = Color(0xFFF05D5D)
    val Link = Color(0xFF7CB0FF)
}

@Composable
fun WhiteDawnTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = C.Accent, onPrimary = Color(0xFF1A1206), secondary = C.Accent,
            background = C.Bg, onBackground = C.Text, surface = C.Panel, onSurface = C.Text,
            surfaceVariant = C.Card, onSurfaceVariant = C.Muted, outline = C.Line, error = C.Bad,
            surfaceContainer = C.Panel, surfaceContainerHigh = C.Card, surfaceContainerHighest = C.Card,
        ),
        content = content,
    )
}

val Mono = FontFamily.Monospace

@Composable
fun Section(text: String) {
    Text(text.uppercase(), color = C.Accent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.sp,
        modifier = Modifier.padding(top = 18.dp, bottom = 8.dp))
}

@Composable
fun CardBox(modifier: Modifier = Modifier, onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(C.Card)
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier).padding(14.dp),
        content = content,
    )
}

private val palette = listOf(0xFFF08A3C, 0xFF3CCB7F, 0xFF7CB0FF, 0xFFB57CFF, 0xFFF2B33D, 0xFF4FD1C5, 0xFFF05D5D, 0xFFE879A6)

fun avatarColor(e: Entry): Color {
    if (e.kind == EntryKind.Email) Mail.colorOf(Mail.serviceOf(e))?.let { return Color(android.graphics.Color.parseColor(it)) }
    val key = e.title.ifEmpty { e.id }
    return Color(palette[Math.floorMod(key.hashCode(), palette.size)])
}

@Composable
fun Avatar(e: Entry, size: Int = 42) {
    val letter = when (e.kind) {
        EntryKind.KeyCert -> "⚿"
        EntryKind.Note -> "✎"
        EntryKind.Media -> "▣"
        else -> e.title.trim().take(1).uppercase().ifEmpty { "•" }
    }
    Box(Modifier.size(size.dp).clip(RoundedCornerShape((size / 3.2).dp)).background(avatarColor(e)), contentAlignment = Alignment.Center) {
        Text(letter, color = Color.White, fontWeight = FontWeight.Bold, fontSize = (size * 0.42).sp)
    }
}

@Composable
fun Pill(text: String, color: Color) {
    Text(text, color = color, fontSize = 12.sp, fontWeight = FontWeight.Medium,
        modifier = Modifier.clip(CircleShape).background(color.copy(alpha = 0.14f)).padding(horizontal = 10.dp, vertical = 3.dp))
}

/** Поле записи: подпись, значение (секрет — точками), кнопки «Показать» и «Копировать». */
@Composable
fun ValueRow(label: String, value: String, secret: Boolean = false, mono: Boolean = false, multiline: Boolean = false, onOpen: (() -> Unit)? = null) {
    val ctx = LocalContext.current
    var shown by remember(value) { mutableStateOf(!secret) }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text(label, color = C.Muted, fontSize = 12.5.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (shown) value else if (multiline) "•••••••••••• скрыто" else "•".repeat(value.length.coerceIn(8, 16)),
                color = if (onOpen != null && shown) C.Link else C.Text, fontSize = 16.sp,
                fontFamily = if (mono && shown) Mono else FontFamily.Default,
                maxLines = if (multiline && shown) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(top = 2.dp).then(if (onOpen != null) Modifier.clickable { onOpen() } else Modifier),
            )
            if (secret) SmallBtn(if (shown) "Скрыть" else "Показать") { shown = !shown }
            SmallBtn("Копир.") { Clip.copy(ctx, value, App.clipSeconds); App.toast(if (secret) "Скопировано — сотрётся через ${App.clipSeconds} с" else "Скопировано") }
        }
    }
}

@Composable
fun SmallBtn(text: String, color: Color = C.Accent, onClick: () -> Unit) {
    Text(text, color = color, fontSize = 13.sp, fontWeight = FontWeight.Medium,
        modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable { onClick() }.padding(horizontal = 8.dp, vertical = 8.dp))
}

@Composable
fun Logo(size: Int) {
    androidx.compose.foundation.Image(
        painter = androidx.compose.ui.res.painterResource(R.drawable.logo), contentDescription = null,
        modifier = Modifier.size(size.dp),
    )
}

@Composable
fun Halo(size: Int, content: @Composable () -> Unit) {
    Box(
        Modifier.size(size.dp).background(
            androidx.compose.ui.graphics.Brush.radialGradient(listOf(Color(0x46F08A3C), Color(0x00F08A3C))), CircleShape,
        ),
        contentAlignment = Alignment.Center,
    ) { content() }
}

@Composable
fun Chip(text: String, selected: Boolean, onClick: () -> Unit) {
    Text(
        text, color = if (selected) C.Accent else C.Text, fontSize = 13.5.sp,
        modifier = Modifier.clip(CircleShape).background(if (selected) C.AccentSoft else C.Card)
            .border(1.dp, if (selected) C.Accent else Color.Transparent, CircleShape)
            .clickable { onClick() }.padding(horizontal = 14.dp, vertical = 8.dp),
    )
}
