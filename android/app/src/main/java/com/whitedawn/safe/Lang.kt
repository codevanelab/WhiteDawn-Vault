// WhiteDawn Vault (Android) — язык интерфейса: русский / английский.
// Выбор хранится в настройках приложения (не в сейфе), поэтому язык виден уже на экране входа.
// Text ниже подменяет androidx.compose.material3.Text во всём пакете com.whitedawn.safe: экраны пишут текст по-русски,
// а на экран он выходит на выбранном языке. Названия и содержимое записей не переводятся.
package com.whitedawn.safe

import android.content.Context
import androidx.compose.material3.LocalTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.TextUnit
import com.whitedawn.safe.core.Tr

object Lang {
    private const val PREFS = "whitedawn_ui"
    private var prefs: android.content.SharedPreferences? = null

    /** Английский интерфейс. Состояние Compose: при смене языка экраны перерисовываются сами. */
    var en by mutableStateOf(false)
        private set

    fun init(c: Context) {
        if (prefs != null) return
        prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        try { Tr.load(c.assets.open("lang/en.txt").bufferedReader(Charsets.UTF_8).use { it.readText() }) } catch (e: Exception) { }
        var code = prefs?.getString("language", null)
        if (code != "ru" && code != "en") {
            // по умолчанию — язык телефона: русский для ru/kk/uk/be/uz/ky, иначе английский
            val sys = java.util.Locale.getDefault().language
            code = if (sys in setOf("ru", "kk", "uk", "be", "uz", "ky", "tg", "hy", "az")) "ru" else "en"
        }
        en = code == "en" && Tr.loaded
    }

    fun set(code: String) {
        prefs?.edit()?.putString("language", code)?.apply()
        en = code == "en" && Tr.loaded
    }

    /** Перевод показываемого текста; parts = false — только целиком (пароли, ключи, коды). */
    fun tr(s: String, parts: Boolean = true): String = if (en) Tr.translate(s, parts) else s
}

/** Моноширинным шрифтом показаны пароли, ключи и коды — их переводим только целиком. */
@Composable
fun Text(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontSize: TextUnit = TextUnit.Unspecified,
    fontStyle: FontStyle? = null,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    letterSpacing: TextUnit = TextUnit.Unspecified,
    textDecoration: TextDecoration? = null,
    textAlign: TextAlign? = null,
    lineHeight: TextUnit = TextUnit.Unspecified,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    maxLines: Int = Int.MAX_VALUE,
    minLines: Int = 1,
    onTextLayout: (TextLayoutResult) -> Unit = {},
    style: TextStyle = LocalTextStyle.current
) {
    val mono = fontFamily == FontFamily.Monospace || style.fontFamily == FontFamily.Monospace
    androidx.compose.material3.Text(
        text = Lang.tr(text, !mono),
        modifier = modifier,
        color = color,
        fontSize = fontSize,
        fontStyle = fontStyle,
        fontWeight = fontWeight,
        fontFamily = fontFamily,
        letterSpacing = letterSpacing,
        textDecoration = textDecoration,
        textAlign = textAlign,
        lineHeight = lineHeight,
        overflow = overflow,
        softWrap = softWrap,
        maxLines = maxLines,
        minLines = minLines,
        onTextLayout = onTextLayout,
        style = style
    )
}
