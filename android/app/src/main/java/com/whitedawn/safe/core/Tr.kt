// WhiteDawn Vault — перевод интерфейса RU → EN по словарю (assets/lang/en.txt). Тот же словарь и те же правила,
// что в Windows-версии (Lang.cs): данные и логика не меняются, переводится только показанный текст.
package com.whitedawn.safe.core

object Tr {
    private val map = HashMap<String, String>()
    private val upper = HashMap<String, String>()          // ЗАГОЛОВКИ РАЗДЕЛОВ
    private var frags: List<Pair<String, String>> = emptyList()
    private val cache = HashMap<String, String>()
    private val cacheExact = HashMap<String, String>()
    private val cyr = Regex("[А-Яа-яЁё]")
    private val quoted = Regex("«[^»]*»|\"[^\"]*\"")

    val loaded: Boolean get() = map.isNotEmpty()

    /** Словарь: строки «русский<TAB>английский», \n — перевод строки, # — комментарий. */
    @Synchronized
    fun load(text: String) {
        map.clear(); upper.clear(); cache.clear(); cacheExact.clear()
        for (line in text.lineSequence()) {
            if (line.isEmpty() || line[0] == '#') continue
            val tab = line.indexOf('\t')
            if (tab <= 0) continue
            val ru = unescape(line.substring(0, tab))
            val en = unescape(line.substring(tab + 1))
            if (en.isEmpty()) continue
            map[ru] = en
            upper[ru.uppercase()] = en.uppercase()
        }
        // куски склеенных строк («Удалено » + n + « записей»): длинные первыми; совсем короткие — только целиком
        frags = map.entries.filter { it.key.trim().length >= 2 || (it.key.length >= 2 && it.key[0] == ' ') }.sortedByDescending { it.key.length }.map { it.key to it.value }
    }

    private fun unescape(s: String): String {
        if (s.indexOf('\\') < 0) return s
        val b = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                val d = s[i + 1]
                b.append(when (d) { 'n' -> '\n'; 't' -> '\t'; else -> d })
                i += 2
            } else { b.append(c); i++ }
        }
        return b.toString()
    }

    /** parts = false — только целиком (пароли, ключи, коды не трогаем по кускам). */
    @Synchronized
    fun translate(s: String, parts: Boolean = true): String {
        if (s.isEmpty() || map.isEmpty() || !cyr.containsMatchIn(s)) return s
        val c = if (parts) cache else cacheExact
        c[s]?.let { return it }
        val r = lookup(s, parts)
        if (c.size > 20000) c.clear()
        c[s] = r
        return r
    }

    private fun lookup(s: String, parts: Boolean): String {
        map[s]?.let { return it }
        val t = s.trim()
        if (t.isNotEmpty() && t != s) map[t]?.let { return s.replace(t, it) }
        if (s == s.uppercase()) upper[s]?.let { return it }
        if (!parts) return s
        // строка склеена из кусков: переводим, только если после замены не остаётся русского (кроме «названий» в кавычках) —
        // так пользовательские заметки и названия записей не превращаются в смесь языков
        var f = s
        for ((k, v) in frags) if (f.contains(k)) f = replaceWord(f, k, v)
        return if (f != s && !cyr.containsMatchIn(quoted.replace(f, ""))) f else s
    }

    /** Замена куска только на границе слова: «Пароль» в «Пароль123» не трогается. */
    private fun replaceWord(f: String, key: String, value: String): String {
        val kl = key.first().isLetterOrDigit()
        val kr = key.last().isLetterOrDigit()
        var b: StringBuilder? = null
        var last = 0
        var i = f.indexOf(key)
        while (i >= 0) {
            val e = i + key.length
            val okL = !kl || i == 0 || !f[i - 1].isLetterOrDigit()
            val okR = !kr || e >= f.length || !f[e].isLetterOrDigit()
            if (okL && okR) {
                if (b == null) b = StringBuilder(f.length + 16)
                b.append(f, last, i).append(value)
                last = e
                i = f.indexOf(key, e)
            } else i = f.indexOf(key, i + 1)
        }
        if (b == null) return f
        b.append(f, last, f.length)
        return b.toString()
    }
}
