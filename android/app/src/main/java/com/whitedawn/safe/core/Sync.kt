// WhiteDawn Vault (Android) — журнал изменений, объединение сейфов, 2FA, генератор. Повторяет Sync.cs и Core.cs.
package com.whitedawn.safe.core

import java.net.URLDecoder

object Journal {
    const val MAX = 3000

    /** id → [отпечаток содержимого, название]. */
    fun snapshot(d: VaultData): Map<String, Array<String>> = d.entries.associate { it.id to arrayOf(Serializer.hash(it), it.title) }

    /** Записи на момент снимка: удалённая запись по ним уходит в корзину целиком. */
    fun refs(d: VaultData): Map<String, Entry> = d.entries.associateBy { it.id }

    /** Сравнивает данные со снимком последнего сохранения и пишет в журнал, что изменилось на этом устройстве. Удалённое — в корзину. */
    fun track(before: Map<String, Array<String>>, d: VaultData, device: String, refs: Map<String, Entry>? = null): Int {
        val now = Ticks.now()
        var n = 0
        val ids = HashSet<String>()
        for (e in d.entries) {
            ids.add(e.id)
            val old = before[e.id]
            if (old == null) {
                d.deleted.remove(e.id)
                d.trash.removeAll { it.entry.id == e.id }   // восстановлена из корзины
                add(d, now, device, ChangeAction.Added, e.id, e.title); n++
            } else if (old[0] != Serializer.hash(e)) {
                if (e.modified < now - 5 * 10_000_000L) e.modified = now
                add(d, now, device, ChangeAction.Changed, e.id, e.title); n++
            }
        }
        for ((id, v) in before) {
            if (id in ids) continue
            d.deleted[id] = now
            refs?.get(id)?.let { TrashBin.put(d, it, now) }
            add(d, now, device, ChangeAction.Deleted, id, v[1]); n++
        }
        trim(d)
        return n
    }

    fun add(d: VaultData, whenTicks: Long, device: String, a: ChangeAction, id: String, title: String) {
        d.journal.add(Change(whenTicks, device, a.code, id, title))
    }

    fun trim(d: VaultData) {
        if (d.journal.size > MAX) d.journal = d.journal.subList(d.journal.size - MAX, d.journal.size).toMutableList()
        val old = Ticks.now() - 730 * Ticks.DAY
        d.deleted.entries.removeAll { it.value < old }
        TrashBin.trim(d)
    }
}

/** Корзина: удалённое вручную и при синхронизации хранится 30 дней, его можно вернуть. Как TrashBin в Sync.cs. */
object TrashBin {
    const val DAYS = 30

    fun put(d: VaultData, e: Entry, whenTicks: Long) {
        d.trash.removeAll { it.entry.id == e.id }
        d.trash.add(Trashed(e, whenTicks))
    }

    fun trim(d: VaultData) {
        val old = Ticks.now() - DAYS * Ticks.DAY
        d.trash.removeAll { it.whenTicks < old }
    }

    /** Вернуть запись: время правки — сейчас, так при синхронизации она победит удаление. */
    fun restore(d: VaultData, t: Trashed): Entry {
        val e = t.entry.clone()
        e.modified = Ticks.now()
        d.trash.remove(t)
        d.deleted.remove(e.id)
        if (d.entries.none { it.id == e.id }) d.entries.add(e)
        return e
    }
}

/** Часы устройств не сходятся: в сейфах есть правки «из будущего». */
class ClockSkew(val minutes: Long) : Exception("Часы не сходятся") {
    val text: String
        get() {
            val ago = if (minutes >= 60) "${minutes / 60} ч ${minutes % 60} мин" else "$minutes мин"
            return "В сейфах есть правки на $ago позже, чем сейчас показывают часы этого телефона.\n\n" +
                "Похоже, здесь или на том устройстве, где правили, неверные дата и время. Тогда синхронизация может принять старую правку " +
                "за новую. Проверьте дату и время (лучше — «автоматически»).\n\nВсё удалённое в любом случае попадёт в корзину на ${TrashBin.DAYS} дней."
        }
}

class SyncReport {
    var addedHere = 0; var changedHere = 0; var deletedHere = 0
    var addedThere = 0; var changedThere = 0; var deletedThere = 0
    val nothingToDo: Boolean get() = addedHere + changedHere + deletedHere + addedThere + changedThere + deletedThere == 0

    companion object {
        fun line(added: Int, changed: Int, deleted: Int): String {
            val p = mutableListOf<String>()
            if (added > 0) p.add("новых $added")
            if (changed > 0) p.add("обновлено $changed")
            if (deleted > 0) p.add("удалено $deleted")
            return if (p.isEmpty()) "без изменений" else p.joinToString(", ")
        }
    }
}

object Sync {
    /** Объединяет два сейфа в обе стороны: после вызова у here и there одинаковые записи, метки удаления и журнал. */
    fun merge(here: VaultData, there: VaultData, otherName: String, device: String): SyncReport {
        val r = SyncReport()
        // время в сейфе — местное; у того файла пояс может быть другим (ПК дома, телефон в поездке)
        val delta = Zone.delta(here, there)
        if (delta != 0L) Zone.shift(there, delta)
        val dead = LinkedHashMap(here.deleted)
        for ((id, t) in there.deleted) { val cur = dead[id]; if (cur == null || t > cur) dead[id] = t }
        val a = LinkedHashMap<String, Entry>(); for (e in here.entries) a.putIfAbsent(e.id, e)
        val b = LinkedHashMap<String, Entry>(); for (e in there.entries) b.putIfAbsent(e.id, e)
        val order = (here.entries.map { it.id } + there.entries.map { it.id }).distinct()

        val result = mutableListOf<Entry>()
        val removed = LinkedHashMap<String, Entry>()   // удалены при объединении — в корзину
        for (id in order) {
            val x = a[id]; val y = b[id]
            val same = x != null && y != null && Serializer.hash(x) == Serializer.hash(y)
            var win: Entry? = when {
                x == null -> y
                y == null -> x
                same || x.modified >= y.modified -> x
                else -> y
            }
            if (x != null && y != null && !same) {
                val loser = if (win === x) y else x
                win = win!!.clone()
                Passwords.rememberOld(loser, win)
            }
            val del = dead[id]
            if (del != null) {
                if (del >= win!!.modified) { removed[id] = win; win = null } else dead.remove(id)
            }
            if (win != null) result.add(win)
            if (x == null && win != null) r.addedHere++
            if (x != null && win == null) r.deletedHere++
            if (x != null && win != null && Serializer.hash(x) != Serializer.hash(win)) r.changedHere++
            if (y == null && win != null) r.addedThere++
            if (y != null && win == null) r.deletedThere++
            if (y != null && win != null && Serializer.hash(y) != Serializer.hash(win)) r.changedThere++
        }

        val journal = LinkedHashMap<String, Change>()
        for (c in here.journal + there.journal) journal[c.key] = c
        val merged = journal.values.sortedBy { it.whenTicks }.toMutableList()
        merged.add(Change(Ticks.now(), device, ChangeAction.Synced.code, "", otherName))

        // корзина: обе корзины + удалённое сейчас; то, что живо, из корзины убирается
        val trash = LinkedHashMap<String, Trashed>()
        for (t in here.trash + there.trash) { val c = trash[t.entry.id]; if (c == null || t.whenTicks > c.whenTicks) trash[t.entry.id] = t }
        for ((id, e) in removed) if (id !in trash) trash[id] = Trashed(e, dead[id]!!)
        for (e in result) trash.remove(e.id)
        val bin = trash.values.sortedBy { it.whenTicks }

        here.entries = result
        there.entries = result.map { it.clone() }.toMutableList()
        for (d in listOf(here, there)) {
            d.deleted = LinkedHashMap(dead)
            d.journal = if (d === here) merged.toMutableList() else merged.map { it.copy() }.toMutableList()
            d.trash = if (d === here) bin.toMutableList() else bin.map { it.copy() }.toMutableList()
            Journal.trim(d)
        }
        if (delta != 0L) Zone.shift(there, -delta)   // тому файлу — время в его поясе
        return r
    }
}

/** Часовые пояса: каждое устройство пишет в свой сейф сдвиг от UTC (settings["utcOffset"], минуты) — как Zone в Sync.cs. */
object Zone {
    val nowMinutes: Int get() = java.time.ZoneId.systemDefault().rules.getOffset(java.time.Instant.now()).totalSeconds / 60

    fun stamp(d: VaultData) { d.settings["utcOffset"] = nowMinutes.toString() }

    /** При открытии: время сейфа — в пояс этого устройства. Правило: время в сейфе всегда в поясе из utcOffset. */
    fun toLocal(d: VaultData) {
        val was = of(d)
        if (was != null && was != nowMinutes) shift(d, (nowMinutes - was) * Ticks.MINUTE)
        stamp(d)
    }

    fun of(d: VaultData): Int? = d.settings["utcOffset"]?.toIntOrNull()

    /** На сколько тиков сдвинуть время того сейфа, чтобы оно стало временем этого. Пояс неизвестен (старый файл) — 0. */
    fun delta(here: VaultData, there: VaultData): Long {
        val t = of(there) ?: return 0
        return ((of(here) ?: nowMinutes) - t) * Ticks.MINUTE
    }

    fun shift(d: VaultData, ticks: Long) {
        for (e in d.entries) { e.created += ticks; e.modified += ticks }
        for (k in d.deleted.keys.toList()) d.deleted[k] = d.deleted[k]!! + ticks
        for (c in d.journal) c.whenTicks += ticks
        for (t in d.trash) { t.whenTicks += ticks; t.entry.created += ticks; t.entry.modified += ticks }
    }

    /** Самое позднее время в сейфе (правки, журнал, удаления) — для проверки часов. */
    fun latest(d: VaultData): Long =
        maxOf(d.entries.maxOfOrNull { it.modified } ?: Long.MIN_VALUE, d.journal.maxOfOrNull { it.whenTicks } ?: Long.MIN_VALUE,
            d.deleted.values.maxOrNull() ?: Long.MIN_VALUE)

    /** Насколько правки в сейфах опережают часы этого устройства (минуты, с учётом поясов). Больше 10 — часы где-то неверные. */
    fun skewMinutes(here: VaultData, there: VaultData): Long {
        val a = latest(here)
        var b = latest(there)
        if (b != Long.MIN_VALUE) b += delta(here, there)
        val ahead = maxOf(a, b) - Ticks.now()
        return if (ahead > 0) ahead / Ticks.MINUTE else 0
    }

    const val TOLERANCE_MINUTES = 10L
}

object Passwords {
    /** Старые значения паролей и ключей — в поле «oldpasswords» (последние 10). */
    fun rememberOld(old: Entry?, now: Entry?) {
        if (old == null || now == null) return
        val lines = now["oldpasswords"].split('\n').filter { it.isNotEmpty() }.toMutableList()
        for (k in listOf("password", "keypass", "token", "license")) {
            if (old[k].isEmpty() || old[k] == now[k]) continue
            val row = "\t" + old[k].replace("\n", " ").replace("\t", " ")
            if (lines.any { it.endsWith(row) }) continue
            val label = (Kinds.fields(old) + Kinds.fields(now)).firstOrNull { it.key == k }?.label ?: k
            val stamp = Ticks.toLocal(Ticks.now())
            lines.add(0, "%02d.%02d.%04d %02d:%02d".format(stamp.dayOfMonth, stamp.monthValue, stamp.year, stamp.hour, stamp.minute) + "\t" + label + row)
        }
        now["oldpasswords"] = lines.take(10).joinToString("\n")
    }

    const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    const val DIGITS = "23456789"
    const val SYMBOLS = "!@#\$%^&*()-_=+[]{};:,.?"

    /** Генератор без похожих символов (I, l, 1, O, 0): по одному из каждой группы, остальное — случайно. */
    fun generate(length: Int = 20): String {
        val groups = listOf(UPPER, LOWER, DIGITS, SYMBOLS)
        val all = groups.joinToString("")
        val chars = CharArray(maxOf(length, groups.size)) { i -> if (i < groups.size) groups[i][Crypto.randomInt(groups[i].length)] else all[Crypto.randomInt(all.length)] }
        for (i in chars.size - 1 downTo 1) { val j = Crypto.randomInt(i + 1); val t = chars[i]; chars[i] = chars[j]; chars[j] = t }
        return String(chars)
    }
}

/** Одноразовые коды 2FA (TOTP, RFC 6238). */
object Totp {
    val ALGORITHMS = listOf("SHA1", "SHA256", "SHA512")

    /** secret — ключ Base32 без пробелов; label — имя из ссылки otpauth (сервис:аккаунт), issuer — сервис. */
    class Params(val key: ByteArray, val digits: Int = 6, val period: Int = 30, val algorithm: String = "SHA1",
                 val secret: String = "", val label: String = "", val issuer: String = "")

    /**
     * Ключ 2FA в тексте файла (как в Windows-версии): ссылка otpauth://totp/…, ключ после «secret», «ключ», «key»,
     * ключ группами по 4 или длинная строка из A–Z и 2–7. Каждый кандидат проверяется parse; null — не найден.
     */
    fun findInText(source: String): String? {
        val text = source.replace("\\/", "/")   // JSON пишет / как \/
        for (m in Regex("otpauth://totp/[^\\s\"'<>]+", RegexOption.IGNORE_CASE).findAll(text)) {
            val u = m.value.replace("&amp;", "&")
            if (parse(u) != null) return u
        }
        val patterns = listOf(
            Regex("(?:secret|ключ|key|seed)[^A-Za-z0-9\\r\\n]{1,6}([A-Za-z2-7]{4}(?:[ -][A-Za-z2-7]{4}){3,}|[A-Za-z2-7]{16,}=*)", RegexOption.IGNORE_CASE),
            Regex("(?<![A-Za-z0-9])([A-Za-z2-7]{4}(?: [A-Za-z2-7]{4}){3,})(?![A-Za-z0-9])"),
            Regex("(?<![A-Za-z0-9])([A-Z2-7]{16,}=*)(?![A-Za-z0-9])"),
        )
        for (r in patterns) for (m in r.findAll(text)) {
            val k = m.groupValues[1].replace(" ", "").replace("-", "").uppercase()
            val p = parse(k)
            if (p != null && p.key.size >= 10) return k
        }
        return null
    }

    /**
     * Резервные коды 2FA из файла (Google «1234 5678», GitHub «a1b2c-3d4e5», просто цифры): строки, где один код, можно с номером «1.».
     * Нужно не меньше 4 таких строк и цифры в каждом коде. Коды — по одному в строке; null — не найдены.
     */
    fun findBackupCodes(text: String): String? {
        // 1) построчно: «код» или «3. код»; номер возвращает порядок, если колонки прочитаны вперемешку (как в Windows-версии)
        val r = Regex("^\\s*(?:(\\S{1,3})\\s?[.)]\\s*)?([A-Za-z0-9]{4,6}[- ][A-Za-z0-9]{4,6}|[A-Za-z0-9]{6,12})\\s*$")
        var lines = mutableListOf<Pair<Int, String>>()
        for (line in text.replace("\r", "").split('\n')) {
            val m = r.find(line) ?: continue
            val c = m.groupValues[2]
            if (c.none { it.isDigit() } || lines.any { it.second == c }) continue
            val num = m.groupValues[1].replace('з', '3').replace('З', '3').replace('О', '0').replace('о', '0').replace('O', '0').replace('б', '6')
            lines.add((num.toIntOrNull() ?: -1) to c)
        }
        if (lines.isNotEmpty() && lines.all { it.first > 0 } && lines.map { it.first }.distinct().size == lines.size)
            lines = lines.sortedBy { it.first }.toMutableList()
        val byLine = lines.map { it.second }
        // 2) по всему тексту: коды в несколько колонок одной строкой
        val spread = Regex("(?<![A-Za-z0-9])(\\d{4}[ -]\\d{4}|[a-z0-9]{5}-[a-z0-9]{5}|\\d{8})(?![A-Za-z0-9])").findAll(text)
            .map { it.value }.filter { v -> v.any { it.isDigit() } }.distinct().toList()
        val codes = if (spread.size > byLine.size) spread else byLine
        return if (codes.size >= 4) codes.joinToString("\n") else null
    }

    /** Ключ Base32 или ссылка otpauth://totp/… → параметры; null — не ключ (или HOTP, неизвестный алгоритм). */
    fun parse(s: String?): Params? {
        if (s.isNullOrBlank()) return null
        val t = s.trim()
        var secret: String? = t
        var digits = 6; var period = 30; var alg = "SHA1"; var label = ""; var issuer = ""
        if (t.startsWith("otpauth://", ignoreCase = true)) {
            // otpauth://hotp/ — коды по счётчику, не по времени: такие не поддерживаем, чтобы не показывать неверные коды
            if (!t.startsWith("otpauth://totp/", ignoreCase = true)) return null
            val q = t.indexOf('?')
            if (q < 0) return null
            label = try { decode(t.substring(15, q)) } catch (e: Exception) { "" }
            secret = null
            for (part in t.substring(q + 1).split('&')) {
                val eq = part.indexOf('=')
                if (eq < 0) continue
                val k = part.substring(0, eq).lowercase()
                val v = try { decode(part.substring(eq + 1)) } catch (e: Exception) { return null }
                when (k) {
                    "secret" -> secret = v
                    "issuer" -> issuer = v
                    "digits" -> digits = v.toIntOrNull()?.takeIf { it in 6..8 } ?: return null
                    "period" -> period = v.toIntOrNull()?.takeIf { it in 10..300 } ?: return null
                    "algorithm" -> { alg = v.uppercase().replace("-", ""); if (alg !in ALGORITHMS) return null }
                }
            }
            if (secret == null) return null
        }
        val key = base32(secret!!) ?: return null
        return if (key.size < 5) null else Params(key, digits, period, alg, clean(secret!!), label, issuer)
    }

    /** Как Uri.UnescapeDataString в Windows-версии: «+» остаётся плюсом. */
    private fun decode(s: String) = URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")

    private fun clean(secret: String) = secret.uppercase().replace(" ", "").replace("-", "").trimEnd('=')

    /**
     * Значение поля «2FA» из параметров, введённых вручную: при обычных настройках (SHA1, 6 цифр, 30 с) — просто ключ,
     * иначе — ссылка otpauth://totp/, как в QR-коде. null — ключ или параметры неверны. Повторяет Totp.Build из Core.cs.
     */
    fun build(secret: String, algorithm: String, digits: Int, period: Int, label: String): String? {
        val sec = clean(secret)
        val alg = algorithm.uppercase().replace("-", "")
        if (alg !in ALGORITHMS || digits !in 6..8 || period !in 10..300) return null
        val key = base32(sec) ?: return null
        if (key.size < 5) return null
        if (alg == "SHA1" && digits == 6 && period == 30) return sec
        val name = escape(label.trim().ifEmpty { "2FA" }).replace("%3A", ":")
        return "otpauth://totp/$name?secret=$sec&algorithm=$alg&digits=$digits&period=$period"
    }

    /** Как Uri.EscapeDataString (RFC 3986): всё, кроме A-Z a-z 0-9 - . _ ~, — в %XX по байтам UTF-8. */
    private fun escape(s: String): String {
        val sb = StringBuilder()
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xFF
            val plain = c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code || c in '0'.code..'9'.code || c == '-'.code || c == '.'.code || c == '_'.code || c == '~'.code
            if (plain) sb.append(c.toChar()) else sb.append('%').append("%02X".format(c))
        }
        return sb.toString()
    }

    fun base32(s: String): ByteArray? {
        val abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0; var bits = 0
        for (ch in s.uppercase()) {
            if (ch == ' ' || ch == '-' || ch == '=') continue
            val v = abc.indexOf(ch)
            if (v < 0) return null
            buffer = (buffer shl 5) or v; bits += 5
            if (bits >= 8) { out.write(buffer ushr (bits - 8) and 0xFF); bits -= 8 }
        }
        return out.toByteArray()
    }

    fun code(p: Params, unixSeconds: Long): String {
        val counter = unixSeconds / p.period
        val msg = ByteArray(8) { i -> (counter ushr (8 * (7 - i))).toByte() }
        val alg = when (p.algorithm) { "SHA256" -> "HmacSHA256"; "SHA512" -> "HmacSHA512"; else -> "HmacSHA1" }
        val hash = Crypto.hmac(p.key, msg, alg)
        val o = hash[hash.size - 1].toInt() and 0x0F
        val bin = ((hash[o].toInt() and 0x7F) shl 24) or ((hash[o + 1].toInt() and 0xFF) shl 16) or
            ((hash[o + 2].toInt() and 0xFF) shl 8) or (hash[o + 3].toInt() and 0xFF)
        var mod = 1; repeat(p.digits) { mod *= 10 }
        return (bin % mod).toString().padStart(p.digits, '0')
    }

    fun secondsLeft(p: Params, unixSeconds: Long): Int = (p.period - unixSeconds % p.period).toInt()

    fun pretty(code: String) = when (code.length) {
        6 -> code.substring(0, 3) + " " + code.substring(3)
        8 -> code.substring(0, 4) + " " + code.substring(4)
        else -> code
    }
}
