// WhiteDawn Vault (Android) — перенос 2FA из Aegis: файл экспорта aegis-export-*.json, открытый или зашифрованный паролем Aegis.
// Та же логика, что Aegis.cs в Windows-версии: scrypt (RFC 7914) → ключ слота-пароля → AES-256-GCM ключ базы → AES-256-GCM база.
// Без Android-зависимостей (свой разбор JSON): проверяется тестами на компьютере.
package com.whitedawn.safe.core

class AegisException(message: String) : Exception(message)

object Aegis {
    /** Запись 2FA из Aegis. value — готовое значение поля «2FA»; null — не поддерживается (problem — почему). */
    class Item(val issuer: String, val name: String, val note: String, val type: String, val secret: String,
               val algo: String, val digits: Int, val period: Int) {
        var value: String? = null
        var problem: String? = null
    }

    /** Куда встанет: target — существующая или новая запись; skip — почему не переносится (null — переносится). */
    class Planned(val item: Item, var target: Entry?, var isNew: Boolean = false, var skip: String? = null)

    fun looks(file: ByteArray): Boolean = try {
        val r = Json.parse(String(file, Charsets.UTF_8)) as? Map<*, *>
        r != null && r.containsKey("header") && r.containsKey("db")
    } catch (e: Exception) { false }

    fun encrypted(file: ByteArray): Boolean = root(file)["db"] is String

    fun read(file: ByteArray, password: String?): List<Item> {
        val root = root(file)
        val db: Map<*, *>? = if (root["db"] is String) {
            if (password.isNullOrEmpty()) throw AegisException("Экспорт Aegis зашифрован — нужен пароль Aegis.")
            val header = root["header"] as? Map<*, *>
            val slots = header?.get("slots") as? List<*>
            val prm = header?.get("params") as? Map<*, *>
            if (slots == null || prm == null) throw AegisException("Заголовок экспорта Aegis повреждён.")
            var master: ByteArray? = null
            var anyPassword = false
            for (so in slots) {
                val s = so as? Map<*, *> ?: continue
                if (num(s["type"]) != 1) continue                // 1 — пароль; биометрия (2) из файла не открывается
                anyPassword = true
                val kp = s["key_params"] as? Map<*, *> ?: continue
                val n = num(s["n"]); val r = num(s["r"]); val p = num(s["p"])
                if (n < 2 || n > (1 shl 22) || (n and (n - 1)) != 0 || r !in 1..32 || p !in 1..16) continue
                val key = Scrypt.derive(password.toByteArray(Charsets.UTF_8), hex(s["salt"]), n, r, p, 32)
                master = gcmOpen(key, hex(kp["nonce"]), hex(s["key"]), hex(kp["tag"]))
                key.fill(0)
                if (master != null) break
            }
            if (!anyPassword) throw AegisException("Этот экспорт открывается только отпечатком пальца. В Aegis задайте пароль хранилища и экспортируйте снова.")
            val m = master ?: throw AegisException("Неверный пароль Aegis.")
            val plain = gcmOpen(m, hex(prm["nonce"]), java.util.Base64.getDecoder().decode(root["db"] as String), hex(prm["tag"]))
            m.fill(0)
            if (plain == null) throw AegisException("Пароль подошёл, но данные экспорта Aegis повреждены.")
            Json.parse(String(plain, Charsets.UTF_8)) as? Map<*, *>
        } else root["db"] as? Map<*, *>
        val entries = db?.get("entries") as? List<*> ?: throw AegisException("В файле Aegis нет записей.")

        return entries.mapNotNull { eo ->
            val e = eo as? Map<*, *> ?: return@mapNotNull null
            val info = e["info"] as? Map<*, *> ?: emptyMap<Any, Any>()
            val it = Item(
                issuer = (e["issuer"] as? String ?: "").trim(), name = (e["name"] as? String ?: "").trim(), note = (e["note"] as? String ?: "").trim(),
                type = (e["type"] as? String ?: "").lowercase(), secret = (info["secret"] as? String ?: "").trim(),
                algo = (info["algo"] as? String ?: "SHA1").uppercase(),
                digits = if (info.containsKey("digits")) num(info["digits"]) else 6, period = if (info.containsKey("period")) num(info["period"]) else 30)
            if (it.type != "totp") it.problem = when (it.type) {
                "hotp" -> "коды по счётчику (HOTP) не поддерживаются"
                "steam" -> "Steam Guard не поддерживается"
                else -> "тип «${it.type}» не поддерживается"
            } else {
                val label = if (it.issuer.isNotEmpty() && it.name.isNotEmpty()) it.issuer + ":" + it.name else it.issuer + it.name
                it.value = Totp.build(it.secret, it.algo, it.digits, it.period, label)
                if (it.value == null) it.problem = "параметры не поддерживаются (${it.algo}, ${it.digits} цифр, ${it.period} с)"
            }
            it
        }
    }

    /** Ключ уже есть — пропуск; одна подходящая запись без 2FA — в неё; иначе новая «Аккаунт» (как в Windows-версии). */
    fun plan(d: VaultData, items: List<Item>): List<Planned> {
        val taken = HashSet<Entry>()
        return items.map { it ->
            val v = it.value ?: return@map Planned(it, null, skip = it.problem)
            val secret = Totp.parse(v)!!.secret
            val have = d.entries.firstOrNull { e -> Totp.parse(e["totp"])?.secret == secret }
            if (have != null) return@map Planned(it, have, skip = "уже есть в «${have.title}»")
            val free = d.entries.filter { e -> e !in taken && e["totp"].isBlank() && (e.kind == EntryKind.Account || e.kind == EntryKind.Email) && sameService(e, it.issuer) }
            val byName = if (it.name.isEmpty()) free else free.filter { e -> eq(e["login"], it.name) || eq(e["email"], it.name) }
            val target = if (byName.size == 1) byName[0] else if (byName.isEmpty() && free.size == 1 && it.name.isEmpty()) free[0] else null
            if (target != null) { taken.add(target); return@map Planned(it, target) }
            val n = Entry(kindCode = EntryKind.Account.code)
            n.title = it.issuer.ifEmpty { it.name.ifEmpty { "2FA" } }
            if (it.name.isNotEmpty()) { if ('@' in it.name) n["email"] = it.name else n["login"] = it.name }
            if (it.note.isNotEmpty()) n["notes"] = it.note
            Planned(it, n, isNew = true)
        }
    }

    /** Перенести отмеченное. Возвращает, сколько записей изменено/добавлено. */
    fun apply(d: VaultData, chosen: List<Planned>): Int {
        var n = 0
        for (pl in chosen) {
            val t = pl.target ?: continue
            val v = pl.item.value ?: continue
            if (pl.skip != null) continue
            t["totp"] = v
            t.modified = Ticks.now()
            if (pl.isNew) { t.created = Ticks.now(); d.entries.add(t) }
            n++
        }
        return n
    }

    /** Запись Aegis подходит к записи сейфа: тот же сервис и (если в Aegis есть имя) тот же логин или почта. */
    fun matches(e: Entry, it: Item): Boolean = sameService(e, it.issuer) && (it.name.isEmpty() || eq(e["login"], it.name) || eq(e["email"], it.name))

    private fun sameService(e: Entry, issuer: String): Boolean {
        val i = norm(issuer)
        if (i.length < 2) return false
        return listOf(e.title, e["url"], e["service"], if (e.kind == EntryKind.Email) Mail.serviceOf(e) else "").any { s ->
            val v = norm(s); v.length >= 2 && (v.contains(i) || i.contains(v))
        }
    }

    private fun norm(s: String) = s.lowercase().filter { it.isLetterOrDigit() }
    private fun eq(a: String, b: String) = a.isNotBlank() && a.trim().equals(b.trim(), ignoreCase = true)

    private fun root(file: ByteArray): Map<*, *> {
        val r = try { Json.parse(String(file, Charsets.UTF_8)) as? Map<*, *> } catch (e: Exception) { throw AegisException("Это не файл экспорта Aegis (JSON не читается).") }
        if (r == null || !r.containsKey("header") || !r.containsKey("db")) throw AegisException("Это не файл экспорта Aegis.")
        return r
    }

    private fun num(o: Any?): Int = (o as? Double)?.toInt() ?: 0

    private fun hex(o: Any?): ByteArray {
        val s = o as? String ?: throw AegisException("Заголовок экспорта Aegis повреждён.")
        if (s.length % 2 != 0) throw AegisException("Заголовок экспорта Aegis повреждён.")
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    /** AES-256-GCM (тег 128 бит, без доп. данных); null — ключ неверный или данные изменены. */
    fun gcmOpen(key: ByteArray, nonce: ByteArray, ct: ByteArray, tag: ByteArray): ByteArray? = try {
        val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        c.init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
        c.doFinal(ct + tag)
    } catch (e: javax.crypto.AEADBadTagException) { null }

    /** Зашифровать (для тестов): шифротекст и тег. */
    fun gcmSeal(key: ByteArray, nonce: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray> {
        val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        c.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
        val out = c.doFinal(plain)
        return out.copyOfRange(0, out.size - 16) to out.copyOfRange(out.size - 16, out.size)
    }
}

/** Небольшой разбор JSON: объект → Map, массив → List, число → Double, строка, Boolean, null. */
object Json {
    fun parse(s: String): Any? {
        val p = intArrayOf(0)
        val v = value(s, p)
        ws(s, p)
        if (p[0] != s.length) throw IllegalArgumentException("лишнее после JSON")
        return v
    }

    private fun ws(s: String, p: IntArray) { while (p[0] < s.length && s[p[0]].isWhitespace()) p[0]++ }

    private fun value(s: String, p: IntArray): Any? {
        ws(s, p)
        if (p[0] >= s.length) throw IllegalArgumentException("JSON оборван")
        when (s[p[0]]) {
            '{' -> {
                val m = LinkedHashMap<String, Any?>()
                p[0]++; ws(s, p)
                if (p[0] < s.length && s[p[0]] == '}') { p[0]++; return m }
                while (true) {
                    ws(s, p)
                    val k = str(s, p)
                    ws(s, p)
                    if (p[0] >= s.length || s[p[0]] != ':') throw IllegalArgumentException("нет :")
                    p[0]++
                    m[k] = value(s, p)
                    ws(s, p)
                    if (p[0] < s.length && s[p[0]] == ',') { p[0]++; continue }
                    if (p[0] < s.length && s[p[0]] == '}') { p[0]++; return m }
                    throw IllegalArgumentException("нет }")
                }
            }
            '[' -> {
                val l = ArrayList<Any?>()
                p[0]++; ws(s, p)
                if (p[0] < s.length && s[p[0]] == ']') { p[0]++; return l }
                while (true) {
                    l.add(value(s, p))
                    ws(s, p)
                    if (p[0] < s.length && s[p[0]] == ',') { p[0]++; continue }
                    if (p[0] < s.length && s[p[0]] == ']') { p[0]++; return l }
                    throw IllegalArgumentException("нет ]")
                }
            }
            '"' -> return str(s, p)
        }
        if (s.startsWith("true", p[0])) { p[0] += 4; return true }
        if (s.startsWith("false", p[0])) { p[0] += 5; return false }
        if (s.startsWith("null", p[0])) { p[0] += 4; return null }
        val st = p[0]
        while (p[0] < s.length && s[p[0]] in "+-0123456789.eE") p[0]++
        if (st == p[0]) throw IllegalArgumentException("неизвестное значение")
        return s.substring(st, p[0]).toDouble()
    }

    private fun str(s: String, p: IntArray): String {
        if (p[0] >= s.length || s[p[0]] != '"') throw IllegalArgumentException("нет строки")
        p[0]++
        val sb = StringBuilder()
        while (p[0] < s.length) {
            val c = s[p[0]++]
            if (c == '"') return sb.toString()
            if (c.code != 92) { sb.append(c); continue }   // 92 — обратная косая черта
            when (val e = s[p[0]++]) {
                'n' -> sb.append('\n')
                't' -> sb.append('\t')
                'r' -> sb.append('\r')
                'b' -> sb.append('\b')
                'f' -> sb.append(12.toChar())
                'u' -> { sb.append(s.substring(p[0], p[0] + 4).toInt(16).toChar()); p[0] += 4 }
                else -> sb.append(e)
            }
        }
        throw IllegalArgumentException("строка не закрыта")
    }
}

/** scrypt (RFC 7914) — ключ из пароля Aegis. */
object Scrypt {
    fun derive(password: ByteArray, salt: ByteArray, n: Int, r: Int, p: Int, dkLen: Int): ByteArray {
        val b = pbkdf2(password, salt, p * 128 * r)
        val x = IntArray(32 * r)
        val v = IntArray(32 * r * n)
        for (i in 0 until p) {
            val off = i * 128 * r
            for (k in 0 until 32 * r) x[k] = le(b, off + 4 * k)
            for (j in 0 until n) { System.arraycopy(x, 0, v, j * 32 * r, 32 * r); blockMix(x, r) }
            for (j in 0 until n) {
                val idx = x[(2 * r - 1) * 16] and (n - 1)
                for (k in 0 until 32 * r) x[k] = x[k] xor v[idx * 32 * r + k]
                blockMix(x, r)
            }
            for (k in 0 until 32 * r) { val w = x[k]; for (q in 0 until 4) b[off + 4 * k + q] = (w ushr (8 * q)).toByte() }
        }
        v.fill(0)
        return pbkdf2(password, b, dkLen)
    }

    private fun le(b: ByteArray, o: Int) = (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8) or
        ((b[o + 2].toInt() and 0xFF) shl 16) or ((b[o + 3].toInt() and 0xFF) shl 24)

    private fun blockMix(b: IntArray, r: Int) {
        val x = IntArray(16)
        val y = IntArray(32 * r)
        System.arraycopy(b, (2 * r - 1) * 16, x, 0, 16)
        for (i in 0 until 2 * r) {
            for (k in 0 until 16) x[k] = x[k] xor b[i * 16 + k]
            salsa8(x)
            System.arraycopy(x, 0, y, (if (i % 2 == 0) i / 2 else r + i / 2) * 16, 16)
        }
        System.arraycopy(y, 0, b, 0, 32 * r)
    }

    private fun rl(a: Int, c: Int) = (a shl c) or (a ushr (32 - c))

    private fun salsa8(b: IntArray) {
        val x = b.copyOf()
        var i = 0
        while (i < 8) {
            x[4] = x[4] xor rl(x[0] + x[12], 7); x[8] = x[8] xor rl(x[4] + x[0], 9); x[12] = x[12] xor rl(x[8] + x[4], 13); x[0] = x[0] xor rl(x[12] + x[8], 18)
            x[9] = x[9] xor rl(x[5] + x[1], 7); x[13] = x[13] xor rl(x[9] + x[5], 9); x[1] = x[1] xor rl(x[13] + x[9], 13); x[5] = x[5] xor rl(x[1] + x[13], 18)
            x[14] = x[14] xor rl(x[10] + x[6], 7); x[2] = x[2] xor rl(x[14] + x[10], 9); x[6] = x[6] xor rl(x[2] + x[14], 13); x[10] = x[10] xor rl(x[6] + x[2], 18)
            x[3] = x[3] xor rl(x[15] + x[11], 7); x[7] = x[7] xor rl(x[3] + x[15], 9); x[11] = x[11] xor rl(x[7] + x[3], 13); x[15] = x[15] xor rl(x[11] + x[7], 18)
            x[1] = x[1] xor rl(x[0] + x[3], 7); x[2] = x[2] xor rl(x[1] + x[0], 9); x[3] = x[3] xor rl(x[2] + x[1], 13); x[0] = x[0] xor rl(x[3] + x[2], 18)
            x[6] = x[6] xor rl(x[5] + x[4], 7); x[7] = x[7] xor rl(x[6] + x[5], 9); x[4] = x[4] xor rl(x[7] + x[6], 13); x[5] = x[5] xor rl(x[4] + x[7], 18)
            x[11] = x[11] xor rl(x[10] + x[9], 7); x[8] = x[8] xor rl(x[11] + x[10], 9); x[9] = x[9] xor rl(x[8] + x[11], 13); x[10] = x[10] xor rl(x[9] + x[8], 18)
            x[12] = x[12] xor rl(x[15] + x[14], 7); x[13] = x[13] xor rl(x[12] + x[15], 9); x[14] = x[14] xor rl(x[13] + x[12], 13); x[15] = x[15] xor rl(x[14] + x[13], 18)
            i += 2
        }
        for (k in 0 until 16) b[k] += x[k]
    }

    /** PBKDF2-HMAC-SHA256 с одной итерацией (так в scrypt). */
    private fun pbkdf2(password: ByteArray, salt: ByteArray, dkLen: Int): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        // SecretKeySpec не берёт пустой ключ; для HMAC ключ дополняется нулями до блока, поэтому один нулевой байт — то же самое
        mac.init(javax.crypto.spec.SecretKeySpec(if (password.isEmpty()) ByteArray(1) else password, "HmacSHA256"))
        val out = ByteArray(dkLen)
        var pos = 0; var i = 1
        while (pos < dkLen) {
            mac.update(salt)
            mac.update(byteArrayOf((i ushr 24).toByte(), (i ushr 16).toByte(), (i ushr 8).toByte(), i.toByte()))
            val t = mac.doFinal()
            val n = minOf(t.size, dkLen - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n; i++
        }
        return out
    }
}
