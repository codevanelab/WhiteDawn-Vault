// WhiteDawn Vault (Android) — шифрование и формат сейфа. Побайтно совпадает с Core.cs / Store.cs Windows-версии:
// PBKDF2-HMAC-SHA256 (600 000), AES-256-CBC, HMAC-SHA256; сейф дописан в конец WhiteDawnSafe.exe.
package com.whitedawn.safe.core

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object Crypto {
    private val rnd = SecureRandom()

    fun random(n: Int): ByteArray = ByteArray(n).also { rnd.nextBytes(it) }
    fun randomInt(max: Int): Int = rnd.nextInt(max)

    fun same(a: ByteArray?, b: ByteArray?): Boolean = a != null && b != null && MessageDigest.isEqual(a, b)

    fun hmac(key: ByteArray, data: ByteArray, alg: String = "HmacSHA256"): ByteArray =
        Mac.getInstance(alg).run { init(SecretKeySpec(key, alg)); doFinal(data) }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun aes(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/CBC/PKCS5Padding").run { init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv)); doFinal(data) }

    /** PBKDF2-HMAC-SHA256 по байтам пароля в UTF-8 — так же, как Rfc2898DeriveBytes в .NET. */
    fun pbkdf2(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        if (password.isEmpty()) throw WrongPassword()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val out = ByteArray(length)
        var block = 1
        var pos = 0
        while (pos < length) {
            mac.update(salt)
            mac.update(byteArrayOf((block ushr 24).toByte(), (block ushr 16).toByte(), (block ushr 8).toByte(), block.toByte()))
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 1 until iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val n = minOf(t.size, length - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n
            block++
        }
        return out
    }

    fun wipe(b: ByteArray?) { b?.fill(0) }
}

/** Ключи сейфа из мастер-пароля: 32 байта шифрования + 32 байта HMAC. */
class VaultKeys(val salt: ByteArray, val iterations: Int, val enc: ByteArray, val mac: ByteArray) {
    fun verifier(): ByteArray = Crypto.hmac(mac, "WhiteDawn-verify".toByteArray(Charsets.US_ASCII))
    fun wipe() { enc.fill(0); mac.fill(0) }

    companion object {
        const val DEFAULT_ITERATIONS = 600000

        fun derive(password: String, salt: ByteArray, iterations: Int): VaultKeys {
            val pwd = password.toByteArray(Charsets.UTF_8)
            try {
                val all = Crypto.pbkdf2(pwd, salt, iterations, 64)
                val k = VaultKeys(salt, iterations, all.copyOfRange(0, 32), all.copyOfRange(32, 64))
                all.fill(0)
                return k
            } finally { pwd.fill(0) }
        }
    }
}

/** Сериализация данных сейфа — Serializer из Core.cs. */
object Serializer {
    private const val PAYLOAD_VERSION = 2

    fun write(d: VaultData): ByteArray { val w = BinWriter(); write(d, w); return w.toBytes() }

    /** Размер сериализованных данных — без хранения (для длины шифротекста в заголовке). */
    fun size(d: VaultData): Long { val c = CountingOutputStream(); write(d, BinWriter(c)); return c.count }

    fun write(d: VaultData, w: BinWriter) {
        w.int(PAYLOAD_VERSION); w.int(d.autoLockMinutes); w.int(d.clipboardSeconds)
        w.int(d.entries.size)
        for (e in d.entries) writeEntry(w, e, true)
        w.int(d.settings.size)
        for ((k, v) in d.settings) { w.string(k); w.string(v) }
        w.int(d.journal.size)
        for (c in d.journal) { w.long(c.whenTicks); w.string(c.device); w.byte(c.actionCode); w.string(c.entryId); w.string(c.title) }
        w.int(d.deleted.size)
        for ((k, v) in d.deleted) { w.string(k); w.long(v) }
        w.int(d.trash.size)
        for (t in d.trash) { writeEntry(w, t.entry, true); w.long(t.whenTicks) }
    }

    private fun writeEntry(w: BinWriter, e: Entry, withModified: Boolean, fileDigests: Boolean = false) {
        w.string(e.id); w.int(e.kindCode); w.long(e.created); w.long(if (withModified) e.modified else 0L); w.bool(e.favorite)
        w.int(e.f.size)
        for (k in e.f.keys.sorted()) { w.string(k); w.string(e.f[k]!!) }   // как OrderBy(StringComparer.Ordinal)
        w.int(e.custom.size)
        for (c in e.custom) { w.string(c.name); w.string(c.value); w.bool(c.secret) }
        w.int(e.files.size)
        for (f in e.files) { w.string(f.name); w.int(f.data.size); w.bytes(if (fileDigests) fileDigest(f.data) else f.data) }
        w.int(e.history.size)
        for (h in e.history) w.string(h)
    }

    /** SHA-256 файла считается один раз: байты вложений не меняются на месте, а ключ — сам массив (по ссылке). */
    private val fileHashes = java.util.Collections.synchronizedMap(java.util.WeakHashMap<ByteArray, ByteArray>())
    private fun fileDigest(b: ByteArray): ByteArray = fileHashes[b] ?: Crypto.sha256(b).also { fileHashes[b] = it }

    /**
     * Отпечаток содержимого записи без даты изменения (сравнивается только внутри этой программы: журнал, объединение).
     * Вложения входят своими SHA-256 — без сборки записи в памяти: медиа-запись может весить сотни МБ.
     */
    fun hash(e: Entry): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        writeEntry(BinWriter(java.security.DigestOutputStream(CountingOutputStream(), md)), e, false, fileDigests = true)
        return Base64.getEncoder().encodeToString(md.digest())
    }

    fun read(b: ByteArray): VaultData = read(BinReader(b))

    fun read(r: BinReader): VaultData {
        if (r.int() != PAYLOAD_VERSION) throw CorruptVault("Неизвестная версия данных сейфа.")
        val d = VaultData()
        d.autoLockMinutes = r.int(); d.clipboardSeconds = r.int()
        val n = r.int()
        repeat(n) { d.entries.add(readEntry(r)) }
        if (!r.atEnd) repeat(r.int()) { val k = r.string(); d.settings[k] = r.string() }
        if (!r.atEnd) {
            repeat(r.int()) { d.journal.add(Change(r.long(), r.string(), r.byte(), r.string(), r.string())) }
            repeat(r.int()) { val id = r.string(); d.deleted[id] = r.long() }
        }
        if (!r.atEnd) repeat(r.int()) { val e = readEntry(r); d.trash.add(Trashed(e, r.long())) }
        return d
    }

    private fun readEntry(r: BinReader): Entry {
        val e = Entry(id = r.string(), kindCode = r.int(), created = r.long(), modified = r.long(), favorite = r.bool())
        repeat(r.int()) { val k = r.string(); e.f[k] = r.string() }
        repeat(r.int()) { e.custom.add(CustomField(r.string(), r.string(), r.bool())) }
        repeat(r.int()) { val name = r.string(); e.files.add(Attachment(name, r.bytes(r.int()))) }
        repeat(r.int()) { e.history.add(r.string()) }
        return e
    }
}

class Decoded(val data: VaultData, val keys: VaultKeys, val programHash: ByteArray, val reusedKeys: Boolean)

/** "WDVLT2" | версия | итерации | соль | проверка пароля | отпечаток программы | IV | длина | AES | HMAC всего блока */
object VaultCodec {
    private val MAGIC = "WDVLT2".toByteArray(Charsets.US_ASCII)
    private const val VERSION = 2
    const val HEADER = 6 + 1 + 4 + 32 + 32 + 32 + 16 + 4

    fun looksValid(b: ByteArray?): Boolean = b != null && b.size > HEADER + 32 && b.copyOfRange(0, 6).contentEquals(MAGIC)

    private fun int32(b: ByteArray, p: Int) = (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8) or
        ((b[p + 2].toInt() and 0xFF) shl 16) or ((b[p + 3].toInt() and 0xFF) shl 24)

    /** Тот же ключ, что у открытого сейфа (его копия) — пароль не нужен. */
    fun sameKeys(b: ByteArray, known: VaultKeys?): Boolean =
        known != null && looksValid(b) && int32(b, 7) == known.iterations && b.copyOfRange(11, 43).contentEquals(known.salt)

    /** Длина блока данных WDVLT2 с HMAC. Дальше в payload может лежать блок метки. */
    fun blockLen(b: ByteArray): Int {
        if (!looksValid(b)) return 0
        val ctLen = int32(b, 6 + 1 + 4 + 32 + 32 + 32 + 16)
        return (6 + 1 + 4 + 32 + 32 + 32 + 16 + 4) + ctLen + 32
    }

    fun encode(d: VaultData, k: VaultKeys, programHash: ByteArray): ByteArray {
        val o = java.io.ByteArrayOutputStream()
        encodeTo(o, d, k, programHash)
        return o.toByteArray()
    }

    /**
     * Блок данных потоком: заголовок → AES-шифр поверх сериализации → HMAC всего. Побайтно как encode(),
     * но открытые данные и шифротекст целиком в памяти не лежат. Длина шифротекста считается заранее (PKCS7: +1..16 байт).
     */
    fun encodeTo(out: java.io.OutputStream, d: VaultData, k: VaultKeys, programHash: ByteArray) {
        val plainLen = Serializer.size(d)
        val ctLen = (plainLen / 16 + 1) * 16
        if (ctLen > Int.MAX_VALUE) throw CorruptVault("Сейф слишком большой.")
        val iv = Crypto.random(16)
        val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply { init(javax.crypto.spec.SecretKeySpec(k.mac, "HmacSHA256")) }
        val hw = BinWriter()
        hw.bytes(MAGIC); hw.byte(VERSION); hw.int(k.iterations); hw.bytes(k.salt); hw.bytes(k.verifier())
        hw.bytes(programHash); hw.bytes(iv); hw.int(ctLen.toInt())
        val head = hw.toBytes()
        mac.update(head); out.write(head)
        // шифротекст идёт и в файл, и в HMAC; закрытие шифра дописывает выравнивание, но сам файл не закрывает
        val counted = CountingOutputStream(object : java.io.OutputStream() {
            override fun write(b: Int) { mac.update(b.toByte()); out.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) { mac.update(b, off, len); out.write(b, off, len) }
        })
        val cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
            init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(k.enc, "AES"), javax.crypto.spec.IvParameterSpec(iv))
        }
        val cos = javax.crypto.CipherOutputStream(counted, cipher)
        val buf = java.io.BufferedOutputStream(cos, 1 shl 16)
        Serializer.write(d, BinWriter(buf))
        buf.flush(); cos.close()
        if (counted.count != ctLen) throw IllegalStateException("Длина шифротекста не совпала: ${counted.count} ≠ $ctLen")
        out.write(mac.doFinal())
    }

    fun decode(b: ByteArray, password: String?, known: VaultKeys? = null): Decoded =
        decode(Payload(Source.of(b), 0, b.size.toLong(), false), password, known)

    /**
     * Чтение потоком: заголовок, проверка пароля, HMAC по файлу кусками, затем расшифровка прямо в разбор записей.
     * В памяти — только сами записи (без копий файла и открытого текста).
     */
    fun decode(p: Payload, password: String?, known: VaultKeys? = null): Decoded {
        val b = p.head()
        if (!looksValid(b)) throw CorruptVault("Данные сейфа не найдены или повреждены.")
        if (b[6].toInt() != VERSION) throw CorruptVault("Сейф создан другой версией программы.")
        var pos = 7
        val iterations = int32(b, pos); pos += 4
        if (iterations < 100000 || iterations > 10000000) throw CorruptVault("Заголовок сейфа повреждён.")
        val salt = b.copyOfRange(pos, pos + 32); pos += 32
        val verifier = b.copyOfRange(pos, pos + 32); pos += 32
        val programHash = b.copyOfRange(pos, pos + 32); pos += 32
        val iv = b.copyOfRange(pos, pos + 16); pos += 16
        val ctLen = int32(b, pos); pos += 4
        if (ctLen < 16 || pos.toLong() + ctLen + 32 > p.length) throw CorruptVault("Данные сейфа обрезаны или повреждены.")

        val reuse = known != null && known.iterations == iterations && known.salt.contentEquals(salt)
        if (!reuse && password == null) throw WrongPassword()
        val keys = if (reuse) known!! else VaultKeys.derive(password!!, salt, iterations)
        try {
            if (!Crypto.same(keys.verifier(), verifier)) throw WrongPassword()
            val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply { init(javax.crypto.spec.SecretKeySpec(keys.mac, "HmacSHA256")) }
            p.open(0, pos.toLong() + ctLen).use { i ->
                val buf = ByteArray(1 shl 16)
                while (true) { val n = i.read(buf); if (n < 0) break; mac.update(buf, 0, n) }
            }
            if (!Crypto.same(mac.doFinal(), p.read(pos.toLong() + ctLen, 32)))
                throw CorruptVault("Пароль верный, но данные сейфа изменены или повреждены.")
            val cipher = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
                init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(keys.enc, "AES"), javax.crypto.spec.IvParameterSpec(iv))
            }
            val data = javax.crypto.CipherInputStream(java.io.BufferedInputStream(p.open(pos.toLong(), ctLen.toLong()), 1 shl 16), cipher).use { cis ->
                Serializer.read(BinReader(java.io.BufferedInputStream(cis, 1 shl 16), ctLen.toLong()))
            }
            return Decoded(data, keys, programHash, reuse)
        } catch (e: Exception) {
            if (!reuse) keys.wipe()
            throw e
        }
    }

    /** Расшифрованные байты данных, ключи и отпечаток программы. */
    fun decrypt(b: ByteArray, password: String?, known: VaultKeys?): Triple<ByteArray, VaultKeys, ByteArray> {
        if (!looksValid(b)) throw CorruptVault("Данные сейфа не найдены или повреждены.")
        if (b[6].toInt() != VERSION) throw CorruptVault("Сейф создан другой версией программы.")
        var pos = 7
        val iterations = int32(b, pos); pos += 4
        if (iterations < 100000 || iterations > 10000000) throw CorruptVault("Заголовок сейфа повреждён.")
        val salt = b.copyOfRange(pos, pos + 32); pos += 32
        val verifier = b.copyOfRange(pos, pos + 32); pos += 32
        val programHash = b.copyOfRange(pos, pos + 32); pos += 32
        val iv = b.copyOfRange(pos, pos + 16); pos += 16
        val ctLen = int32(b, pos); pos += 4
        // «>» а не «!=»: после блока данных ПК-версия может дописать блок метки (WDMRK1) — он со своим HMAC и к данным не относится.
        if (ctLen < 16 || pos.toLong() + ctLen + 32 > b.size.toLong()) throw CorruptVault("Данные сейфа обрезаны или повреждены.")

        val reuse = known != null && known.iterations == iterations && known.salt.contentEquals(salt)
        if (!reuse && password == null) throw WrongPassword()
        val keys = if (reuse) known!! else VaultKeys.derive(password!!, salt, iterations)
        if (!Crypto.same(keys.verifier(), verifier)) { if (!reuse) keys.wipe(); throw WrongPassword() }
        val mac = Crypto.hmac(keys.mac, b.copyOfRange(0, pos + ctLen))
        if (!Crypto.same(mac, b.copyOfRange(pos + ctLen, pos + ctLen + 32)))
            throw CorruptVault("Пароль верный, но данные сейфа изменены или повреждены.")
        val plain = Crypto.aes(javax.crypto.Cipher.DECRYPT_MODE, keys.enc, iv, b.copyOfRange(pos, pos + ctLen))
        return Triple(plain, keys, programHash)
    }
}

/** WhiteDawnSafe.exe: [программа][сейф][длина сейфа 8 байт]["WDVAULT!"]. */
object ExeFile {
    private val TAIL = "WDVAULT!".toByteArray(Charsets.US_ASCII)

    class Parts(val program: ByteArray, val payload: ByteArray?)

    fun split(file: ByteArray): Parts {
        if (file.size >= 16 && file.copyOfRange(file.size - 8, file.size).contentEquals(TAIL)) {
            val r = BinReader(file.copyOfRange(file.size - 16, file.size - 8))
            val len = r.long()
            if (len > 0 && len + 16 <= file.size) {
                val start = (file.size - 16 - len).toInt()
                return Parts(file.copyOfRange(0, start), file.copyOfRange(start, file.size - 16))
            }
        }
        return Parts(file, null)
    }

    fun compose(program: ByteArray, payload: ByteArray): ByteArray {
        val w = BinWriter()
        w.bytes(program); w.bytes(payload); w.long(payload.size.toLong()); w.bytes(TAIL)
        return w.toBytes()
    }

    /** Похоже на программу WhiteDawn (начинается с MZ) — сейф внутри .exe, а не просто данные. */
    fun isExe(file: ByteArray) = file.size > 2 && file[0] == 'M'.code.toByte() && file[1] == 'Z'.code.toByte()
}
