// WhiteDawn Vault (Android) — первый слой: блок метки WDMRK1 (ПИН → метка). Формат тот же, что в Core.cs на ПК.
// Метка телефона живёт в его vault.wdv после блока данных; данные по-прежнему под мастер-паролем.
package com.whitedawn.safe.core

class PinAttempt(val whenTicks: Long, val device: String, val kind: Int) {
    companion object { const val OK = 0; const val DURESS = 1; const val FAIL = 2 }
}

/** Личная метка владельца: фраза, узор (из зерна pattern), имя сейфа, счётчик входов, журнал попыток. */
class PinMark {
    var phrase: String = ""
    var pattern: Int = 0
    var name: String = ""
    var loginCount: Int = 0
    var lastLoginTicks: Long = 0
    var lastDevice: String = ""
    var lastPath: String = ""
    var trustedHash: ByteArray? = null
    val attempts = mutableListOf<PinAttempt>()
    var duress: Boolean = false
    var fakeData: ByteArray? = null

    fun addAttempt(kind: Int) {
        attempts.add(PinAttempt(Ticks.now(), deviceName2(), kind))
        if (attempts.size > MAX) attempts.subList(0, attempts.size - MAX).clear()
    }

    fun serialize(): ByteArray {
        val w = BinWriter()
        w.int(1)
        w.string(phrase); w.int(pattern); w.string(name)
        w.int(loginCount); w.long(lastLoginTicks); w.string(lastDevice); w.string(lastPath)
        w.int(trustedHash?.size ?: 0); trustedHash?.let { w.bytes(it) }
        w.int(attempts.size)
        for (a in attempts) { w.long(a.whenTicks); w.string(a.device); w.byte(a.kind) }
        w.bool(duress)
        w.int(fakeData?.size ?: 0); fakeData?.let { w.bytes(it) }
        return w.toBytes()
    }

    companion object {
        const val MAX = 30
        // устройство для журнала задаётся снаружи (Build.MODEL), ядро без Android — подставим при записи
        var deviceLabel: String = "Телефон"
        private fun deviceName2() = deviceLabel

        fun deserialize(b: ByteArray): PinMark {
            val r = BinReader(b)
            if (r.int() != 1) throw CorruptVault("Неизвестная версия метки.")
            val m = PinMark()
            m.phrase = r.string(); m.pattern = r.int(); m.name = r.string()
            m.loginCount = r.int(); m.lastLoginTicks = r.long(); m.lastDevice = r.string(); m.lastPath = r.string()
            val hl = r.int(); if (hl > 0) m.trustedHash = r.bytes(hl)
            val ac = r.int()
            repeat(ac) { m.attempts.add(PinAttempt(r.long(), r.string(), r.byte())) }
            m.duress = r.bool()
            val fl = r.int(); if (fl > 0) m.fakeData = r.bytes(fl)
            return m
        }
    }
}

/** "WDMRK1" | версия | итерации | соль(16) | проверка ПИНа | IV | длина | AES | HMAC. Ключ — из ПИНа (PBKDF2). */
object MarkCodec {
    private val MAGIC = "WDMRK1".toByteArray(Charsets.US_ASCII)
    private const val VERSION = 1
    const val PIN_ITERATIONS = 200000
    private const val HEAD = 6 + 1 + 4 + 16 + 32 + 16 + 4

    private fun int32(b: ByteArray, p: Int) = (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8) or
        ((b[p + 2].toInt() and 0xFF) shl 16) or ((b[p + 3].toInt() and 0xFF) shl 24)

    private fun verifier(k: VaultKeys) = Crypto.hmac(k.mac, "WhiteDawn-mark".toByteArray(Charsets.US_ASCII))

    fun encode(mark: PinMark, pin: String): ByteArray {
        val k = VaultKeys.derive(pin, Crypto.random(16), PIN_ITERATIONS)
        try {
            val plain = mark.serialize()
            val iv = Crypto.random(16)
            val ct = try { Crypto.aes(javax.crypto.Cipher.ENCRYPT_MODE, k.enc, iv, plain) } finally { plain.fill(0) }
            val w = BinWriter()
            w.bytes(MAGIC); w.byte(VERSION); w.int(k.iterations); w.bytes(k.salt); w.bytes(verifier(k))
            w.bytes(iv); w.int(ct.size); w.bytes(ct)
            val body = w.toBytes()
            return body + Crypto.hmac(k.mac, body)
        } finally { k.wipe() }
    }

    internal val REC_MAGIC = "WDREC1".toByteArray(Charsets.US_ASCII)

    /** Все дописанные блоки (метки WDMRK1 и восстановления WDREC1) как есть — после блока данных. */
    fun appendedBlocks(payload: ByteArray?): List<ByteArray> =
        if (payload == null) emptyList() else scan(payload, VaultCodec.blockLen(payload))

    /** Блоки из «хвоста» сейфа (Payload.tail(): всё, что после блока данных) — без чтения всего файла. */
    fun blocksIn(tail: ByteArray): List<ByteArray> = scan(tail, 0)

    fun hasMarkIn(tail: ByteArray): Boolean = blocksIn(tail).any { isMark(it) }

    fun tryOpenIn(tail: ByteArray, pin: String): PinMark? = tryOpenBlocks(blocksIn(tail), pin)

    private fun scan(payload: ByteArray, from: Int): List<ByteArray> {
        val list = mutableListOf<ByteArray>()
        var pos = from
        while (pos + HEAD + 32 <= payload.size) {
            val magic = payload.copyOfRange(pos, pos + 6)
            if (!magic.contentEquals(MAGIC) && !magic.contentEquals(REC_MAGIC)) break
            val ctLen = int32(payload, pos + 6 + 1 + 4 + 16 + 32 + 16)
            val total = HEAD + ctLen + 32
            if (ctLen < 16 || pos + total > payload.size) break
            list.add(payload.copyOfRange(pos, pos + total))
            pos += total
        }
        return list
    }

    fun isMark(block: ByteArray): Boolean = block.size >= 6 && block.copyOfRange(0, 6).contentEquals(MAGIC)
    fun isRec(block: ByteArray): Boolean = block.size >= 6 && block.copyOfRange(0, 6).contentEquals(REC_MAGIC)

    fun hasMark(payload: ByteArray?): Boolean = appendedBlocks(payload).any { isMark(it) }

    fun rawBlocks(payload: ByteArray?): List<ByteArray> = appendedBlocks(payload)

    fun opens(block: ByteArray, pin: String): Boolean = isMark(block) && tryOpenBlock(block, pin) != null

    fun tryOpen(payload: ByteArray?, pin: String): PinMark? = tryOpenBlocks(appendedBlocks(payload), pin)

    private fun tryOpenBlocks(blocks: List<ByteArray>, pin: String): PinMark? {
        // все блоки без раннего выхода: обычный, подставной и неверный ПИН занимают одно и то же время
        var found: PinMark? = null
        for (b in blocks) if (isMark(b)) { val m = tryOpenBlock(b, pin); if (found == null) found = m }
        return found
    }

    private fun tryOpenBlock(b: ByteArray, pin: String): PinMark? {
        if (b.size < HEAD + 32 || b[6].toInt() != VERSION) return null
        var pos = 7
        val iterations = int32(b, pos); pos += 4
        if (iterations < 50000 || iterations > 10000000) return null
        val salt = b.copyOfRange(pos, pos + 16); pos += 16
        val verif = b.copyOfRange(pos, pos + 32); pos += 32
        val iv = b.copyOfRange(pos, pos + 16); pos += 16
        val ctLen = int32(b, pos); pos += 4
        if (ctLen < 16 || pos + ctLen + 32 != b.size) return null
        val k = VaultKeys.derive(pin, salt, iterations)
        try {
            if (!Crypto.same(verifier(k), verif)) return null
            val mac = Crypto.hmac(k.mac, b.copyOfRange(0, pos + ctLen))
            if (!Crypto.same(mac, b.copyOfRange(pos + ctLen, pos + ctLen + 32))) return null
            val plain = Crypto.aes(javax.crypto.Cipher.DECRYPT_MODE, k.enc, iv, b.copyOfRange(pos, pos + ctLen))
            try { return PinMark.deserialize(plain) } finally { plain.fill(0) }
        } finally { k.wipe() }
    }
}

/** Блок восстановления (WDREC1): ПИН, зашифрованный секретным словом. «Забыл ПИН» → слово → ПИН → обычный вход. */
object RecCodec {
    private const val VERSION = 1
    const val ITERATIONS = 200000

    private fun int32(b: ByteArray, p: Int) = (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8) or
        ((b[p + 2].toInt() and 0xFF) shl 16) or ((b[p + 3].toInt() and 0xFF) shl 24)

    private fun verifier(k: VaultKeys) = Crypto.hmac(k.mac, "WhiteDawn-rec".toByteArray(Charsets.US_ASCII))

    fun encode(pin: String, secret: String): ByteArray {
        val k = VaultKeys.derive(secret, Crypto.random(16), ITERATIONS)
        try {
            val plain = pin.toByteArray(Charsets.UTF_8)
            val iv = Crypto.random(16)
            val ct = Crypto.aes(javax.crypto.Cipher.ENCRYPT_MODE, k.enc, iv, plain)
            val w = BinWriter()
            w.bytes(MarkCodec.REC_MAGIC); w.byte(VERSION); w.int(k.iterations); w.bytes(k.salt); w.bytes(verifier(k))
            w.bytes(iv); w.int(ct.size); w.bytes(ct)
            val body = w.toBytes()
            return body + Crypto.hmac(k.mac, body)
        } finally { k.wipe() }
    }

    fun tryOpen(payload: ByteArray?, secret: String): String? = tryOpenBlocks(MarkCodec.appendedBlocks(payload), secret)

    fun tryOpenIn(tail: ByteArray, secret: String): String? = tryOpenBlocks(MarkCodec.blocksIn(tail), secret)

    private fun tryOpenBlocks(blocks: List<ByteArray>, secret: String): String? {
        for (b in blocks) {
            if (!MarkCodec.isRec(b)) continue
            val pin = tryOpenBlock(b, secret)
            if (pin != null) return pin
        }
        return null
    }

    private fun tryOpenBlock(b: ByteArray, secret: String): String? {
        if (b[6].toInt() != VERSION) return null
        var pos = 7
        val iterations = int32(b, pos); pos += 4
        if (iterations < 50000 || iterations > 10000000) return null
        val salt = b.copyOfRange(pos, pos + 16); pos += 16
        val verif = b.copyOfRange(pos, pos + 32); pos += 32
        val iv = b.copyOfRange(pos, pos + 16); pos += 16
        val ctLen = int32(b, pos); pos += 4
        if (ctLen < 16 || pos + ctLen + 32 != b.size) return null
        val k = VaultKeys.derive(secret, salt, iterations)
        try {
            if (!Crypto.same(verifier(k), verif)) return null
            val mac = Crypto.hmac(k.mac, b.copyOfRange(0, pos + ctLen))
            if (!Crypto.same(mac, b.copyOfRange(pos + ctLen, pos + ctLen + 32))) return null
            val plain = Crypto.aes(javax.crypto.Cipher.DECRYPT_MODE, k.enc, iv, b.copyOfRange(pos, pos + ctLen))
            try { return String(plain, Charsets.UTF_8) } finally { plain.fill(0) }
        } finally { k.wipe() }
    }
}
