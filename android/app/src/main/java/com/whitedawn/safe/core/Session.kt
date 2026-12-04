// WhiteDawn Vault (Android) — открытый сейф: ключи в памяти, журнал правок, синхронизация, первый слой (ПИН + метка).
// Без Android-зависимостей: проверяется на компьютере тестами (app/src/test).
// Сейф читается и пишется потоком (Payload, encodeTo): с медиа он весит сотни МБ, а памяти у приложения мало.
package com.whitedawn.safe.core

import java.io.ByteArrayOutputStream
import java.io.OutputStream

class Session(var data: VaultData, val keys: VaultKeys, val programHash: ByteArray, val device: String) {
    private var saved = Journal.snapshot(data)
    private var savedRefs = Journal.refs(data)   // записи на момент снимка — удалённая уходит в корзину целиком

    // первый слой
    var mark: PinMark? = null
    var pin: String? = null
    var isDuress: Boolean = false
    var enteredWithoutPin: Boolean = false       // ПИН настроен, но вошли без него — метку менять нельзя, только убрать
    private val otherBlocks = mutableListOf<ByteArray>()   // чужие блоки (подставной, восстановление) — сохраняем как есть
    private var rawSource: Payload? = null                 // откуда копировать настоящий блок данных в сеансе под принуждением

    /** При синхронизации телефон взял ПИН-слой с файла ПК — сказать владельцу. */
    var pinAdopted = false

    val hasPin: Boolean get() = mark != null && pin != null
    val hasDuressPin: Boolean get() = otherBlocks.any { MarkCodec.isMark(it) }
    val hasSecret: Boolean get() = otherBlocks.any { MarkCodec.isRec(it) }

    private fun writeBlocks(out: OutputStream) {
        val m = mark; val p = pin
        if (m != null && p != null) out.write(MarkCodec.encode(m, p))
        for (b in otherBlocks) out.write(b)
    }

    private fun collectOtherBlocks(blocks: List<ByteArray>) {
        otherBlocks.clear()
        for (blk in blocks) {
            val p = pin
            if (p != null && MarkCodec.opens(blk, p)) continue
            otherBlocks.add(blk)
        }
    }

    /** Правки с прошлого сохранения — в журнал (перед записью файла). */
    private fun track() {
        Journal.track(saved, data, device, savedRefs)
        saved = Journal.snapshot(data)
        savedRefs = Journal.refs(data)
        Zone.stamp(data)   // пояс телефона — чтобы ПК в другом поясе правильно сравнивал время
    }

    /** Журнал правок + сейф телефона потоком: блок данных, затем блоки метки. */
    fun commitTo(out: OutputStream) {
        if (isDuress) {
            Zone.stamp(data)
            val m = mark!!
            m.fakeData = Serializer.write(data)
            val src = rawSource!!
            src.open(0, src.blockLen).use { copyStream(it, out, src.blockLen) }   // настоящий блок данных — как был
            out.write(MarkCodec.encode(m, pin!!))
            for (b in otherBlocks) out.write(b)
            return
        }
        track()
        VaultCodec.encodeTo(out, data, keys, programHash)
        writeBlocks(out)
    }

    /** То же, но в память — для тестов и маленьких сейфов. */
    fun commit(): ByteArray = ByteArrayOutputStream().also { commitTo(it) }.toByteArray()

    /** Только блок данных (без метки) — для записи в .exe или файл на флешке. */
    fun dataTo(out: OutputStream) { track(); VaultCodec.encodeTo(out, data, keys, programHash) }

    /** Отметить вход: счётчик, время, устройство, запись в журнал попыток. Сохранить потом через commitTo(). */
    fun recordLogin(kind: Int) {
        val m = mark ?: return
        if (pin == null) return
        val k = if (isDuress) PinAttempt.OK else kind   // журнал подставного сейфа без «вход под принуждением»
        m.loginCount++
        m.lastLoginTicks = Ticks.now()
        m.lastDevice = PinMark.deviceLabel
        if (!isDuress) { m.trustedHash = programHash; data.settings[pinFlagKey] = "1" }
        m.addAttempt(k)
    }

    /** Новый ПИН совпадает с ПИНом под принуждением — тогда неясно, какой сейф открывать. */
    fun clashesWithDuress(p: String): Boolean = otherBlocks.any { MarkCodec.isMark(it) && MarkCodec.opens(it, p) }

    /**
     * Задать или сменить ПИН, метку и секретное слово. Возвращает true, если метка изменилась и ПИН под принуждением снят:
     * его метка осталась бы старой и выдала бы подмену.
     */
    fun setPin(newPin: String, phrase: String, pattern: Int, name: String, secret: String): Boolean {
        check(!isDuress) { "Нельзя менять ПИН в подставном сейфе." }
        val old = mark
        val duressDropped = old != null && (old.phrase != phrase || old.pattern != pattern || old.name != name) && hasDuressPin
        if (duressDropped) otherBlocks.removeAll { MarkCodec.isMark(it) }
        val m = mark ?: PinMark()
        m.phrase = phrase; m.pattern = pattern; m.name = name; m.trustedHash = programHash
        mark = m; pin = newPin
        otherBlocks.removeAll { MarkCodec.isRec(it) }          // заменить блок восстановления
        otherBlocks.add(RecCodec.encode(newPin, secret))
        data.settings[pinFlagKey] = "1"   // внутри зашифрованных данных: «на этом телефоне ПИН включён»
        data.settings.remove(pinOffKey)
        return duressDropped
    }

    fun removePin() { check(!isDuress); mark = null; pin = null; otherBlocks.clear(); data.settings.remove(pinFlagKey); data.settings[pinOffKey] = "1" }

    /** ПИН на телефоне сняли сами — синхронизация не возвращает его с ПК. */
    private val pinOffKey: String get() = "pinoff:$device"

    /**
     * На телефоне ПИНа нет, а у файла ПК есть: берём его ПИН-слой как есть (метка, ПИН под принуждением, секретное слово).
     * Со следующего входа телефон спрашивает тот же ПИН, что и ПК.
     */
    private fun adoptPinLayer(blocks: List<ByteArray>): Boolean {
        if (isDuress || mark != null || otherBlocks.any { MarkCodec.isMark(it) } || data.settings[pinOffKey] == "1") return false
        if (blocks.none { MarkCodec.isMark(it) }) return false
        otherBlocks.clear(); otherBlocks.addAll(blocks)
        enteredWithoutPin = true
        return true
    }

    /** Отметка «ПИН включён» для этого устройства — данные с ПК (там свой ключ) ложной тревоги не дают. */
    private val pinFlagKey: String get() = "pin:$device"

    /** ПИН на этом телефоне был включён, а блока метки в файле нет — кто-то вырезал первый слой. */
    val pinLayerMissing: Boolean get() = !isDuress && mark == null && data.settings[pinFlagKey] == "1"

    fun setDuressPin(duressPin: String, fake: VaultData) {
        check(!isDuress)
        val dm = PinMark()
        dm.duress = true
        mark?.let { dm.phrase = it.phrase; dm.pattern = it.pattern; dm.name = it.name }
        dm.trustedHash = programHash
        dm.fakeData = Serializer.write(fake)
        otherBlocks.removeAll { MarkCodec.isMark(it) }         // заменить подставной блок, восстановление не трогаем
        otherBlocks.add(MarkCodec.encode(dm, duressPin))
    }

    fun removeDuressPin() { check(!isDuress); otherBlocks.removeAll { MarkCodec.isMark(it) } }

    /**
     * Готовое объединение: отчёт и две записи — сейф телефона и файл на флешке. Пишутся потоком (сначала телефон, потом флешка),
     * после записи — close() (стирает ключи того сейфа).
     */
    class SyncPlan(val report: SyncReport, private val here: (OutputStream) -> Unit, private val there: (OutputStream) -> Unit,
                   private val dispose: () -> Unit) : AutoCloseable {
        fun writeHere(o: OutputStream) = here(o)
        fun writeThere(o: OutputStream) = there(o)
        override fun close() = dispose()
    }

    /**
     * Объединение в обе стороны с файлом на флешке: WhiteDawn.wdsync (только данные) или WhiteDawnSafe.exe.
     * other == null — файла ещё нет: он создаётся с записями телефона. password нужен, только если тот сейф не копия этого.
     * Программа .exe и его собственный ПИН-слой читаются заранее: файл потом перезаписывается целиком.
     */
    fun syncFrom(other: Payload?, password: String?, otherName: String, allowClockSkew: Boolean = false): SyncPlan {
        // текст как при обычной ошибке — подставной сейф себя не выдаёт и ничего не пишет на устройство
        if (isDuress) throw java.io.IOException("Устройство недоступно. Подключите флешку и повторите.")
        if (other == null) {
            Journal.track(saved, data, device, savedRefs)
            Journal.add(data, Ticks.now(), device, ChangeAction.Synced, "", "$otherName (создан)")
            saved = Journal.snapshot(data)
            savedRefs = Journal.refs(data)
            Zone.stamp(data)
            return SyncPlan(SyncReport().apply { addedThere = data.entries.size },
                { o -> VaultCodec.encodeTo(o, data, keys, programHash); writeBlocks(o) },
                { o -> VaultCodec.encodeTo(o, data, keys, programHash) },   // на флешку — только данные, без метки
                { })
        }
        val program = other.program()
        // ПИН-слой того файла: у .exe — свой, у .wdsync — слой ПК (его кладёт Windows-версия); при записи сохраняется как был
        val otherTail = other.tail()
        val dec = VaultCodec.decode(other, password, keys)
        try {
            val skew = Zone.skewMinutes(data, dec.data)
            if (!allowClockSkew && skew > Zone.TOLERANCE_MINUTES) throw ClockSkew(skew)
            Journal.track(saved, data, device, savedRefs)
            val r = Sync.merge(data, dec.data, otherName, device)
            if (dec.reusedKeys) pinAdopted = adoptPinLayer(MarkCodec.blocksIn(otherTail))   // только копия этого же сейфа
            saved = Journal.snapshot(data)
            savedRefs = Journal.refs(data)
            Zone.stamp(data)
            return SyncPlan(r,
                { o -> VaultCodec.encodeTo(o, data, keys, programHash); writeBlocks(o) },
                { o ->
                    if (!other.isExe) { VaultCodec.encodeTo(o, dec.data, dec.keys, dec.programHash); for (b in MarkCodec.blocksIn(otherTail)) o.write(b) }
                    else {
                        // .exe: [программа][данные + его ПИН-слой как был][длина 8 байт]["WDVAULT!"]
                        o.write(program)
                        val c = CountingOutputStream(o)
                        VaultCodec.encodeTo(c, dec.data, dec.keys, dec.programHash)
                        c.write(otherTail)
                        val w = BinWriter(o); w.long(c.count); w.bytes(EXE_TAIL)
                    }
                },
                { if (!dec.reusedKeys) dec.keys.wipe() })
        } catch (e: Exception) {
            if (!dec.reusedKeys) dec.keys.wipe()
            throw e
        }
    }

    class SyncResult(val report: SyncReport, val herePayload: ByteArray, val otherFile: ByteArray)

    /** То же для файлов в памяти (тесты, маленькие сейфы). */
    fun syncWith(otherFile: ByteArray?, password: String?, otherName: String, allowClockSkew: Boolean = false): SyncResult {
        val p = if (otherFile == null || otherFile.isEmpty()) null
                else Payload.locate(Source.of(otherFile)) ?: throw CorruptVault("В этом файле нет сейфа WhiteDawn.")
        val plan = syncFrom(p, password, otherName, allowClockSkew)
        try {
            val here = ByteArrayOutputStream().also { plan.writeHere(it) }.toByteArray()
            val there = ByteArrayOutputStream().also { plan.writeThere(it) }.toByteArray()
            return SyncResult(plan.report, here, there)
        } finally { plan.close() }
    }

    fun close() { keys.wipe() }

    companion object {
        /** Файл синхронизации на флешке — тот же, что ищет Windows-версия. */
        const val SYNC_FILE = "WhiteDawn.wdsync"
        private val EXE_TAIL = "WDVAULT!".toByteArray(Charsets.US_ASCII)

        /** Открывает сейф без ПИНа (на файле нет метки). */
        fun open(payload: ByteArray, password: String, device: String): Session =
            openWith(payload, password, null, null, device)

        fun openWith(payload: ByteArray, password: String, mark: PinMark?, pin: String?, device: String): Session =
            openFrom(Payload(Source.of(payload), 0, payload.size.toLong(), false), password, mark, pin, device)

        /** Вход после проверки ПИНа: mark/pin — что открыл первый слой (null — ПИН не настроен). Читает потоком. */
        fun openFrom(p: Payload, password: String, mark: PinMark?, pin: String?, device: String): Session {
            val d = VaultCodec.decode(p, password)
            Zone.toLocal(d.data)   // до снимка в конструкторе: перевод времени — не правка записей
            val s = Session(d.data, d.keys, d.programHash, device)
            s.mark = mark; s.pin = pin
            val blocks = MarkCodec.blocksIn(p.tail())
            s.enteredWithoutPin = pin == null && blocks.any { MarkCodec.isMark(it) }
            s.collectOtherBlocks(blocks)
            return s
        }

        fun openDuress(payload: ByteArray, mark: PinMark, pin: String, device: String): Session =
            openDuressFrom(Payload(Source.of(payload), 0, payload.size.toLong(), false), mark, pin, device)

        /** Вход под принуждением: показывается подставной сейф из метки, реальные данные не открываются. */
        fun openDuressFrom(p: Payload, mark: PinMark, pin: String, device: String): Session {
            val dummy = VaultKeys(ByteArray(32), VaultKeys.DEFAULT_ITERATIONS, ByteArray(32), ByteArray(32))
            val data = mark.fakeData?.let { Serializer.read(it) } ?: VaultData()
            Zone.toLocal(data)
            val s = Session(data, dummy, mark.trustedHash ?: ByteArray(32), device)
            s.isDuress = true; s.mark = mark; s.pin = pin
            s.rawSource = p
            s.collectOtherBlocks(MarkCodec.blocksIn(p.tail()))
            return s
        }

        /** Достаёт данные сейфа из файла: .exe с сейфом внутри или файл данных телефона. */
        fun payloadOf(file: ByteArray): ByteArray =
            if (VaultCodec.looksValid(file)) file
            else ExeFile.split(file).payload ?: throw CorruptVault("В этом файле нет сейфа WhiteDawn.")

        /** Только блок данных (без блоков метки) — что телефон хранит у себя при импорте чужого файла. */
        fun dataBlock(payload: ByteArray): ByteArray = payload.copyOfRange(0, VaultCodec.blockLen(payload))
    }
}
