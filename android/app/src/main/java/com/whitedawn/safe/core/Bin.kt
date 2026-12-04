// WhiteDawn Vault (Android) — чтение и запись в формате .NET BinaryReader/BinaryWriter.
// Так телефон понимает тот же сейф, что и WhiteDawnSafe.exe на Windows.
package com.whitedawn.safe.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.PushbackInputStream
import java.time.LocalDateTime
import java.time.ZoneOffset

class CorruptVault(message: String) : Exception(message)
class WrongPassword : Exception("Неверный пароль")

/**
 * Little-endian числа, bool = 1 байт, строка = длина 7-битным кодом + UTF-8 — как в .NET.
 * Читает из потока: сейф со 150+ МБ вложений не держится в памяти лишний раз. limit — сколько байт максимум можно прочесть.
 */
class BinReader(input: InputStream, private val limit: Long) {
    constructor(b: ByteArray) : this(ByteArrayInputStream(b), b.size.toLong())

    private val inp = PushbackInputStream(input, 1)
    var pos = 0L
        private set

    val atEnd: Boolean
        get() {
            if (pos >= limit) return true
            val c = inp.read()
            if (c < 0) return true
            inp.unread(c)
            return false
        }

    fun byte(): Int {
        if (pos >= limit) throw CorruptVault("Данные сейфа обрезаны.")
        val c = inp.read()
        if (c < 0) throw CorruptVault("Данные сейфа обрезаны.")
        pos++
        return c
    }

    fun bool(): Boolean = byte() != 0

    fun int(): Int {
        var v = 0
        for (i in 0 until 4) v = v or (byte() shl (8 * i))
        return v
    }

    fun long(): Long {
        var v = 0L
        for (i in 0 until 8) v = v or (byte().toLong() shl (8 * i))
        return v
    }

    fun bytes(n: Int): ByteArray {
        if (n < 0 || pos + n > limit) throw CorruptVault("Данные сейфа обрезаны.")
        val r = ByteArray(n)
        var k = 0
        while (k < n) {
            val m = inp.read(r, k, n - k)
            if (m < 0) throw CorruptVault("Данные сейфа обрезаны.")
            k += m
        }
        pos += n
        return r
    }

    fun string(): String {
        var len = 0
        var shift = 0
        while (true) {
            val x = byte()
            len = len or ((x and 0x7F) shl shift)
            if (x and 0x80 == 0) break
            shift += 7
            if (shift > 28) throw CorruptVault("Данные сейфа повреждены.")
        }
        return String(bytes(len), Charsets.UTF_8)
    }
}

/** Пишет в поток (файл, шифр) или, по умолчанию, в память — тогда результат даёт toBytes(). */
class BinWriter(private val out: OutputStream = ByteArrayOutputStream()) {
    fun byte(v: Int) = out.write(v and 0xFF)
    fun bool(v: Boolean) = byte(if (v) 1 else 0)
    fun int(v: Int) { for (i in 0 until 4) byte(v ushr (8 * i)) }
    fun long(v: Long) { for (i in 0 until 8) byte((v ushr (8 * i)).toInt()) }
    fun bytes(v: ByteArray) = out.write(v, 0, v.size)

    fun string(s: String) {
        val u = s.toByteArray(Charsets.UTF_8)
        var n = u.size
        while (n >= 0x80) { byte((n and 0x7F) or 0x80); n = n ushr 7 }
        byte(n)
        bytes(u)
    }

    fun toBytes(): ByteArray = (out as ByteArrayOutputStream).toByteArray()
}

/** Считает записанные байты (размер без хранения) и, если задан, передаёт их дальше. */
class CountingOutputStream(private val next: OutputStream? = null) : OutputStream() {
    var count = 0L
        private set
    override fun write(b: Int) { count++; next?.write(b) }
    override fun write(b: ByteArray, off: Int, len: Int) { count += len; next?.write(b, off, len) }
    override fun flush() { next?.flush() }
    override fun close() { }   // поток под ним закрывает его владелец
}

/** Даты как в .NET: тики по 100 нс от 01.01.0001, местное время (DateTime.Now). */
object Ticks {
    private const val EPOCH = 621355968000000000L

    fun now(): Long = of(LocalDateTime.now())

    fun of(t: LocalDateTime): Long = EPOCH + t.toEpochSecond(ZoneOffset.UTC) * 10_000_000L + t.nano / 100

    fun toLocal(ticks: Long): LocalDateTime {
        val d = ticks - EPOCH
        return LocalDateTime.ofEpochSecond(Math.floorDiv(d, 10_000_000L), (Math.floorMod(d, 10_000_000L) * 100).toInt(), ZoneOffset.UTC)
    }

    const val MINUTE = 600_000_000L
    const val DAY = 864_000_000_000L
}
