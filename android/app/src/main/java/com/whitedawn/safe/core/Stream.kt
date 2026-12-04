// WhiteDawn Vault (Android) — потоковый доступ к сейфу. Сейф с медиа весит сотни МБ, а приложению на телефоне
// дают ~192–512 МБ памяти: файл никогда не читается целиком — только заголовок, хвост и потоки по кускам.
package com.whitedawn.safe.core

import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.io.OutputStream

/** Источник байтов с произвольным доступом: файл телефона, документ на флешке, массив в памяти (тесты). */
interface Source {
    val size: Long
    fun open(offset: Long): InputStream

    companion object {
        fun of(b: ByteArray): Source = object : Source {
            override val size = b.size.toLong()
            override fun open(offset: Long): InputStream = ByteArrayInputStream(b, offset.toInt(), b.size - offset.toInt())
        }

        fun of(f: File): Source = object : Source {
            override val size: Long get() = f.length()
            override fun open(offset: Long): InputStream {
                val s = FileInputStream(f)
                if (offset > 0) s.channel.position(offset)
                return s
            }
        }
    }
}

fun Source.read(offset: Long, len: Int): ByteArray {
    val b = ByteArray(len)
    open(offset).use { readFully(it, b) }
    return b
}

fun readFully(i: InputStream, b: ByteArray) {
    var n = 0
    while (n < b.size) {
        val r = i.read(b, n, b.size - n)
        if (r < 0) throw CorruptVault("Данные сейфа обрезаны.")
        n += r
    }
}

/** Поток не длиннее n байт (дальше — конец). */
class BoundedInput(input: InputStream, private var left: Long) : FilterInputStream(input) {
    override fun read(): Int {
        if (left <= 0) return -1
        val c = super.read()
        if (c >= 0) left--
        return c
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (left <= 0) return -1
        val n = super.read(b, off, minOf(len.toLong(), left).toInt())
        if (n > 0) left -= n
        return n
    }

    override fun skip(n: Long): Long { val s = super.skip(minOf(n, left)); left -= s; return s }
    override fun available(): Int = minOf(super.available().toLong(), left).toInt()
}

/** Скопировать n байт из потока в поток кусками. */
fun copyStream(i: InputStream, o: OutputStream, n: Long) {
    val buf = ByteArray(1 shl 16)
    var left = n
    while (left > 0) {
        val r = i.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
        if (r < 0) throw CorruptVault("Данные сейфа обрезаны.")
        o.write(buf, 0, r)
        left -= r
    }
}

/**
 * Где в источнике лежит сейф: файл данных целиком (.wdsync, файл телефона) или хвост WhiteDawnSafe.exe
 * ([программа][сейф][длина 8 байт]["WDVAULT!"]). Сам сейф = блок данных WDVLT2 + дописанные блоки (метка, восстановление).
 */
class Payload(val src: Source, val start: Long, val length: Long, val isExe: Boolean) {
    fun open(rel: Long = 0, n: Long = length - rel): InputStream = BoundedInput(src.open(start + rel), n)
    fun read(rel: Long, len: Int): ByteArray = src.read(start + rel, len)

    /** Начало сейфа — для заголовка и сверки ключей (не меньше, чем нужно VaultCodec.looksValid). */
    fun head(): ByteArray = read(0, minOf(length, 256L).toInt())

    /** Длина блока данных WDVLT2 с его HMAC. */
    val blockLen: Long by lazy {
        val h = read(0, VaultCodec.HEADER)
        VaultCodec.HEADER + int32(h, VaultCodec.HEADER - 4).toLong() + 32
    }

    /** Дописанные после блока данных блоки (метка, восстановление, подставной) — несколько КБ. */
    fun tail(): ByteArray = if (blockLen >= length) ByteArray(0) else read(blockLen, (length - blockLen).toInt())

    /** Программная часть .exe (до сейфа) — чтобы записать её обратно на флешку. */
    fun program(): ByteArray = if (isExe) src.read(0, start.toInt()) else ByteArray(0)

    companion object {
        private val TAIL = "WDVAULT!".toByteArray(Charsets.US_ASCII)

        private fun int32(b: ByteArray, p: Int) = (b[p].toInt() and 0xFF) or ((b[p + 1].toInt() and 0xFF) shl 8) or
            ((b[p + 2].toInt() and 0xFF) shl 16) or ((b[p + 3].toInt() and 0xFF) shl 24)

        /** Найти сейф в источнике, читая только начало и конец. null — сейфа нет. */
        fun locate(src: Source): Payload? {
            val size = src.size
            if (size > VaultCodec.HEADER + 32) {
                val p = Payload(src, 0, size, false)
                if (VaultCodec.looksValid(p.head())) return p
            }
            if (size < 16) return null
            val t = src.read(size - 16, 16)
            if (!t.copyOfRange(8, 16).contentEquals(TAIL)) return null
            var len = 0L
            for (i in 0 until 8) len = len or ((t[i].toLong() and 0xFF) shl (8 * i))
            if (len <= VaultCodec.HEADER + 32 || len + 16 > size) return null
            val p = Payload(src, size - 16 - len, len, true)
            return if (VaultCodec.looksValid(p.head())) p else null
        }
    }
}
