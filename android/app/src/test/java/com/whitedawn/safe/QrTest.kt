// Проверка сканера QR без телефона: в тесте свой маленький генератор QR (байтовый режим, версии 1–9),
// код рисуется в картинку яркости и читается сканером ядра — прямо, повёрнутым, инвертированным, с перспективой и шумом.
package com.whitedawn.safe

import com.whitedawn.safe.core.Qr
import com.whitedawn.safe.core.ReedSolomon
import com.whitedawn.safe.core.Totp
import org.junit.Assert.*
import org.junit.Test
import kotlin.random.Random

class QrTest {
    /** Матрица QR [y][x] (true — тёмный модуль). ecl: 0 L, 1 M, 2 Q, 3 H. */
    private fun encode(text: String, ecl: Int = 1, mask: Int = 2): Array<BooleanArray> {
        val data = text.toByteArray(Charsets.UTF_8)
        var ver = 1
        fun capacity(v: Int) = Qr.rawDataModules(v) / 8 - Qr.NUM_BLOCKS[ecl][v] * Qr.ECC_PER_BLOCK[ecl][v]
        while (4 + (if (ver <= 9) 8 else 16) + 8 * data.size > capacity(ver) * 8) ver++
        require(ver <= 9) { "тестовый генератор — версии 1–9" }
        val cap = capacity(ver)

        // поток бит: режим «байты», длина, данные, конец, добивка 0xEC 0x11
        val bits = mutableListOf<Boolean>()
        fun put(v: Int, n: Int) { for (i in n - 1 downTo 0) bits.add(((v shr i) and 1) == 1) }
        put(4, 4); put(data.size, 8); for (b in data) put(b.toInt() and 0xFF, 8)
        repeat(minOf(4, cap * 8 - bits.size)) { bits.add(false) }
        while (bits.size % 8 != 0) bits.add(false)
        val cw = ByteArray(cap)
        for (i in 0 until bits.size / 8) { var v = 0; for (j in 0 until 8) v = (v shl 1) or (if (bits[i * 8 + j]) 1 else 0); cw[i] = v.toByte() }
        var pad = 0
        for (i in bits.size / 8 until cap) cw[i] = (if (pad++ % 2 == 0) 0xEC else 0x11).toByte()

        // блоки и коды Рида — Соломона (корни α^0…α^(n−1), как проверяет сканер)
        val raw = Qr.rawDataModules(ver) / 8
        val nb = Qr.NUM_BLOCKS[ecl][ver]; val ecc = Qr.ECC_PER_BLOCK[ecl][ver]
        val shortLen = raw / nb; val numShort = nb - raw % nb
        var gen = intArrayOf(1)
        for (i in 0 until ecc) {
            val g = IntArray(gen.size + 1)
            for (j in gen.indices) { g[j] = g[j] xor gen[j]; g[j + 1] = g[j + 1] xor ReedSolomon.mul(gen[j], ReedSolomon.EXP[i]) }
            gen = g
        }
        val blocks = mutableListOf<IntArray>(); val eccs = mutableListOf<IntArray>()
        var k = 0
        for (b in 0 until nb) {
            val len = shortLen - ecc + (if (b < numShort) 0 else 1)
            val d = IntArray(len) { cw[k++].toInt() and 0xFF }
            val rem = IntArray(len + ecc).also { d.copyInto(it) }
            for (i in 0 until len) { val c = rem[i]; if (c != 0) for (j in gen.indices) rem[i + j] = rem[i + j] xor ReedSolomon.mul(gen[j], c) }
            blocks.add(d); eccs.add(rem.copyOfRange(len, len + ecc))
        }
        val all = mutableListOf<Int>()
        for (i in 0 until blocks.maxOf { it.size }) for (b in blocks) if (i < b.size) all.add(b[i])
        for (i in 0 until ecc) for (e in eccs) all.add(e[i])

        // служебные узоры
        val size = ver * 4 + 17
        val m = Array(size) { BooleanArray(size) }
        for ((ox, oy) in listOf(0 to 0, size - 7 to 0, 0 to size - 7))
            for (y in 0 until 7) for (x in 0 until 7)
                m[oy + y][ox + x] = x == 0 || y == 0 || x == 6 || y == 6 || (x in 2..4 && y in 2..4)
        for (i in 8 until size - 8) { m[6][i] = i % 2 == 0; m[i][6] = i % 2 == 0 }
        val al = Qr.alignPositions(ver)
        for (i in al.indices) for (j in al.indices) {
            if ((i == 0 && j == 0) || (i == 0 && j == al.size - 1) || (i == al.size - 1 && j == 0)) continue
            for (dy in -2..2) for (dx in -2..2) m[al[j] + dy][al[i] + dx] = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1
        }
        m[size - 8][8] = true
        if (ver >= 7) {
            val vb = Qr.bch(ver, 0x1F25, 6, 18)
            for (i in 0 until 18) { val a = size - 11 + i % 3; val b = i / 3; val on = ((vb shr i) and 1) == 1; m[b][a] = on; m[a][b] = on }
        }

        // данные змейкой (тот же обход, что у сканера), затем маска
        val func = Qr.functionMask(ver)
        var bit = 0
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) for (j in 0 until 2) {
                val x = right - j
                val y = if (((right + 1) and 2) == 0) size - 1 - vert else vert
                if (func[y][x]) continue
                val v = bit < all.size * 8 && ((all[bit shr 3] shr (7 - (bit and 7))) and 1) == 1
                m[y][x] = v xor Qr.maskBit(mask, x, y)
                bit++
            }
            right -= 2
        }

        // формат — две копии
        val eclBits = intArrayOf(1, 0, 3, 2)[ecl]
        val f = Qr.bch((eclBits shl 3) or mask, 0x537, 5, 15) xor 0x5412
        fun fb(i: Int) = ((f shr i) and 1) == 1
        for (i in 0..5) m[i][8] = fb(i)
        m[7][8] = fb(6); m[8][8] = fb(7); m[8][7] = fb(8)
        for (i in 9 until 15) m[8][14 - i] = fb(i)
        for (i in 0 until 8) m[8][size - 1 - i] = fb(i)
        for (i in 8 until 15) m[size - 15 + i][8] = fb(i)
        return m
    }

    /** Картинка яркости: модуль scale px, поля 4 модуля; map — куда попадает точка (u, v) модульной сетки. */
    private fun render(m: Array<BooleanArray>, scale: Double, w: Int, h: Int, map: (Double, Double) -> Pair<Double, Double>): ByteArray {
        val lum = ByteArray(w * h) { 0xF0.toByte() }
        val n = m.size
        // обратное отображение подбором: для каждого пикселя ищем модуль через обратную функцию недоступно — рисуем точками
        val step = 1.0 / (scale * 3)
        var v = 0.0
        while (v < n) {
            var u = 0.0
            while (u < n) {
                if (m[v.toInt()][u.toInt()]) {
                    val (x, y) = map(u, v)
                    val px = x.toInt(); val py = y.toInt()
                    if (px in 0 until w && py in 0 until h) lum[py * w + px] = 0x18
                }
                u += step
            }
            v += step
        }
        return lum
    }

    private fun image(m: Array<BooleanArray>, scale: Int = 6): Triple<ByteArray, Int, Int> {
        val side = (m.size + 8) * scale
        return Triple(render(m, scale.toDouble(), side, side) { u, v -> (u + 4) * scale to (v + 4) * scale }, side, side)
    }

    private val uri = "otpauth://totp/Binance:me@mail.com?secret=JBSWY3DPEHPK3PXP&issuer=Binance&algorithm=SHA1&digits=6&period=30"

    @Test fun decodesStraightCode() {
        for (ecl in 0..3) {
            // H (самая сильная коррекция) вмещает меньше — для него ссылка короче
            val text = if (ecl < 3) uri else uri.substringBefore("&issuer")
            val (lum, w, h) = image(encode(text, ecl))
            assertEquals("уровень $ecl", text, Qr.decode(lum, w, h))
        }
    }

    @Test fun decodesAllMasksAndShortText() {
        for (mask in 0..7) {
            val (lum, w, h) = image(encode("JBSWY3DPEHPK3PXP", 1, mask))
            assertEquals("маска $mask", "JBSWY3DPEHPK3PXP", Qr.decode(lum, w, h))
        }
    }

    @Test fun decodesUtf8() {
        val text = "otpauth://totp/Почта:я@mail.ru?secret=JBSWY3DPEHPK3PXP"
        val (lum, w, h) = image(encode(text))
        assertEquals(text, Qr.decode(lum, w, h))
    }

    @Test fun decodesRotatedInvertedAndTilted() {
        val m = encode(uri)
        val n = m.size
        val s = 5.0
        val side = ((n + 8) * s * 1.6).toInt()
        // поворот на 90°
        var lum = render(m, s, side, side) { u, v -> (n - v + 4) * s + 40 to (u + 4) * s + 40 }
        assertEquals(uri, Qr.decode(lum, side, side))
        // наклон 20° (как фото с телефона, снятое криво)
        val a = Math.toRadians(20.0); val c = side / 2.0
        lum = render(m, s, side, side) { u, v ->
            val x = (u - n / 2.0) * s; val y = (v - n / 2.0) * s
            c + x * kotlin.math.cos(a) - y * kotlin.math.sin(a) to c + x * kotlin.math.sin(a) + y * kotlin.math.cos(a)
        }
        assertEquals(uri, Qr.decode(lum, side, side))
        // перспектива: верх на 5 % уже низа (телефон чуть наклонён к экрану; сканер держит до ~5–7 %, как и ПК-версия)
        lum = render(m, s, side, side) { u, v ->
            val k = 0.95 + 0.05 * v / n
            c + (u - n / 2.0) * s * k to 60 + v * s
        }
        assertEquals(uri, Qr.decode(lum, side, side))
        // светлый код на тёмном (тёмная тема сайта)
        val (plain, w, h) = image(m)
        val inv = ByteArray(plain.size) { (255 - (plain[it].toInt() and 0xFF)).toByte() }
        assertEquals(uri, Qr.decode(inv, w, h))
    }

    @Test fun decodesNoisyLowContrastPhoto() {
        val (plain, w, h) = image(encode(uri), 5)
        val rnd = Random(7)
        // серый фон, слабый контраст, шум и градиент освещения — как снимок экрана камерой
        val photo = ByteArray(plain.size) { i ->
            val dark = (plain[i].toInt() and 0xFF) < 128
            val light = 150 + (i % w) * 60 / w
            ((if (dark) 70 else light) + rnd.nextInt(-25, 26)).coerceIn(0, 255).toByte()
        }
        assertEquals(uri, Qr.decode(photo, w, h))
    }

    @Test fun damagedCodeIsCorrected() {
        val m = encode(uri, ecl = 2)
        // портим несколько модулей данных (Q исправляет до ~25 %)
        val rnd = Random(3)
        val func = Qr.functionMask((m.size - 17) / 4)
        var done = 0
        while (done < 12) {
            val x = rnd.nextInt(m.size); val y = rnd.nextInt(m.size)
            if (!func[y][x]) { m[y][x] = !m[y][x]; done++ }
        }
        val (lum, w, h) = image(m)
        assertEquals(uri, Qr.decode(lum, w, h))
    }

    @Test fun noCodeGivesNull() {
        val rnd = Random(1)
        val w = 300; val h = 200
        assertNull(Qr.decode(ByteArray(w * h) { rnd.nextInt(256).toByte() }, w, h))
        assertNull(Qr.decode(ByteArray(w * h) { 0xFF.toByte() }, w, h))
    }

    @Test fun scannedUriBecomesTotp() {
        val (lum, w, h) = image(encode(uri))
        val p = Totp.parse(Qr.decode(lum, w, h))!!
        assertEquals("Binance", p.issuer); assertEquals("Binance:me@mail.com", p.label); assertEquals("JBSWY3DPEHPK3PXP", p.secret)
    }
}
