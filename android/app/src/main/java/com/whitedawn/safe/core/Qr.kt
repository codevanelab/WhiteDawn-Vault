// WhiteDawn Vault (Android) — сканер QR-кодов: своя реализация без библиотек, повторяет Qr.cs Windows-версии.
// Поиск трёх «глазков», выравнивание перспективы, формат и версия, коррекция ошибок Рида — Соломона, разбор данных.
package com.whitedawn.safe.core

import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.nio.ByteBuffer
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sqrt

object Qr {
    /**
     * Яркость пикселей (0–255), ширина, высота → текст QR-кода или null.
     * thorough = false — без медианного сглаживания (кадры камеры: следующий кадр придёт через долю секунды).
     */
    fun decode(lum: ByteArray, w: Int, h: Int, thorough: Boolean = true): String? {
        for (bin in listOf(adaptive(lum, w, h), otsu(lum, w, h)))
            for (invert in listOf(false, true)) {
                val b = if (invert) BooleanArray(bin.size) { !bin[it] } else bin
                decodeBinary(b, w, h)?.let { return it }
            }
        if (!thorough) return null
        // фото с шумом: сглаживаем медианой 3×3 и пробуем ещё раз
        val smooth = median3(lum, w, h)
        for (bin in listOf(adaptive(smooth, w, h), otsu(smooth, w, h))) decodeBinary(bin, w, h)?.let { return it }
        return null
    }

    private fun median3(lum: ByteArray, w: Int, h: Int): ByteArray {
        val r = ByteArray(lum.size)
        val win = IntArray(9)
        for (y in 0 until h) for (x in 0 until w) {
            var k = 0
            for (dy in -1..1) for (dx in -1..1) {
                val yy = max(0, min(h - 1, y + dy)); val xx = max(0, min(w - 1, x + dx))
                win[k++] = lum[yy * w + xx].toInt() and 0xFF
            }
            win.sort()
            r[y * w + x] = win[4].toByte()
        }
        return r
    }

    // ───── бинаризация
    private fun otsu(lum: ByteArray, w: Int, h: Int): BooleanArray {
        val hist = IntArray(256)
        for (v in lum) hist[v.toInt() and 0xFF]++
        val total = lum.size.toLong()
        var sum = 0L
        for (i in 0 until 256) sum += i.toLong() * hist[i]
        var sumB = 0L; var wB = 0L; var best = -1.0; var thr = 128
        for (t in 0 until 256) {
            wB += hist[t]; if (wB == 0L) continue
            val wF = total - wB; if (wF == 0L) break
            sumB += t.toLong() * hist[t]
            val mB = sumB.toDouble() / wB; val mF = (sum - sumB).toDouble() / wF
            val between = wB.toDouble() * wF * (mB - mF) * (mB - mF)
            if (between > best) { best = between; thr = t }
        }
        return BooleanArray(lum.size) { (lum[it].toInt() and 0xFF) <= thr }
    }

    private fun adaptive(lum: ByteArray, w: Int, h: Int): BooleanArray {
        val B = 8
        val bw = (w + B - 1) / B; val bh = (h + B - 1) / B
        val bp = Array(bh) { IntArray(bw) }
        for (by in 0 until bh) for (bx in 0 until bw) {
            var sum = 0; var n = 0; var mn = 255; var mx = 0
            for (y in by * B until min(h, by * B + B)) for (x in bx * B until min(w, bx * B + B)) {
                val v = lum[y * w + x].toInt() and 0xFF; sum += v; n++
                if (v < mn) mn = v; if (v > mx) mx = v
            }
            var avg = sum / max(1, n)
            if (mx - mn <= 24) {
                avg = mn / 2
                if (by > 0 && bx > 0) {
                    val nb = (bp[by - 1][bx] + 2 * bp[by][bx - 1] + bp[by - 1][bx - 1]) / 4
                    if (mn < nb) avg = nb
                }
            }
            bp[by][bx] = avg
        }
        val r = BooleanArray(lum.size)
        for (by in 0 until bh) for (bx in 0 until bw) {
            var sum = 0; var n = 0
            for (dy in -2..2) for (dx in -2..2) {
                val yy = max(0, min(bh - 1, by + dy)); val xx = max(0, min(bw - 1, bx + dx))
                sum += bp[yy][xx]; n++
            }
            val t = sum / n
            for (y in by * B until min(h, by * B + B)) for (x in bx * B until min(w, bx * B + B)) r[y * w + x] = (lum[y * w + x].toInt() and 0xFF) <= t
        }
        return r
    }

    // ───── поиск «глазков» (1:1:3:1:1)
    private class Finder(var x: Double, var y: Double, var size: Double, var count: Int)

    private fun ratio(s: IntArray): Boolean {
        var total = 0
        for (i in 0 until 5) { if (s[i] == 0) return false; total += s[i] }
        if (total < 7) return false
        val m = total / 7.0; val v = m / 1.6
        return abs(m - s[0]) < v && abs(m - s[1]) < v && abs(3 * m - s[2]) < 3 * v && abs(m - s[3]) < v && abs(m - s[4]) < v
    }

    private fun inside(x: Int, y: Int, w: Int, h: Int) = x >= 0 && y >= 0 && x < w && y < h

    private fun crossCheck(b: BooleanArray, w: Int, h: Int, cx: Double, cy: Double, dx: Int, dy: Int, maxCount: Int, originalTotal: Int): Double {
        val s = IntArray(5)
        val x = cx.toInt(); val y = cy.toInt()
        fun black(px: Int, py: Int) = px >= 0 && py >= 0 && px < w && py < h && b[py * w + px]
        var i = 0
        while (black(x - i * dx, y - i * dy)) { s[2]++; i++ }
        if (!inside(x - i * dx, y - i * dy, w, h)) return Double.NaN
        while (inside(x - i * dx, y - i * dy, w, h) && !black(x - i * dx, y - i * dy) && s[1] <= maxCount) { s[1]++; i++ }
        if (!inside(x - i * dx, y - i * dy, w, h) || s[1] > maxCount) return Double.NaN
        while (black(x - i * dx, y - i * dy) && s[0] <= maxCount) { s[0]++; i++ }
        if (s[0] > maxCount) return Double.NaN
        i = 1
        while (black(x + i * dx, y + i * dy)) { s[2]++; i++ }
        if (!inside(x + i * dx, y + i * dy, w, h)) return Double.NaN
        while (inside(x + i * dx, y + i * dy, w, h) && !black(x + i * dx, y + i * dy) && s[3] < maxCount) { s[3]++; i++ }
        if (!inside(x + i * dx, y + i * dy, w, h) || s[3] >= maxCount) return Double.NaN
        while (black(x + i * dx, y + i * dy) && s[4] < maxCount) { s[4]++; i++ }
        if (s[4] >= maxCount) return Double.NaN
        val total = s.sum()
        if (5 * abs(total - originalTotal) >= 2 * originalTotal) return Double.NaN
        if (!ratio(s)) return Double.NaN
        // центр вдоль направления: конец − s4 − s3 − s2/2
        val end = i.toDouble()
        return end - s[4] - s[3] - s[2] / 2.0
    }

    private fun findFinders(b: BooleanArray, w: Int, h: Int): MutableList<Finder> {
        val found = mutableListOf<Finder>()
        val s = IntArray(5)
        fun handle(row: Int, endX: Int) {
            val total = s.sum()
            var cx = endX - s[4] - s[3] - s[2] / 2.0
            val off = crossCheck(b, w, h, cx, row.toDouble(), 0, 1, s[2], total)
            if (off.isNaN()) return
            val cy = row + off
            val offX = crossCheck(b, w, h, cx, cy, 1, 0, s[2], total)
            if (offX.isNaN()) return
            cx = cx.toInt() + offX
            val size = total / 7.0
            for (f in found)
                if (abs(cy - f.y) <= size && abs(cx - f.x) <= size && (abs(size - f.size) <= 1 || abs(size - f.size) <= f.size * 0.3)) {
                    f.x = (f.x * f.count + cx) / (f.count + 1); f.y = (f.y * f.count + cy) / (f.count + 1)
                    f.size = (f.size * f.count + size) / (f.count + 1); f.count++
                    return
                }
            found.add(Finder(cx, cy, size, 1))
        }
        for (y in 0 until h) {
            s.fill(0)
            var state = 0
            for (x in 0 until w) {
                if (b[y * w + x]) {
                    if ((state and 1) == 1) state++
                    s[state]++
                } else if ((state and 1) == 0) {
                    if (state == 4) {
                        if (ratio(s)) handle(y, x)
                        s[0] = s[2]; s[1] = s[3]; s[2] = s[4]; s[3] = 1; s[4] = 0; state = 3
                    } else s[++state]++
                } else s[state]++
            }
            if (state == 4 && ratio(s)) handle(y, w)
        }
        return found
    }

    // ───── геометрия
    private data class P(val x: Double, val y: Double)

    private fun d(a: Finder, b: Finder) = sqrt((a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y))

    private fun triples(f: List<Finder>): List<Array<Finder>> {
        val c = f.sortedByDescending { it.count }.take(14)
        val list = mutableListOf<Pair<Double, Array<Finder>>>()
        for (i in c.indices) for (j in i + 1 until c.size) for (k in j + 1 until c.size) {
            val t = arrayOf(c[i], c[j], c[k])
            val mn = t.minOf { it.size }; val mx = t.maxOf { it.size }
            if (mx > mn * 1.6) continue
            val dd = doubleArrayOf(d(t[0], t[1]), d(t[1], t[2]), d(t[0], t[2])).sorted()
            if (dd[0] < 8 * mn) continue
            val right = abs(dd[2] * dd[2] - dd[0] * dd[0] - dd[1] * dd[1]) / (dd[2] * dd[2])
            val iso = abs(dd[0] - dd[1]) / dd[1]
            if (right > 0.4 || iso > 0.5) continue
            list.add((right + iso + (mx - mn) / mx) to t)
        }
        return list.sortedBy { it.first }.take(6).map { it.second }
    }

    /** Перспективное преобразование «квадрат модулей → четырёхугольник на картинке». */
    private class Persp(
        val a11: Double, val a12: Double, val a13: Double,
        val a21: Double, val a22: Double, val a23: Double,
        val a31: Double, val a32: Double, val a33: Double,
    ) {
        fun adjoint() = Persp(
            a11 = a22 * a33 - a23 * a32, a21 = a23 * a31 - a21 * a33, a31 = a21 * a32 - a22 * a31,
            a12 = a13 * a32 - a12 * a33, a22 = a11 * a33 - a13 * a31, a32 = a12 * a31 - a11 * a32,
            a13 = a12 * a23 - a13 * a22, a23 = a13 * a21 - a11 * a23, a33 = a11 * a22 - a12 * a21,
        )

        fun times(o: Persp) = Persp(
            a11 = a11 * o.a11 + a21 * o.a12 + a31 * o.a13, a21 = a11 * o.a21 + a21 * o.a22 + a31 * o.a23, a31 = a11 * o.a31 + a21 * o.a32 + a31 * o.a33,
            a12 = a12 * o.a11 + a22 * o.a12 + a32 * o.a13, a22 = a12 * o.a21 + a22 * o.a22 + a32 * o.a23, a32 = a12 * o.a31 + a22 * o.a32 + a32 * o.a33,
            a13 = a13 * o.a11 + a23 * o.a12 + a33 * o.a13, a23 = a13 * o.a21 + a23 * o.a22 + a33 * o.a23, a33 = a13 * o.a31 + a23 * o.a32 + a33 * o.a33,
        )

        fun map(x: Double, y: Double): P {
            val den = a13 * x + a23 * y + a33
            return P((a11 * x + a21 * y + a31) / den, (a12 * x + a22 * y + a32) / den)
        }

        companion object {
            fun squareToQuad(x0: Double, y0: Double, x1: Double, y1: Double, x2: Double, y2: Double, x3: Double, y3: Double): Persp {
                val dx3 = x0 - x1 + x2 - x3; val dy3 = y0 - y1 + y2 - y3
                if (abs(dx3) < 1e-9 && abs(dy3) < 1e-9)
                    return Persp(a11 = x1 - x0, a21 = x2 - x1, a31 = x0, a12 = y1 - y0, a22 = y2 - y1, a32 = y0, a13 = 0.0, a23 = 0.0, a33 = 1.0)
                val dx1 = x1 - x2; val dx2 = x3 - x2; val dy1 = y1 - y2; val dy2 = y3 - y2
                val den = dx1 * dy2 - dx2 * dy1
                val a13 = (dx3 * dy2 - dx2 * dy3) / den; val a23 = (dx1 * dy3 - dx3 * dy1) / den
                return Persp(
                    a11 = x1 - x0 + a13 * x1, a21 = x3 - x0 + a23 * x3, a31 = x0,
                    a12 = y1 - y0 + a13 * y1, a22 = y3 - y0 + a23 * y3, a32 = y0,
                    a13 = a13, a23 = a23, a33 = 1.0,
                )
            }

            fun quadToQuad(from: Array<P>, to: Array<P>): Persp {
                val q2s = squareToQuad(from[0].x, from[0].y, from[1].x, from[1].y, from[2].x, from[2].y, from[3].x, from[3].y).adjoint()
                val s2q = squareToQuad(to[0].x, to[0].y, to[1].x, to[1].y, to[2].x, to[2].y, to[3].x, to[3].y)
                return s2q.times(q2s)
            }
        }
    }

    private fun decodeBinary(b: BooleanArray, w: Int, h: Int): String? {
        val finders = findFinders(b, w, h)
        if (finders.size < 3) return null
        for (t in triples(finders)) {
            // порядок: верхний левый — напротив самой длинной стороны
            val d01 = d(t[0], t[1]); val d12 = d(t[1], t[2]); val d02 = d(t[0], t[2])
            val tl: Finder; val a: Finder; val c: Finder
            if (d12 >= d01 && d12 >= d02) { tl = t[0]; a = t[1]; c = t[2] }
            else if (d02 >= d01 && d02 >= d12) { tl = t[1]; a = t[0]; c = t[2] }
            else { tl = t[2]; a = t[0]; c = t[1] }
            val cross = (c.x - tl.x) * (a.y - tl.y) - (c.y - tl.y) * (a.x - tl.x)
            val tr: Finder; val bl: Finder
            if (cross < 0) { tr = a; bl = c } else { tr = c; bl = a }
            val module = (tl.size + tr.size + bl.size) / 3
            var est = ((d(tl, tr) + d(tl, bl)) / 2 / module).roundToInt() + 7
            when (est and 3) { 0 -> est++; 2 -> est--; 3 -> est -= 2 }
            for (dim in intArrayOf(est, est + 4, est - 4)) {
                if (dim < 21 || dim > 177) continue
                sample(b, w, h, tl, tr, bl, dim, module)?.let { return it }
            }
        }
        return null
    }

    private fun sample(b: BooleanArray, w: Int, h: Int, tl: Finder, tr: Finder, bl: Finder, dim: Int, module: Double): String? {
        val ptl = P(tl.x, tl.y); val ptr = P(tr.x, tr.y); val pbl = P(bl.x, bl.y)
        var pbr = P(tr.x - tl.x + bl.x, tr.y - tl.y + bl.y)
        var brModule = dim - 3.5
        val version = (dim - 17) / 4
        if (version >= 2) {
            // выравнивающий узор у правого нижнего угла — уточняет перспективу
            val corr = 1.0 - 3.0 / (dim - 7)
            val est = P(tl.x + corr * (pbr.x - tl.x), tl.y + corr * (pbr.y - tl.y))
            val ux = P((tr.x - tl.x) / (dim - 7), (tr.y - tl.y) / (dim - 7))
            val uy = P((bl.x - tl.x) / (dim - 7), (bl.y - tl.y) / (dim - 7))
            findAlignment(b, w, h, est, ux, uy, module)?.let { pbr = it; brModule = dim - 6.5 }
        }
        val from = arrayOf(P(3.5, 3.5), P(dim - 3.5, 3.5), P(brModule, brModule), P(3.5, dim - 3.5))
        val to = arrayOf(ptl, ptr, pbr, pbl)
        val map = Persp.quadToQuad(from, to)
        val m = Array(dim) { BooleanArray(dim) }
        for (y in 0 until dim) for (x in 0 until dim) {
            val p = map.map(x + 0.5, y + 0.5)
            var px = p.x.toInt(); var py = p.y.toInt()
            if (px < -1 || py < -1 || px > w || py > h) return null
            px = max(0, min(w - 1, px)); py = max(0, min(h - 1, py))
            m[y][x] = b[py * w + px]
        }
        decodeMatrix(m, dim)?.let { return it }
        // зеркальный код (редко, но бывает при съёмке с экрана через зеркало)
        val t = Array(dim) { y -> BooleanArray(dim) { x -> m[x][y] } }
        return decodeMatrix(t, dim)
    }

    private fun findAlignment(b: BooleanArray, w: Int, h: Int, est: P, ux: P, uy: P, module: Double): P? {
        fun at(x: Double, y: Double): Boolean {
            val px = x.toInt(); val py = y.toInt()
            return px >= 0 && py >= 0 && px < w && py < h && b[py * w + px]
        }
        fun score(cx: Double, cy: Double): Int {
            var s = 0
            for (j in -2..2) for (i in -2..2) {
                val want = max(abs(i), abs(j)) != 1
                if (at(cx + i * ux.x + j * uy.x, cy + i * ux.y + j * uy.y) == want) s++
            }
            return s
        }
        val radius = ceil(module * 8).toInt()
        var best = -1; var bestP = est
        val step = max(1, (module / 3).toInt())
        var dy = -radius
        while (dy <= radius) {
            var dx = -radius
            while (dx <= radius) {
                val cx = est.x + dx; val cy = est.y + dy
                val sc = score(cx, cy)
                if (sc > best || (sc == best && dx * dx + dy * dy < (bestP.x - est.x) * (bestP.x - est.x) + (bestP.y - est.y) * (bestP.y - est.y))) {
                    best = sc; bestP = P(cx, cy)
                }
                dx += step
            }
            dy += step
        }
        if (best < 23) return null
        // уточняем центр: среднее всех лучших положений рядом
        var sx = 0.0; var sy = 0.0; var n = 0
        for (ddy in -step * 2..step * 2) for (ddx in -step * 2..step * 2) {
            val cx = bestP.x + ddx; val cy = bestP.y + ddy
            if (score(cx, cy) >= best) { sx += cx; sy += cy; n++ }
        }
        return if (n > 0) P(sx / n + 0.5, sy / n + 0.5) else bestP
    }

    // ───── чтение матрицы модулей
    internal val ECC_PER_BLOCK = arrayOf(
        intArrayOf(-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
        intArrayOf(-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
        intArrayOf(-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
        intArrayOf(-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    )
    internal val NUM_BLOCKS = arrayOf(
        intArrayOf(-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
        intArrayOf(-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),
        intArrayOf(-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
        intArrayOf(-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
    )

    internal fun rawDataModules(ver: Int): Int {
        var r = (16 * ver + 128) * ver + 64
        if (ver >= 2) {
            val n = ver / 7 + 2
            r -= (25 * n - 10) * n - 55
            if (ver >= 7) r -= 36
        }
        return r
    }

    internal fun alignPositions(ver: Int): IntArray {
        if (ver == 1) return IntArray(0)
        val n = ver / 7 + 2
        val step = if (ver == 32) 26 else (ver * 4 + n * 2 + 1) / (n * 2 - 2) * 2
        val r = IntArray(n)
        r[0] = 6
        var pos = ver * 4 + 10
        for (i in n - 1 downTo 1) { r[i] = pos; pos -= step }
        return r
    }

    internal fun bch(data: Int, poly: Int, dataBits: Int, totalBits: Int): Int {
        var rem = data shl (totalBits - dataBits)
        for (i in totalBits - 1 downTo totalBits - dataBits)
            if (((rem shr i) and 1) != 0) rem = rem xor (poly shl (i - (totalBits - dataBits)))
        return (data shl (totalBits - dataBits)) or rem
    }

    internal fun functionMask(ver: Int): Array<BooleanArray> {
        val size = ver * 4 + 17
        val f = Array(size) { BooleanArray(size) }
        fun rect(x0: Int, y0: Int, ww: Int, hh: Int) {
            for (y in y0 until y0 + hh) for (x in x0 until x0 + ww) if (x >= 0 && y >= 0 && x < size && y < size) f[y][x] = true
        }
        rect(0, 0, 9, 9); rect(size - 8, 0, 8, 9); rect(0, size - 8, 9, 8)
        rect(6, 0, 1, size); rect(0, 6, size, 1)
        val al = alignPositions(ver)
        for (i in al.indices) for (j in al.indices) {
            if ((i == 0 && j == 0) || (i == 0 && j == al.size - 1) || (i == al.size - 1 && j == 0)) continue
            rect(al[i] - 2, al[j] - 2, 5, 5)
        }
        if (ver >= 7) { rect(size - 11, 0, 3, 6); rect(0, size - 11, 6, 3) }
        return f
    }

    private fun decodeMatrix(m: Array<BooleanArray>, dim: Int): String? {
        val size = dim
        // формат: две копии, ближайший из 32 допустимых кодов
        var f1 = 0; var f2 = 0
        for (i in 0..5) if (m[i][8]) f1 = f1 or (1 shl i)
        if (m[7][8]) f1 = f1 or (1 shl 6)
        if (m[8][8]) f1 = f1 or (1 shl 7)
        if (m[8][7]) f1 = f1 or (1 shl 8)
        for (i in 9 until 15) if (m[8][14 - i]) f1 = f1 or (1 shl i)
        for (i in 0 until 8) if (m[8][size - 1 - i]) f2 = f2 or (1 shl i)
        for (i in 8 until 15) if (m[size - 15 + i][8]) f2 = f2 or (1 shl i)
        var bestFmt = -1; var bestDist = 99
        for (dd in 0 until 32) {
            val code = bch(dd, 0x537, 5, 15) xor 0x5412
            val dist = min(Integer.bitCount(code xor f1), Integer.bitCount(code xor f2))
            if (dist < bestDist) { bestDist = dist; bestFmt = dd }
        }
        if (bestDist > 3) return null
        val eclBits = bestFmt shr 3; val mask = bestFmt and 7
        val ecl = when (eclBits) { 1 -> 0; 0 -> 1; 3 -> 2; else -> 3 }   // L M Q H

        val ver = (size - 17) / 4
        if (ver >= 7) {
            var v1 = 0; var v2 = 0
            for (i in 0 until 18) {
                val a = size - 11 + i % 3; val bb = i / 3
                if (m[bb][a]) v1 = v1 or (1 shl i)
                if (m[a][bb]) v2 = v2 or (1 shl i)
            }
            var bestV = -1; var bd = 99
            for (v in 7..40) {
                val code = bch(v, 0x1F25, 6, 18)
                val dist = min(Integer.bitCount(code xor v1), Integer.bitCount(code xor v2))
                if (dist < bd) { bd = dist; bestV = v }
            }
            if (bd <= 3 && bestV != ver) return null   // размер не совпал с версией — пробуем другую оценку
        }
        if (ver < 1 || ver > 40) return null

        val func = functionMask(ver)
        val raw = rawDataModules(ver) / 8
        val bytes = ByteArray(raw)
        var bit = 0
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) for (j in 0 until 2) {
                val x = right - j
                val upward = ((right + 1) and 2) == 0
                val y = if (upward) size - 1 - vert else vert
                if (func[y][x] || bit >= raw * 8) continue
                val v = m[y][x] xor maskBit(mask, x, y)
                if (v) bytes[bit shr 3] = (bytes[bit shr 3].toInt() or (0x80 ushr (bit and 7))).toByte()
                bit++
            }
            right -= 2
        }

        // разбор блоков и исправление ошибок
        val numBlocks = NUM_BLOCKS[ecl][ver]; val eccLen = ECC_PER_BLOCK[ecl][ver]
        val shortLen = raw / numBlocks; val numShort = numBlocks - raw % numBlocks
        val dataLens = IntArray(numBlocks) { shortLen - eccLen + (if (it < numShort) 0 else 1) }
        val blocks = Array(numBlocks) { ByteArray(dataLens[it] + eccLen) }
        var k = 0
        val maxData = dataLens.max()
        for (i in 0 until maxData) for (j in 0 until numBlocks) if (i < dataLens[j]) blocks[j][i] = bytes[k++]
        for (i in 0 until eccLen) for (j in 0 until numBlocks) blocks[j][dataLens[j] + i] = bytes[k++]
        val data = java.io.ByteArrayOutputStream()
        for (j in 0 until numBlocks) {
            if (!ReedSolomon.correct(blocks[j], eccLen)) return null
            data.write(blocks[j], 0, dataLens[j])
        }
        return parseData(data.toByteArray(), ver)
    }

    internal fun maskBit(mask: Int, x: Int, y: Int): Boolean = when (mask) {
        0 -> (x + y) % 2 == 0
        1 -> y % 2 == 0
        2 -> x % 3 == 0
        3 -> (x + y) % 3 == 0
        4 -> (x / 3 + y / 2) % 2 == 0
        5 -> x * y % 2 + x * y % 3 == 0
        6 -> (x * y % 2 + x * y % 3) % 2 == 0
        else -> ((x + y) % 2 + x * y % 3) % 2 == 0
    }

    private class OutOfBits : Exception()

    private fun parseData(d: ByteArray, ver: Int): String? {
        var pos = 0
        fun read(n: Int): Int {
            var v = 0
            for (i in 0 until n) {
                if (pos >= d.size * 8) throw OutOfBits()
                v = (v shl 1) or ((d[pos shr 3].toInt() shr (7 - (pos and 7))) and 1)
                pos++
            }
            return v
        }
        val bytes = java.io.ByteArrayOutputStream()
        val text = StringBuilder()
        fun flush() {
            if (bytes.size() == 0) return
            text.append(decodeBytes(bytes.toByteArray()))
            bytes.reset()
        }
        val alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
        val g = if (ver <= 9) 0 else if (ver <= 26) 1 else 2
        try {
            while (d.size * 8 - pos >= 4) {
                val mode = read(4)
                if (mode == 0) break
                when (mode) {
                    7 -> {   // ECI — кодировку берём UTF-8
                        val first = read(8)
                        if ((first and 0x80) != 0) read(if ((first and 0x40) != 0) 16 else 8)
                    }
                    1 -> {
                        flush()
                        var count = read(intArrayOf(10, 12, 14)[g])
                        while (count >= 3) { text.append("%03d".format(read(10))); count -= 3 }
                        if (count == 2) text.append("%02d".format(read(7)))
                        else if (count == 1) text.append(read(4).toString())
                    }
                    2 -> {
                        flush()
                        var count = read(intArrayOf(9, 11, 13)[g])
                        while (count >= 2) { val v = read(11); text.append(alnum[v / 45]).append(alnum[v % 45]); count -= 2 }
                        if (count == 1) text.append(alnum[read(6)])
                    }
                    4 -> {
                        val count = read(intArrayOf(8, 16, 16)[g])
                        for (i in 0 until count) bytes.write(read(8))
                    }
                    8 -> {
                        // Kanji: 13 бит → Shift_JIS. Так многие генераторы кодируют и кириллицу.
                        flush()
                        val count = read(intArrayOf(8, 10, 12)[g])
                        val sj = ByteArray(count * 2)
                        for (i in 0 until count) {
                            val v = read(13)
                            var a = ((v / 0xC0) shl 8) or (v % 0xC0)
                            a += if (a < 0x1F00) 0x8140 else 0xC140
                            sj[2 * i] = (a shr 8).toByte(); sj[2 * i + 1] = a.toByte()
                        }
                        text.append(String(sj, Charset.forName("Shift_JIS")))
                    }
                    else -> return null
                }
            }
        } catch (e: OutOfBits) { }
        flush()
        return if (text.isNotEmpty()) text.toString() else null
    }

    private fun strict(arr: ByteArray, cs: String): String? = try {
        Charset.forName(cs).newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(arr)).toString()
    } catch (e: Exception) { null }

    /** Кодировка байтов QR неизвестна: UTF-8 (телефоны), Shift_JIS (некоторые генераторы кладут так кириллицу), Windows-1251, латиница. */
    private fun decodeBytes(arr: ByteArray): String {
        if (arr.all { it >= 0 }) return String(arr, Charsets.US_ASCII)
        strict(arr, "UTF-8")?.let { return it }
        strict(arr, "Shift_JIS")?.let { sj -> if (sj.any { (it in 'А'..'я') || it == 'Ё' || it == 'ё' || (it in '぀'..'鿿') }) return sj }
        val high = arr.count { (it.toInt() and 0xFF) >= 0x80 }
        if (arr.count { (it.toInt() and 0xFF) >= 0xC0 } * 2 >= high) return String(arr, Charset.forName("windows-1251"))
        return String(arr, Charsets.ISO_8859_1)
    }
}

/** Коды Рида — Соломона над GF(256) (полином 0x11D): исправление ошибок в блоках QR. */
object ReedSolomon {
    internal val EXP = IntArray(512)
    internal val LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) { EXP[i] = x; LOG[x] = i; x = x shl 1; if ((x and 0x100) != 0) x = x xor 0x11D }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    internal fun mul(a: Int, b: Int) = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]
    private fun div(a: Int, b: Int) = if (a == 0) 0 else EXP[(LOG[a] + 255 - LOG[b]) % 255]

    /** Исправляет блок на месте (данные + ecc байт); false — ошибок больше, чем можно исправить. */
    fun correct(c: ByteArray, nsym: Int): Boolean {
        val n = c.size
        val S = IntArray(nsym)
        var any = false
        for (j in 0 until nsym) {
            var s = 0
            for (i in 0 until n) s = mul(s, EXP[j]) xor (c[i].toInt() and 0xFF)
            S[j] = s
            if (s != 0) any = true
        }
        if (!any) return true

        // Берлекэмп — Мэсси: многочлен локаторов ошибок
        var C = IntArray(nsym + 1); var B = IntArray(nsym + 1)
        C[0] = 1; B[0] = 1
        var L = 0; var m = 1; var bb = 1
        for (r in 0 until nsym) {
            var dd = S[r]
            for (i in 1..L) dd = dd xor mul(C[i], S[r - i])
            if (dd == 0) { m++; continue }
            val T = C.clone()
            val coef = div(dd, bb)
            var i = 0
            while (i + m <= nsym) { C[i + m] = C[i + m] xor mul(coef, B[i]); i++ }
            if (2 * L <= r) { L = r + 1 - L; B = T; bb = dd; m = 1 } else m++
        }
        if (2 * L > nsym) return false

        // поиск корней (Чень): позиция i от конца — корень α^(−i)
        val positions = mutableListOf<Int>()
        for (i in 0 until n) {
            val xinv = EXP[(255 - i) % 255]
            var v = 0; var p = 1
            for (k in 0..L) { v = v xor mul(C[k], p); p = mul(p, xinv) }
            if (v == 0) positions.add(i)
        }
        if (positions.size != L) return false

        // Форни: величины ошибок
        val omega = IntArray(nsym)
        for (i in 0 until nsym) {
            var v = 0
            for (k in 0..min(i, L)) v = v xor mul(C[k], S[i - k])
            omega[i] = v
        }
        for (i in positions) {
            val X = EXP[i]; val xinv = EXP[(255 - i) % 255]
            var num = 0; var p = 1
            for (k in 0 until nsym) { num = num xor mul(omega[k], p); p = mul(p, xinv) }
            var den = 0; p = 1
            var k = 1
            while (k <= L) { den = den xor mul(C[k], p); p = mul(p, mul(xinv, xinv)); k += 2 }
            if (den == 0) return false
            val e = mul(X, div(num, den))
            c[n - 1 - i] = (c[n - 1 - i].toInt() xor e).toByte()
        }
        // повторная проверка
        for (j in 0 until nsym) {
            var s = 0
            for (i in 0 until n) s = mul(s, EXP[j]) xor (c[i].toInt() and 0xFF)
            if (s != 0) return false
        }
        return true
    }
}
