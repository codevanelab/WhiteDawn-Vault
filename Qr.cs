// WhiteDawn Vault — сканер QR-кодов с картинки (своя реализация: в Windows нет встроенного).
// Поиск трёх «глазков», выравнивание перспективы, формат и версия, коррекция ошибок Рида — Соломона, разбор данных.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace WhiteDawnSafe
{
    public static class Qr
    {
        /// <summary>Яркость пикселей (0–255), ширина, высота → текст QR-кода или null.</summary>
        public static string Decode(byte[] lum, int w, int h)
        {
            foreach (var bin in new[] { Adaptive(lum, w, h), Otsu(lum, w, h) })
                foreach (bool invert in new[] { false, true })
                {
                    bool[] b = bin;
                    if (invert) b = b.Select(x => !x).ToArray();
                    string r = DecodeBinary(b, w, h);
                    if (r != null) return r;
                }
            // фото с шумом: сглаживаем медианой 3×3 и пробуем ещё раз
            var smooth = Median3(lum, w, h);
            foreach (var bin in new[] { Adaptive(smooth, w, h), Otsu(smooth, w, h) })
            {
                string r = DecodeBinary(bin, w, h);
                if (r != null) return r;
            }
            return null;
        }

        static byte[] Median3(byte[] lum, int w, int h)
        {
            var r = new byte[lum.Length];
            var win = new byte[9];
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                {
                    int k = 0;
                    for (int dy = -1; dy <= 1; dy++)
                        for (int dx = -1; dx <= 1; dx++)
                        {
                            int yy = Math.Max(0, Math.Min(h - 1, y + dy)), xx = Math.Max(0, Math.Min(w - 1, x + dx));
                            win[k++] = lum[yy * w + xx];
                        }
                    Array.Sort(win);
                    r[y * w + x] = win[4];
                }
            return r;
        }

        // ───── бинаризация
        static bool[] Otsu(byte[] lum, int w, int h)
        {
            var hist = new int[256];
            foreach (byte v in lum) hist[v]++;
            long total = lum.Length, sum = 0;
            for (int i = 0; i < 256; i++) sum += (long)i * hist[i];
            long sumB = 0, wB = 0; double best = -1; int thr = 128;
            for (int t = 0; t < 256; t++)
            {
                wB += hist[t]; if (wB == 0) continue;
                long wF = total - wB; if (wF == 0) break;
                sumB += (long)t * hist[t];
                double mB = (double)sumB / wB, mF = (double)(sum - sumB) / wF;
                double between = (double)wB * wF * (mB - mF) * (mB - mF);
                if (between > best) { best = between; thr = t; }
            }
            var r = new bool[lum.Length];
            for (int i = 0; i < lum.Length; i++) r[i] = lum[i] <= thr;
            return r;
        }

        static bool[] Adaptive(byte[] lum, int w, int h)
        {
            const int B = 8;
            int bw = (w + B - 1) / B, bh = (h + B - 1) / B;
            var bp = new int[bh, bw];
            for (int by = 0; by < bh; by++)
                for (int bx = 0; bx < bw; bx++)
                {
                    int sum = 0, n = 0, mn = 255, mx = 0;
                    for (int y = by * B; y < Math.Min(h, by * B + B); y++)
                        for (int x = bx * B; x < Math.Min(w, bx * B + B); x++)
                        {
                            int v = lum[y * w + x]; sum += v; n++;
                            if (v < mn) mn = v; if (v > mx) mx = v;
                        }
                    int avg = sum / Math.Max(1, n);
                    if (mx - mn <= 24)
                    {
                        avg = mn / 2;
                        if (by > 0 && bx > 0)
                        {
                            int nb = (bp[by - 1, bx] + 2 * bp[by, bx - 1] + bp[by - 1, bx - 1]) / 4;
                            if (mn < nb) avg = nb;
                        }
                    }
                    bp[by, bx] = avg;
                }
            var r = new bool[lum.Length];
            for (int by = 0; by < bh; by++)
                for (int bx = 0; bx < bw; bx++)
                {
                    int sum = 0, n = 0;
                    for (int dy = -2; dy <= 2; dy++)
                        for (int dx = -2; dx <= 2; dx++)
                        {
                            int yy = Math.Max(0, Math.Min(bh - 1, by + dy)), xx = Math.Max(0, Math.Min(bw - 1, bx + dx));
                            sum += bp[yy, xx]; n++;
                        }
                    int t = sum / n;
                    for (int y = by * B; y < Math.Min(h, by * B + B); y++)
                        for (int x = bx * B; x < Math.Min(w, bx * B + B); x++) r[y * w + x] = lum[y * w + x] <= t;
                }
            return r;
        }

        // ───── поиск «глазков» (1:1:3:1:1)
        class Finder { public double X, Y, Size; public int Count; }

        static bool Ratio(int[] s)
        {
            int total = 0;
            for (int i = 0; i < 5; i++) { if (s[i] == 0) return false; total += s[i]; }
            if (total < 7) return false;
            double m = total / 7.0, v = m / 1.6;
            return Math.Abs(m - s[0]) < v && Math.Abs(m - s[1]) < v && Math.Abs(3 * m - s[2]) < 3 * v && Math.Abs(m - s[3]) < v && Math.Abs(m - s[4]) < v;
        }

        static double CrossCheck(bool[] b, int w, int h, double cx, double cy, int dx, int dy, int maxCount, int originalTotal)
        {
            var s = new int[5];
            int x = (int)cx, y = (int)cy;
            Func<int, int, bool> black = (px, py) => px >= 0 && py >= 0 && px < w && py < h && b[py * w + px];
            int i = 0;
            while (black(x - i * dx, y - i * dy)) { s[2]++; i++; }
            if (!In(x - i * dx, y - i * dy, w, h)) return double.NaN;
            while (In(x - i * dx, y - i * dy, w, h) && !black(x - i * dx, y - i * dy) && s[1] <= maxCount) { s[1]++; i++; }
            if (!In(x - i * dx, y - i * dy, w, h) || s[1] > maxCount) return double.NaN;
            while (black(x - i * dx, y - i * dy) && s[0] <= maxCount) { s[0]++; i++; }
            if (s[0] > maxCount) return double.NaN;
            i = 1;
            while (black(x + i * dx, y + i * dy)) { s[2]++; i++; }
            if (!In(x + i * dx, y + i * dy, w, h)) return double.NaN;
            while (In(x + i * dx, y + i * dy, w, h) && !black(x + i * dx, y + i * dy) && s[3] < maxCount) { s[3]++; i++; }
            if (!In(x + i * dx, y + i * dy, w, h) || s[3] >= maxCount) return double.NaN;
            while (black(x + i * dx, y + i * dy) && s[4] < maxCount) { s[4]++; i++; }
            if (s[4] >= maxCount) return double.NaN;
            int total = s.Sum();
            if (5 * Math.Abs(total - originalTotal) >= 2 * originalTotal) return double.NaN;
            if (!Ratio(s)) return double.NaN;
            // центр вдоль направления: конец − s4 − s3 − s2/2
            double end = i;   // исключительный конец узора относительно стартовой точки
            return end - s[4] - s[3] - s[2] / 2.0;
        }

        static bool In(int x, int y, int w, int h) { return x >= 0 && y >= 0 && x < w && y < h; }

        static List<Finder> FindFinders(bool[] b, int w, int h)
        {
            var found = new List<Finder>();
            var s = new int[5];
            Action<int, int> handle = (row, endX) =>
            {
                int total = s.Sum();
                double cx = endX - s[4] - s[3] - s[2] / 2.0;
                double off = CrossCheck(b, w, h, cx, row, 0, 1, s[2], total);
                if (double.IsNaN(off)) return;
                double cy = row + off;
                double offX = CrossCheck(b, w, h, cx, cy, 1, 0, s[2], total);
                if (double.IsNaN(offX)) return;
                cx = (int)cx + offX;
                double size = total / 7.0;
                foreach (var f in found)
                    if (Math.Abs(cy - f.Y) <= size && Math.Abs(cx - f.X) <= size && (Math.Abs(size - f.Size) <= 1 || Math.Abs(size - f.Size) <= f.Size * 0.3))
                    {
                        f.X = (f.X * f.Count + cx) / (f.Count + 1); f.Y = (f.Y * f.Count + cy) / (f.Count + 1);
                        f.Size = (f.Size * f.Count + size) / (f.Count + 1); f.Count++;
                        return;
                    }
                found.Add(new Finder { X = cx, Y = cy, Size = size, Count = 1 });
            };
            for (int y = 0; y < h; y++)
            {
                Array.Clear(s, 0, 5);
                int state = 0;
                for (int x = 0; x < w; x++)
                {
                    if (b[y * w + x])
                    {
                        if ((state & 1) == 1) state++;
                        s[state]++;
                    }
                    else if ((state & 1) == 0)
                    {
                        if (state == 4)
                        {
                            if (Ratio(s)) handle(y, x);
                            s[0] = s[2]; s[1] = s[3]; s[2] = s[4]; s[3] = 1; s[4] = 0; state = 3;
                        }
                        else s[++state]++;
                    }
                    else s[state]++;
                }
                if (state == 4 && Ratio(s)) handle(y, w);
            }
            return found;
        }

        // ───── геометрия
        struct P { public double X, Y; public P(double x, double y) { X = x; Y = y; } }

        static double Dist(P a, P b) { return Math.Sqrt((a.X - b.X) * (a.X - b.X) + (a.Y - b.Y) * (a.Y - b.Y)); }

        static IEnumerable<Finder[]> Triples(List<Finder> f)
        {
            var c = f.OrderByDescending(x => x.Count).Take(14).ToList();
            var list = new List<KeyValuePair<double, Finder[]>>();
            for (int i = 0; i < c.Count; i++)
                for (int j = i + 1; j < c.Count; j++)
                    for (int k = j + 1; k < c.Count; k++)
                    {
                        var t = new[] { c[i], c[j], c[k] };
                        double mn = t.Min(x => x.Size), mx = t.Max(x => x.Size);
                        if (mx > mn * 1.6) continue;
                        var d = new[] { D(t[0], t[1]), D(t[1], t[2]), D(t[0], t[2]) }.OrderBy(x => x).ToArray();
                        if (d[0] < 8 * mn) continue;
                        double right = Math.Abs(d[2] * d[2] - d[0] * d[0] - d[1] * d[1]) / (d[2] * d[2]);
                        double iso = Math.Abs(d[0] - d[1]) / d[1];
                        if (right > 0.4 || iso > 0.5) continue;
                        list.Add(new KeyValuePair<double, Finder[]>(right + iso + (mx - mn) / mx, t));
                    }
            return list.OrderBy(x => x.Key).Take(6).Select(x => x.Value);
        }

        static double D(Finder a, Finder b) { return Math.Sqrt((a.X - b.X) * (a.X - b.X) + (a.Y - b.Y) * (a.Y - b.Y)); }

        /// <summary>Перспективное преобразование «квадрат модулей → четырёхугольник на картинке».</summary>
        class Persp
        {
            double a11, a12, a13, a21, a22, a23, a31, a32, a33;

            static Persp SquareToQuad(double x0, double y0, double x1, double y1, double x2, double y2, double x3, double y3)
            {
                double dx3 = x0 - x1 + x2 - x3, dy3 = y0 - y1 + y2 - y3;
                var p = new Persp();
                if (Math.Abs(dx3) < 1e-9 && Math.Abs(dy3) < 1e-9)
                {
                    p.a11 = x1 - x0; p.a21 = x2 - x1; p.a31 = x0; p.a12 = y1 - y0; p.a22 = y2 - y1; p.a32 = y0; p.a13 = 0; p.a23 = 0; p.a33 = 1;
                }
                else
                {
                    double dx1 = x1 - x2, dx2 = x3 - x2, dy1 = y1 - y2, dy2 = y3 - y2;
                    double den = dx1 * dy2 - dx2 * dy1;
                    double a13 = (dx3 * dy2 - dx2 * dy3) / den, a23 = (dx1 * dy3 - dx3 * dy1) / den;
                    p.a11 = x1 - x0 + a13 * x1; p.a21 = x3 - x0 + a23 * x3; p.a31 = x0;
                    p.a12 = y1 - y0 + a13 * y1; p.a22 = y3 - y0 + a23 * y3; p.a32 = y0;
                    p.a13 = a13; p.a23 = a23; p.a33 = 1;
                }
                return p;
            }

            Persp Adjoint()
            {
                return new Persp
                {
                    a11 = a22 * a33 - a23 * a32, a21 = a23 * a31 - a21 * a33, a31 = a21 * a32 - a22 * a31,
                    a12 = a13 * a32 - a12 * a33, a22 = a11 * a33 - a13 * a31, a32 = a12 * a31 - a11 * a32,
                    a13 = a12 * a23 - a13 * a22, a23 = a13 * a21 - a11 * a23, a33 = a11 * a22 - a12 * a21
                };
            }

            Persp Times(Persp o)
            {
                return new Persp
                {
                    a11 = a11 * o.a11 + a21 * o.a12 + a31 * o.a13, a21 = a11 * o.a21 + a21 * o.a22 + a31 * o.a23, a31 = a11 * o.a31 + a21 * o.a32 + a31 * o.a33,
                    a12 = a12 * o.a11 + a22 * o.a12 + a32 * o.a13, a22 = a12 * o.a21 + a22 * o.a22 + a32 * o.a23, a32 = a12 * o.a31 + a22 * o.a32 + a32 * o.a33,
                    a13 = a13 * o.a11 + a23 * o.a12 + a33 * o.a13, a23 = a13 * o.a21 + a23 * o.a22 + a33 * o.a23, a33 = a13 * o.a31 + a23 * o.a32 + a33 * o.a33
                };
            }

            public static Persp QuadToQuad(P[] from, P[] to)
            {
                var q2s = SquareToQuad(from[0].X, from[0].Y, from[1].X, from[1].Y, from[2].X, from[2].Y, from[3].X, from[3].Y).Adjoint();
                var s2q = SquareToQuad(to[0].X, to[0].Y, to[1].X, to[1].Y, to[2].X, to[2].Y, to[3].X, to[3].Y);
                return s2q.Times(q2s);
            }

            public P Map(double x, double y)
            {
                double den = a13 * x + a23 * y + a33;
                return new P((a11 * x + a21 * y + a31) / den, (a12 * x + a22 * y + a32) / den);
            }
        }

        static string DecodeBinary(bool[] b, int w, int h)
        {
            var finders = FindFinders(b, w, h);
            if (finders.Count < 3) return null;
            foreach (var t in Triples(finders))
            {
                // порядок: верхний левый — напротив самой длинной стороны
                double d01 = D(t[0], t[1]), d12 = D(t[1], t[2]), d02 = D(t[0], t[2]);
                Finder tl, a, c;
                if (d12 >= d01 && d12 >= d02) { tl = t[0]; a = t[1]; c = t[2]; }
                else if (d02 >= d01 && d02 >= d12) { tl = t[1]; a = t[0]; c = t[2]; }
                else { tl = t[2]; a = t[0]; c = t[1]; }
                double cross = (c.X - tl.X) * (a.Y - tl.Y) - (c.Y - tl.Y) * (a.X - tl.X);
                Finder tr, bl;
                if (cross < 0) { tr = a; bl = c; } else { tr = c; bl = a; }
                double module = (tl.Size + tr.Size + bl.Size) / 3;
                int est = (int)Math.Round((D(tl, tr) + D(tl, bl)) / 2 / module) + 7;
                switch (est & 3) { case 0: est++; break; case 2: est--; break; case 3: est -= 2; break; }
                foreach (int dim in new[] { est, est + 4, est - 4 })
                {
                    if (dim < 21 || dim > 177) continue;
                    string r = Sample(b, w, h, tl, tr, bl, dim, module);
                    if (r != null) return r;
                }
            }
            return null;
        }

        static string Sample(bool[] b, int w, int h, Finder tl, Finder tr, Finder bl, int dim, double module)
        {
            var ptl = new P(tl.X, tl.Y); var ptr = new P(tr.X, tr.Y); var pbl = new P(bl.X, bl.Y);
            var pbr = new P(tr.X - tl.X + bl.X, tr.Y - tl.Y + bl.Y);
            double brModule = dim - 3.5;
            int version = (dim - 17) / 4;
            if (version >= 2)
            {
                // выравнивающий узор у правого нижнего угла — уточняет перспективу
                double corr = 1.0 - 3.0 / (dim - 7);
                var est = new P(tl.X + corr * (pbr.X - tl.X), tl.Y + corr * (pbr.Y - tl.Y));
                var ux = new P((tr.X - tl.X) / (dim - 7), (tr.Y - tl.Y) / (dim - 7));
                var uy = new P((bl.X - tl.X) / (dim - 7), (bl.Y - tl.Y) / (dim - 7));
                P? ap = FindAlignment(b, w, h, est, ux, uy, module);
                if (ap.HasValue) { pbr = ap.Value; brModule = dim - 6.5; }
            }
            var from = new[] { new P(3.5, 3.5), new P(dim - 3.5, 3.5), new P(brModule, brModule), new P(3.5, dim - 3.5) };
            var to = new[] { ptl, ptr, pbr, pbl };
            var map = Persp.QuadToQuad(from, to);
            var m = new bool[dim, dim];
            for (int y = 0; y < dim; y++)
                for (int x = 0; x < dim; x++)
                {
                    var p = map.Map(x + 0.5, y + 0.5);
                    int px = (int)p.X, py = (int)p.Y;
                    if (px < -1 || py < -1 || px > w || py > h) return null;
                    px = Math.Max(0, Math.Min(w - 1, px)); py = Math.Max(0, Math.Min(h - 1, py));
                    m[y, x] = b[py * w + px];
                }
            string r = DecodeMatrix(m, dim);
            if (r != null) return r;
            // зеркальный код (редко, но бывает при съёмке с экрана через зеркало)
            var t = new bool[dim, dim];
            for (int y = 0; y < dim; y++) for (int x = 0; x < dim; x++) t[y, x] = m[x, y];
            return DecodeMatrix(t, dim);
        }

        static P? FindAlignment(bool[] b, int w, int h, P est, P ux, P uy, double module)
        {
            Func<double, double, bool> at = (x, y) =>
            {
                int px = (int)x, py = (int)y;
                return px >= 0 && py >= 0 && px < w && py < h && b[py * w + px];
            };
            int radius = (int)Math.Ceiling(module * 8);
            int best = -1; P bestP = est;
            int step = Math.Max(1, (int)(module / 3));
            for (int dy = -radius; dy <= radius; dy += step)
                for (int dx = -radius; dx <= radius; dx += step)
                {
                    double cx = est.X + dx, cy = est.Y + dy;
                    int score = 0;
                    for (int j = -2; j <= 2; j++)
                        for (int i = -2; i <= 2; i++)
                        {
                            bool want = Math.Max(Math.Abs(i), Math.Abs(j)) != 1;
                            if (at(cx + i * ux.X + j * uy.X, cy + i * ux.Y + j * uy.Y) == want) score++;
                        }
                    if (score > best || (score == best && dx * dx + dy * dy < (bestP.X - est.X) * (bestP.X - est.X) + (bestP.Y - est.Y) * (bestP.Y - est.Y)))
                    { best = score; bestP = new P(cx, cy); }
                }
            if (best < 23) return null;
            // уточняем центр: среднее всех лучших положений рядом
            double sx = 0, sy = 0; int n = 0;
            for (int dy = -step * 2; dy <= step * 2; dy++)
                for (int dx = -step * 2; dx <= step * 2; dx++)
                {
                    double cx = bestP.X + dx, cy = bestP.Y + dy;
                    int score = 0;
                    for (int j = -2; j <= 2; j++)
                        for (int i = -2; i <= 2; i++)
                        {
                            bool want = Math.Max(Math.Abs(i), Math.Abs(j)) != 1;
                            if (at(cx + i * ux.X + j * uy.X, cy + i * ux.Y + j * uy.Y) == want) score++;
                        }
                    if (score >= best) { sx += cx; sy += cy; n++; }
                }
            return n > 0 ? new P(sx / n + 0.5, sy / n + 0.5) : bestP;
        }

        // ───── чтение матрицы модулей
        static readonly int[,] EccPerBlock =
        {
            { -1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30 },
            { -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28 },
            { -1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30 },
            { -1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30 },
        };
        static readonly int[,] NumBlocks =
        {
            { -1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25 },
            { -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49 },
            { -1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68 },
            { -1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81 },
        };

        public static int RawDataModules(int ver)
        {
            int r = (16 * ver + 128) * ver + 64;
            if (ver >= 2)
            {
                int n = ver / 7 + 2;
                r -= (25 * n - 10) * n - 55;
                if (ver >= 7) r -= 36;
            }
            return r;
        }

        static int[] AlignPositions(int ver)
        {
            if (ver == 1) return new int[0];
            int n = ver / 7 + 2;
            int step = ver == 32 ? 26 : (ver * 4 + n * 2 + 1) / (n * 2 - 2) * 2;
            var r = new int[n];
            r[0] = 6;
            for (int i = n - 1, pos = ver * 4 + 10; i >= 1; i--, pos -= step) r[i] = pos;
            return r;
        }

        static int Bch(int data, int poly, int dataBits, int totalBits)
        {
            int rem = data << (totalBits - dataBits);
            for (int i = totalBits - 1; i >= totalBits - dataBits; i--)
                if (((rem >> i) & 1) != 0) rem ^= poly << (i - (totalBits - dataBits));
            return (data << (totalBits - dataBits)) | rem;
        }

        static int Popcount(int x) { int c = 0; while (x != 0) { c += x & 1; x >>= 1; } return c; }

        public static bool[,] FunctionMask(int ver)
        {
            int size = ver * 4 + 17;
            var f = new bool[size, size];
            Action<int, int, int, int> rect = (x0, y0, ww, hh) =>
            {
                for (int y = y0; y < y0 + hh; y++) for (int x = x0; x < x0 + ww; x++) if (x >= 0 && y >= 0 && x < size && y < size) f[y, x] = true;
            };
            rect(0, 0, 9, 9); rect(size - 8, 0, 8, 9); rect(0, size - 8, 9, 8);
            rect(6, 0, 1, size); rect(0, 6, size, 1);
            var al = AlignPositions(ver);
            for (int i = 0; i < al.Length; i++)
                for (int j = 0; j < al.Length; j++)
                {
                    if ((i == 0 && j == 0) || (i == 0 && j == al.Length - 1) || (i == al.Length - 1 && j == 0)) continue;
                    rect(al[i] - 2, al[j] - 2, 5, 5);
                }
            if (ver >= 7) { rect(size - 11, 0, 3, 6); rect(0, size - 11, 6, 3); }
            return f;
        }

        static string DecodeMatrix(bool[,] m, int dim)
        {
            int size = dim;
            // формат: две копии, ближайший из 32 допустимых кодов
            int f1 = 0, f2 = 0;
            for (int i = 0; i <= 5; i++) if (m[i, 8]) f1 |= 1 << i;
            if (m[7, 8]) f1 |= 1 << 6;
            if (m[8, 8]) f1 |= 1 << 7;
            if (m[8, 7]) f1 |= 1 << 8;
            for (int i = 9; i < 15; i++) if (m[8, 14 - i]) f1 |= 1 << i;
            for (int i = 0; i < 8; i++) if (m[8, size - 1 - i]) f2 |= 1 << i;
            for (int i = 8; i < 15; i++) if (m[size - 15 + i, 8]) f2 |= 1 << i;
            int bestFmt = -1, bestDist = 99;
            for (int d = 0; d < 32; d++)
            {
                int code = Bch(d, 0x537, 5, 15) ^ 0x5412;
                int dist = Math.Min(Popcount(code ^ f1), Popcount(code ^ f2));
                if (dist < bestDist) { bestDist = dist; bestFmt = d; }
            }
            if (bestDist > 3) return null;
            int eclBits = bestFmt >> 3, mask = bestFmt & 7;
            int ecl = eclBits == 1 ? 0 : eclBits == 0 ? 1 : eclBits == 3 ? 2 : 3;   // L M Q H

            int ver = (size - 17) / 4;
            if (ver >= 7)
            {
                int v1 = 0, v2 = 0;
                for (int i = 0; i < 18; i++)
                {
                    int a = size - 11 + i % 3, bb = i / 3;
                    if (m[bb, a]) v1 |= 1 << i;
                    if (m[a, bb]) v2 |= 1 << i;
                }
                int bestV = -1, bd = 99;
                for (int v = 7; v <= 40; v++)
                {
                    int code = Bch(v, 0x1F25, 6, 18);
                    int dist = Math.Min(Popcount(code ^ v1), Popcount(code ^ v2));
                    if (dist < bd) { bd = dist; bestV = v; }
                }
                if (bd <= 3 && bestV != ver) return null;   // размер не совпал с версией — пробуем другую оценку
            }
            if (ver < 1 || ver > 40) return null;

            var func = FunctionMask(ver);
            int raw = RawDataModules(ver) / 8;
            var bytes = new byte[raw];
            int bit = 0;
            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;
                for (int vert = 0; vert < size; vert++)
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? size - 1 - vert : vert;
                        if (func[y, x] || bit >= raw * 8) continue;
                        bool v = m[y, x] ^ MaskBit(mask, x, y);
                        if (v) bytes[bit >> 3] |= (byte)(0x80 >> (bit & 7));
                        bit++;
                    }
            }

            // разбор блоков и исправление ошибок
            int numBlocks = NumBlocks[ecl, ver], eccLen = EccPerBlock[ecl, ver];
            int shortLen = raw / numBlocks, numShort = numBlocks - raw % numBlocks;
            var blocks = new byte[numBlocks][];
            var dataLens = new int[numBlocks];
            for (int i = 0; i < numBlocks; i++)
            {
                dataLens[i] = shortLen - eccLen + (i < numShort ? 0 : 1);
                blocks[i] = new byte[dataLens[i] + eccLen];
            }
            int k = 0;
            int maxData = dataLens.Max();
            for (int i = 0; i < maxData; i++)
                for (int j = 0; j < numBlocks; j++)
                    if (i < dataLens[j]) blocks[j][i] = bytes[k++];
            for (int i = 0; i < eccLen; i++)
                for (int j = 0; j < numBlocks; j++) blocks[j][dataLens[j] + i] = bytes[k++];
            var data = new List<byte>();
            for (int j = 0; j < numBlocks; j++)
            {
                if (!ReedSolomon.Correct(blocks[j], eccLen)) return null;
                for (int i = 0; i < dataLens[j]; i++) data.Add(blocks[j][i]);
            }
            return ParseData(data.ToArray(), ver);
        }

        static bool MaskBit(int mask, int x, int y)
        {
            switch (mask)
            {
                case 0: return (x + y) % 2 == 0;
                case 1: return y % 2 == 0;
                case 2: return x % 3 == 0;
                case 3: return (x + y) % 3 == 0;
                case 4: return (x / 3 + y / 2) % 2 == 0;
                case 5: return x * y % 2 + x * y % 3 == 0;
                case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
                default: return ((x + y) % 2 + x * y % 3) % 2 == 0;
            }
        }

        static string ParseData(byte[] d, int ver)
        {
            int pos = 0;
            Func<int, int> read = n =>
            {
                int v = 0;
                for (int i = 0; i < n; i++)
                {
                    if (pos >= d.Length * 8) throw new IndexOutOfRangeException();
                    v = (v << 1) | ((d[pos >> 3] >> (7 - (pos & 7))) & 1);
                    pos++;
                }
                return v;
            };
            var bytes = new List<byte>();
            var text = new StringBuilder();
            Action flush = () =>
            {
                if (bytes.Count == 0) return;
                text.Append(DecodeBytes(bytes.ToArray()));
                bytes.Clear();
            };
            const string alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
            int g = ver <= 9 ? 0 : ver <= 26 ? 1 : 2;
            try
            {
                while (d.Length * 8 - pos >= 4)
                {
                    int mode = read(4);
                    if (mode == 0) break;
                    if (mode == 7)   // ECI — кодировку берём UTF-8
                    {
                        int first = read(8);
                        if ((first & 0x80) != 0) read((first & 0x40) != 0 ? 16 : 8);
                        continue;
                    }
                    if (mode == 1)
                    {
                        flush();
                        int count = read(new[] { 10, 12, 14 }[g]);
                        while (count >= 3) { text.Append(read(10).ToString("000")); count -= 3; }
                        if (count == 2) text.Append(read(7).ToString("00"));
                        else if (count == 1) text.Append(read(4).ToString("0"));
                    }
                    else if (mode == 2)
                    {
                        flush();
                        int count = read(new[] { 9, 11, 13 }[g]);
                        while (count >= 2) { int v = read(11); text.Append(alnum[v / 45]).Append(alnum[v % 45]); count -= 2; }
                        if (count == 1) text.Append(alnum[read(6)]);
                    }
                    else if (mode == 4)
                    {
                        int count = read(new[] { 8, 16, 16 }[g]);
                        for (int i = 0; i < count; i++) bytes.Add((byte)read(8));
                    }
                    else if (mode == 8)
                    {
                        // Kanji: 13 бит → Shift_JIS. Так многие генераторы кодируют и кириллицу.
                        flush();
                        int count = read(new[] { 8, 10, 12 }[g]);
                        var sj = new byte[count * 2];
                        for (int i = 0; i < count; i++)
                        {
                            int v = read(13);
                            int a = ((v / 0xC0) << 8) | (v % 0xC0);
                            a += a < 0x1F00 ? 0x8140 : 0xC140;
                            sj[2 * i] = (byte)(a >> 8); sj[2 * i + 1] = (byte)a;
                        }
                        text.Append(Encoding.GetEncoding(932).GetString(sj));
                    }
                    else return null;
                }
            }
            catch (IndexOutOfRangeException) { }
            flush();
            return text.Length > 0 ? text.ToString() : null;
        }

        /// <summary>Кодировка байтов QR неизвестна: UTF-8 (телефоны), Shift_JIS (некоторые генераторы кладут так кириллицу), Windows-1251, латиница.</summary>
        static string DecodeBytes(byte[] arr)
        {
            if (arr.All(b => b < 0x80)) return Encoding.ASCII.GetString(arr);
            try { return new UTF8Encoding(false, true).GetString(arr); } catch { }
            try
            {
                var sj = Encoding.GetEncoding(932, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback).GetString(arr);
                if (sj.Any(c => (c >= 'А' && c <= 'я') || c == 'Ё' || c == 'ё' || (c >= '぀' && c <= '鿿'))) return sj;
            }
            catch { }
            if (arr.Count(b => b >= 0xC0) * 2 >= arr.Count(b => b >= 0x80)) return Encoding.GetEncoding(1251).GetString(arr);
            return Encoding.GetEncoding(28591).GetString(arr);
        }

        /// <summary>Проверка таблиц: число кодовых слов каждой версии сходится с геометрией символа.</summary>
        public static bool SelfCheckTables()
        {
            for (int v = 1; v <= 40; v++)
            {
                var f = FunctionMask(v);
                int size = v * 4 + 17, free = 0;
                for (int y = 0; y < size; y++) for (int x = 0; x < size; x++) if (!f[y, x]) free++;
                if (free - 1 != RawDataModules(v) && free != RawDataModules(v)) return false;   // −1: тёмный модуль
                for (int e = 0; e < 4; e++)
                {
                    int raw = RawDataModules(v) / 8;
                    if (NumBlocks[e, v] * EccPerBlock[e, v] >= raw) return false;
                }
            }
            return true;
        }
    }

    /// <summary>Коды Рида — Соломона над GF(256) (полином 0x11D): исправление ошибок в блоках QR.</summary>
    public static class ReedSolomon
    {
        static readonly int[] Exp = new int[512], Log = new int[256];

        static ReedSolomon()
        {
            int x = 1;
            for (int i = 0; i < 255; i++) { Exp[i] = x; Log[x] = i; x <<= 1; if ((x & 0x100) != 0) x ^= 0x11D; }
            for (int i = 255; i < 512; i++) Exp[i] = Exp[i - 255];
        }

        static int Mul(int a, int b) { return a == 0 || b == 0 ? 0 : Exp[Log[a] + Log[b]]; }
        static int Div(int a, int b) { return a == 0 ? 0 : Exp[(Log[a] + 255 - Log[b]) % 255]; }

        /// <summary>Исправляет блок на месте (данные + ecc байт); false — ошибок больше, чем можно исправить.</summary>
        public static bool Correct(byte[] c, int nsym)
        {
            int n = c.Length;
            var S = new int[nsym];
            bool any = false;
            for (int j = 0; j < nsym; j++)
            {
                int s = 0;
                for (int i = 0; i < n; i++) s = Mul(s, Exp[j]) ^ c[i];
                S[j] = s;
                if (s != 0) any = true;
            }
            if (!any) return true;

            // Берлекэмп — Мэсси: многочлен локаторов ошибок
            var C = new int[nsym + 1]; var B = new int[nsym + 1];
            C[0] = 1; B[0] = 1;
            int L = 0, m = 1, bb = 1;
            for (int r = 0; r < nsym; r++)
            {
                int d = S[r];
                for (int i = 1; i <= L; i++) d ^= Mul(C[i], S[r - i]);
                if (d == 0) { m++; continue; }
                var T = (int[])C.Clone();
                int coef = Div(d, bb);
                for (int i = 0; i + m <= nsym; i++) C[i + m] ^= Mul(coef, B[i]);
                if (2 * L <= r) { L = r + 1 - L; B = T; bb = d; m = 1; }
                else m++;
            }
            if (2 * L > nsym) return false;

            // поиск корней (Чень): позиция i от конца — корень α^(−i)
            var positions = new List<int>();
            for (int i = 0; i < n; i++)
            {
                int xinv = Exp[(255 - i) % 255], v = 0, p = 1;
                for (int k = 0; k <= L; k++) { v ^= Mul(C[k], p); p = Mul(p, xinv); }
                if (v == 0) positions.Add(i);
            }
            if (positions.Count != L) return false;

            // Форни: величины ошибок
            var omega = new int[nsym];
            for (int i = 0; i < nsym; i++)
            {
                int v = 0;
                for (int k = 0; k <= Math.Min(i, L); k++) v ^= Mul(C[k], S[i - k]);
                omega[i] = v;
            }
            foreach (int i in positions)
            {
                int X = Exp[i], xinv = Exp[(255 - i) % 255];
                int num = 0, p = 1;
                for (int k = 0; k < nsym; k++) { num ^= Mul(omega[k], p); p = Mul(p, xinv); }
                int den = 0; p = 1;
                for (int k = 1; k <= L; k += 2) { den ^= Mul(C[k], p); p = Mul(p, Mul(xinv, xinv)); }
                if (den == 0) return false;
                int e = Mul(X, Div(num, den));
                c[n - 1 - i] ^= (byte)e;
            }
            // повторная проверка
            for (int j = 0; j < nsym; j++)
            {
                int s = 0;
                for (int i = 0; i < n; i++) s = Mul(s, Exp[j]) ^ c[i];
                if (s != 0) return false;
            }
            return true;
        }
    }
}
