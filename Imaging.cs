// WhiteDawn Vault — картинки: загрузка из байтов, миниатюры, распознавание QR с картинки и из буфера обмена.
using System;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace WhiteDawnSafe
{
    public static class Imaging
    {
        public static BitmapSource Load(byte[] data, int decodeWidth = 0)
        {
            var img = new BitmapImage();
            img.BeginInit();
            img.CacheOption = BitmapCacheOption.OnLoad;
            img.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            if (decodeWidth > 0) img.DecodePixelWidth = decodeWidth;
            img.StreamSource = new MemoryStream(data);
            img.EndInit();
            img.Freeze();
            return img;
        }

        public static BitmapSource TryLoad(byte[] data, int decodeWidth = 0)
        {
            try { return Load(data, decodeWidth); } catch { return null; }
        }

        /// <summary>Яркость пикселей; прозрачное — белым (у QR из PNG часто прозрачный фон).</summary>
        static byte[] Luminance(BitmapSource src, out int w, out int h)
        {
            var conv = new FormatConvertedBitmap(src, PixelFormats.Bgra32, null, 0);
            w = conv.PixelWidth; h = conv.PixelHeight;
            var px = new byte[w * h * 4];
            conv.CopyPixels(px, w * 4, 0);
            var lum = new byte[w * h];
            for (int i = 0, j = 0; i < lum.Length; i++, j += 4)
            {
                int a = px[j + 3];
                int l = (px[j + 2] * 299 + px[j + 1] * 587 + px[j] * 114) / 1000;
                lum[i] = (byte)((l * a + 255 * (255 - a)) / 255);
            }
            return lum;
        }

        static BitmapSource Scale(BitmapSource src, int maxSide)
        {
            int side = Math.Max(src.PixelWidth, src.PixelHeight);
            if (side <= maxSide) return src;
            double k = (double)maxSide / side;
            var t = new TransformedBitmap(src, new ScaleTransform(k, k));
            t.Freeze();
            return t;
        }

        /// <summary>Текст QR-кода на картинке или null. Пробует несколько масштабов: большие фото и мелкие скриншоты.</summary>
        public static string ScanQr(BitmapSource src)
        {
            if (src == null) return null;
            foreach (int side in new[] { 1600, 900, 2600 })
            {
                var s = Scale(src, side);
                if (side == 2600 && s == src && Math.Max(src.PixelWidth, src.PixelHeight) <= 1600) break;
                int w, h;
                var lum = Luminance(s, out w, out h);
                string r = Qr.Decode(lum, w, h);
                if (r != null) return r;
                if (s == src) break;
            }
            // мелкий QR на крупной картинке: увеличиваем
            if (Math.Max(src.PixelWidth, src.PixelHeight) < 500)
            {
                var up = new TransformedBitmap(src, new ScaleTransform(3, 3));
                int w, h;
                var lum = Luminance(up, out w, out h);
                return Qr.Decode(lum, w, h);
            }
            return null;
        }

        public static string ScanQr(byte[] data) { return ScanQr(TryLoad(data)); }

        public static bool IsImageName(string name)
        {
            string e = Path.GetExtension(name).ToLowerInvariant();
            return e == ".png" || e == ".jpg" || e == ".jpeg" || e == ".bmp" || e == ".gif" || e == ".tif" || e == ".tiff" || e == ".ico" || e == ".webp" || e == ".jfif";
        }
    }
}
