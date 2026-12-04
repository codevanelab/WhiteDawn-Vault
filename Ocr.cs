// WhiteDawn Vault — распознавание текста на картинке встроенным OCR Windows 10/11 (Windows.Media.Ocr).
// Без сторонних библиотек и без интернета: картинка не покидает компьютер. Нужен для скриншотов резервных кодов 2FA.
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace WhiteDawnSafe
{
    static class Ocr
    {
        /// <summary>
        /// Картинка → PNG нужного для OCR размера (в потоке окна: картинки WPF привязаны к нему).
        /// Мелкий скриншот увеличиваем (OCR плохо читает текст ниже ~20 px), огромный — уменьшаем до предела OCR. null — не вышло.
        /// </summary>
        public static byte[] Prepare(BitmapSource img)
        {
            if (img == null) return null;
            try
            {
                double max = Math.Max(img.PixelWidth, img.PixelHeight), limit = 2600;
                try { limit = global::Windows.Media.Ocr.OcrEngine.MaxImageDimension; } catch { }
                double k = max < 900 ? 2 : max > limit ? limit / max : 1;
                if (k != 1) img = new TransformedBitmap(img, new ScaleTransform(k, k));
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(img));
                using (var ms = new MemoryStream()) { enc.Save(ms); return ms.ToArray(); }
            }
            catch { return null; }
        }

        /// <summary>Текст с картинки (PNG из Prepare) строками, как прочитал OCR; null — OCR в этой Windows нет или распознать не удалось. Можно в фоне.</summary>
        public static string Read(byte[] png)
        {
            if (png == null) return null;
            try
            {
                var eng = global::Windows.Media.Ocr.OcrEngine.TryCreateFromUserProfileLanguages();
                if (eng == null) return null;
                var stream = new global::Windows.Storage.Streams.InMemoryRandomAccessStream();
                var w = new global::Windows.Storage.Streams.DataWriter(stream);
                w.WriteBytes(png);
                Wait(w.StoreAsync());
                w.DetachStream();
                stream.Seek(0);
                var dec = Wait(global::Windows.Graphics.Imaging.BitmapDecoder.CreateAsync(stream));
                var bmp = Wait(dec.GetSoftwareBitmapAsync());
                var r = Wait(eng.RecognizeAsync(bmp));
                string text = string.Join("\n", r.Lines.Select(l => l.Text));
                return text.Trim().Length > 0 ? text : null;
            }
            catch { return null; }
        }

        /// <summary>Ждём операцию WinRT без await (await к ней в .NET Framework без доп. сборок не собирается).</summary>
        static T Wait<T>(global::Windows.Foundation.IAsyncOperation<T> op)
        {
            var until = DateTime.UtcNow.AddSeconds(30);
            while (op.Status == global::Windows.Foundation.AsyncStatus.Started)
            {
                if (DateTime.UtcNow > until) { op.Cancel(); throw new TimeoutException("OCR не ответил"); }
                Thread.Sleep(5);
            }
            if (op.Status != global::Windows.Foundation.AsyncStatus.Completed) throw new InvalidOperationException("OCR: " + op.Status);
            return op.GetResults();
        }
    }
}
