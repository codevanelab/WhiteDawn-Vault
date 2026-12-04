// WhiteDawn Vault — язык интерфейса (русский / английский).
// Код и данные остаются как есть: переводится только то, что показано на экране. Словарь RU → EN лежит в lang\en.txt
// (встраивается в .exe ресурсом). Выбор языка хранится в реестре (HKCU\Software\WhiteDawn Vault, Language),
// рядом с .exe ничего не появляется. Названия и содержимое записей не переводятся.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;

namespace WhiteDawnSafe
{
    static class Lang
    {
        const string RegPath = @"Software\WhiteDawn Vault";
        static bool en;
        static readonly Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.Ordinal);
        static readonly Dictionary<string, string> upper = new Dictionary<string, string>(StringComparer.Ordinal);   // ЗАГОЛОВКИ РАЗДЕЛОВ
        static List<KeyValuePair<string, string>> frags = new List<KeyValuePair<string, string>>();
        static readonly Dictionary<string, string> cache = new Dictionary<string, string>(StringComparer.Ordinal);
        static readonly Dictionary<string, string> cacheExact = new Dictionary<string, string>(StringComparer.Ordinal);
        static readonly Dictionary<string, string> back = new Dictionary<string, string>(StringComparer.Ordinal);
        static readonly Regex cyr = new Regex("[А-Яа-яЁё]");
        static readonly Regex quoted = new Regex("«[^»]*»|\"[^\"]*\"");
        static Application app;
        static DispatcherTimer timer;

        /// <summary>Английский интерфейс включён.</summary>
        public static bool En { get { return en; } }

        /// <summary>Код языка: "ru" или "en".</summary>
        public static string Code { get { return en ? "en" : "ru"; } }

        public static void Init(Application a)
        {
            app = a;
            try { Load(); } catch { }
            string code = null;
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegPath))
                    if (k != null) code = k.GetValue("Language") as string;
            }
            catch { }
            if (code != "ru" && code != "en")
            {
                // по умолчанию — язык Windows: русский для ru/kk/uk/be/uz/ky, иначе английский
                string sys = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                code = new[] { "ru", "kk", "uk", "be", "uz", "ky", "tg", "hy", "az" }.Contains(sys) ? "ru" : "en";
            }
            en = code == "en" && map.Count > 0;
            EventManager.RegisterClassHandler(typeof(FrameworkElement), FrameworkElement.LoadedEvent, new RoutedEventHandler(OnLoaded), true);
            timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(250) };
            timer.Tick += delegate { if (en) WalkAll(); };
            timer.Start();
        }

        /// <summary>Сменить язык: сразу во всех открытых окнах и для следующих запусков.</summary>
        public static void Set(string code)
        {
            bool want = code == "en" && map.Count > 0;
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RegPath))
                    if (k != null) k.SetValue("Language", want ? "en" : "ru");
            }
            catch { }
            if (want == en) return;
            en = want;
            WalkAll();
        }

        /// <summary>Перевод строки для мест, которые не попадают на экран окнами (системные окна выбора файла, ярлык).</summary>
        public static string T(string s)
        {
            if (!en || string.IsNullOrEmpty(s)) return s;
            return Translate(s, true);
        }

        static void Load()
        {
            var asm = Assembly.GetExecutingAssembly();
            using (var st = asm.GetManifestResourceStream("WhiteDawnSafe.en.txt"))
            {
                if (st == null) return;
                using (var r = new StreamReader(st, Encoding.UTF8))
                {
                    string line;
                    while ((line = r.ReadLine()) != null)
                    {
                        if (line.Length == 0 || line[0] == '#') continue;
                        int tab = line.IndexOf('\t');
                        if (tab <= 0) continue;
                        string ru = Unescape(line.Substring(0, tab)), eng = Unescape(line.Substring(tab + 1));
                        if (eng.Length == 0) continue;
                        map[ru] = eng;
                        upper[ru.ToUpperInvariant()] = eng.ToUpperInvariant();
                    }
                }
            }
            // куски склеенных строк («Удалено » + n + « записей»): длинные первыми; совсем короткие — только целиком
            frags = map.Where(p => p.Key.Trim().Length >= 2 || (p.Key.Length >= 2 && p.Key[0] == ' '))
                       .OrderByDescending(p => p.Key.Length)
                       .ToList();
        }

        static string Unescape(string s)
        {
            if (s.IndexOf('\\') < 0) return s;
            var b = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\' && i + 1 < s.Length)
                {
                    char d = s[++i];
                    b.Append(d == 'n' ? '\n' : d == 't' ? '\t' : d);
                }
                else b.Append(c);
            }
            return b.ToString();
        }

        static string Translate(string s, bool parts)
        {
            if (!cyr.IsMatch(s)) return s;
            var c = parts ? cache : cacheExact;
            string r;
            if (c.TryGetValue(s, out r)) return r;
            r = Lookup(s, parts);
            if (c.Count > 20000) c.Clear();
            c[s] = r;
            if (r != s) back[r] = s;
            return r;
        }

        static string Lookup(string s, bool parts)
        {
            string r;
            if (map.TryGetValue(s, out r)) return r;
            string t = s.Trim();
            if (t.Length > 0 && t != s && map.TryGetValue(t, out r)) return s.Replace(t, r);
            if (s == s.ToUpperInvariant() && upper.TryGetValue(s, out r)) return r;
            // строка склеена из кусков: переводим, только если после замены не остаётся русского (кроме «названий» в кавычках) —
            // так пользовательские заметки и названия записей не превращаются в смесь языков
            if (!parts) return s;
            string f = s;
            foreach (var p in frags)
                if (f.IndexOf(p.Key, StringComparison.Ordinal) >= 0) f = ReplaceWord(f, p.Key, p.Value);
            if (f != s && !cyr.IsMatch(quoted.Replace(f, ""))) return f;
            return s;
        }

        /// <summary>Замена куска только на границе слова: «Пароль» в «Пароль123» не трогается.</summary>
        static string ReplaceWord(string f, string key, string val)
        {
            StringBuilder b = null;
            int last = 0, i = 0;
            bool kl = char.IsLetterOrDigit(key[0]), kr = char.IsLetterOrDigit(key[key.Length - 1]);
            while ((i = f.IndexOf(key, i, StringComparison.Ordinal)) >= 0)
            {
                int e = i + key.Length;
                bool okL = !kl || i == 0 || !char.IsLetterOrDigit(f[i - 1]);
                bool okR = !kr || e >= f.Length || !char.IsLetterOrDigit(f[e]);
                if (okL && okR)
                {
                    if (b == null) b = new StringBuilder(f.Length + 16);
                    b.Append(f, last, i - last).Append(val);
                    last = e; i = e;
                }
                else i++;
            }
            if (b == null) return f;
            b.Append(f, last, f.Length - last);
            return b.ToString();
        }

        static string Revert(string s)
        {
            string r;
            return s != null && back.TryGetValue(s, out r) ? r : s;
        }

        static void OnLoaded(object sender, RoutedEventArgs e)
        {
            if (!en) return;
            var d = sender as DependencyObject;
            if (d == null) return;
            try { Walk(d); } catch { }
        }

        static void WalkAll()
        {
            if (app == null) return;
            try { foreach (Window w in app.Windows) Walk(w); } catch { }
        }

        static void Walk(DependencyObject d)
        {
            Fix(d);
            if (!(d is Visual) && !(d is System.Windows.Media.Media3D.Visual3D)) return;
            int n = VisualTreeHelper.GetChildrenCount(d);
            for (int i = 0; i < n; i++) Walk(VisualTreeHelper.GetChild(d, i));
        }

        static string Conv(string s, bool parts = true)
        {
            if (string.IsNullOrEmpty(s)) return s;
            return en ? Translate(s, parts) : Revert(s);
        }

        /// <summary>Моноширинным шрифтом показаны пароли, ключи и коды — их переводим только целиком (подписи вроде «скрыто»).</summary>
        static bool IsMono(TextBlock tb)
        {
            try { return app != null && ReferenceEquals(tb.FontFamily, app.Resources["MonoFont"]); } catch { return false; }
        }

        static void Fix(DependencyObject d)
        {
            var tb = d as TextBlock;
            if (tb != null)
            {
                var first = tb.Inlines.FirstInline;
                bool plain = first == null || (first is Run && first.NextInline == null);
                if (plain)
                {
                    string s = tb.Text, t = Conv(s, !IsMono(tb));
                    if (t != s) tb.SetCurrentValue(TextBlock.TextProperty, t);
                }
                else FixInlines(tb.Inlines);
                return;
            }
            var w = d as Window;
            if (w != null)
            {
                string s = w.Title, t = Conv(s);
                if (t != s) w.SetCurrentValue(Window.TitleProperty, t);
                return;
            }
            var fe = d as FrameworkElement;
            if (fe != null)
            {
                var tip = fe.ToolTip as string;
                if (tip != null) { string t = Conv(tip); if (t != tip) fe.SetCurrentValue(FrameworkElement.ToolTipProperty, t); }
            }
        }

        static void FixInlines(InlineCollection inlines)
        {
            foreach (var inl in inlines.ToList())
            {
                var run = inl as Run;
                if (run != null)
                {
                    string s = run.Text, t = Conv(s);
                    if (t != s) run.SetCurrentValue(Run.TextProperty, t);
                    continue;
                }
                var span = inl as Span;
                if (span != null) FixInlines(span.Inlines);
            }
        }
    }
}
