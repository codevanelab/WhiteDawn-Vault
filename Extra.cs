// WhiteDawn Vault — просмотр файлов, предпросмотр импорта, проверка паролей, временные файлы.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace WhiteDawnSafe
{
    /// <summary>
    /// Временные файлы для видео, музыки и «открыть в программе Windows»: своя папка в %TEMP%,
    /// удаляется при закрытии просмотра и при выходе; хвосты прошлых запусков — при старте.
    /// </summary>
    static class TempFiles
    {
        static string dir;

        static string Dir
        {
            get
            {
                if (dir == null)
                {
                    dir = Path.Combine(Path.GetTempPath(), "WDS-" + Guid.NewGuid().ToString("N").Substring(0, 10));
                    Directory.CreateDirectory(dir);
                }
                return dir;
            }
        }

        public static string Write(Attachment a)
        {
            string sub = Path.Combine(Dir, Guid.NewGuid().ToString("N").Substring(0, 6));
            Directory.CreateDirectory(sub);
            string path = Path.Combine(sub, Path.GetFileName(a.Name));
            File.WriteAllBytes(path, a.Data);
            return path;
        }

        public static void Delete(string path)
        {
            try { Wipe(path); File.Delete(path); Directory.Delete(Path.GetDirectoryName(path)); } catch { }
        }

        public static void CleanupAll()
        {
            if (dir != null) WipeDir(dir);
            CleanupStale();
        }

        public static void CleanupStale()
        {
            try
            {
                foreach (var d in Directory.GetDirectories(Path.GetTempPath(), "WDS-*"))
                    if (d != dir) WipeDir(d);
            }
            catch { }
        }

        /// <summary>Перед удалением содержимое затирается нулями: обычное удаление оставляет файл восстановимым.</summary>
        static void Wipe(string file)
        {
            try
            {
                long n = new FileInfo(file).Length;
                using (var f = new FileStream(file, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    var zero = new byte[Math.Min(n, 1 << 20)];
                    for (long done = 0; done < n; done += zero.Length) f.Write(zero, 0, (int)Math.Min(zero.Length, n - done));
                    f.Flush(true);
                }
            }
            catch { }
        }

        static void WipeDir(string d)
        {
            try { foreach (var f in Directory.GetFiles(d, "*", SearchOption.AllDirectories)) Wipe(f); } catch { }
            try { Directory.Delete(d, true); } catch { }
        }
    }

    // ───────────────────────── Просмотр файла ─────────────────────────
    class ViewerWindow : ChromeWindow
    {
        readonly Attachment file;
        string temp;
        MediaElement media;
        DispatcherTimer timer;

        public ViewerWindow(Window owner, Attachment a) : base(a.Name, 1040, 780, true, false)
        {
            if (owner != null) { Owner = owner; ShowInTaskbar = false; }
            file = a;
            var type = FileKinds.Of(a.Name);
            var dock = new DockPanel();
            var head = new Grid { Margin = new Thickness(24, 0, 24, 12) };
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.ColumnDefinitions.Add(new ColumnDefinition());
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.Children.Add(new Border { Width = 44, Height = 44, CornerRadius = new CornerRadius(11), Background = R.B("AccentSoft"),
                                           Child = Center(U.Glyph(Glyph(type), 19, R.B("Accent"))) });
            var t = U.Stack(U.T(a.Name, "H2"), U.T(FileKinds.Label(type) + " · " + Smart.Size(a.Data.Length), "MutedText", 12.5));
            t.Margin = new Thickness(14, 0, 0, 0); t.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(t, 1); head.Children.Add(t);
            var tools = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (type == MediaType.Image) tools.Children.Add(U.M(U.Btn("Сканировать QR", ScanQr, G.Search, "Ghost"), 0, 0, 8, 0));
            tools.Children.Add(U.M(U.Btn("Сохранить", Save, G.Save, "Ghost"), 0, 0, 8, 0));
            tools.Children.Add(U.Btn("Открыть в Windows", OpenExternal, G.Open, "Ghost"));
            Grid.SetColumn(tools, 2); head.Children.Add(tools);
            DockPanel.SetDock(head, Dock.Top);
            dock.Children.Add(head);
            dock.Children.Add(BuildContent(type));
            Body = dock;
            Closed += delegate
            {
                if (timer != null) timer.Stop();
                if (media != null) { media.Stop(); media.Close(); }
                if (temp != null) TempFiles.Delete(temp);
            };
        }

        public static string Glyph(MediaType t)
        {
            switch (t)
            {
                case MediaType.Image: return "";
                case MediaType.Video: return "";
                case MediaType.Audio: return "";
                case MediaType.Text: case MediaType.Json: return "";
                case MediaType.Archive: return "";
                default: return G.File;
            }
        }

        static UIElement Center(FrameworkElement e) { e.HorizontalAlignment = HorizontalAlignment.Center; e.VerticalAlignment = VerticalAlignment.Center; return e; }

        UIElement BuildContent(MediaType type)
        {
            if (type == MediaType.Image)
            {
                var img = Imaging.TryLoad(file.Data, 2600);
                if (img != null) return ImageView(img);
            }
            if (type == MediaType.Video || type == MediaType.Audio) return Player(type);
            if (type == MediaType.Text || type == MediaType.Json || (type == MediaType.Other && FileKinds.LooksText(file.Data)))
            {
                string text = FileKinds.ReadText(file.Data);
                if (type == MediaType.Json) text = PrettyJson(text);
                var tb = U.Input(null, true, true);
                tb.Text = text; tb.IsReadOnly = true; tb.MaxHeight = double.PositiveInfinity; tb.TextWrapping = TextWrapping.NoWrap;
                tb.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto; tb.Background = R.B("Input"); tb.FontSize = 13;
                return U.M(tb, 24, 0, 24, 20);
            }
            var s = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
            s.Children.Add(Center(U.Glyph(Glyph(type), 64, R.B("Faint"))));
            var m = U.T("Внутри сейфа такой файл не показать. Нажмите «Открыть в Windows»: он откроется своей программой, а временная копия удалится при закрытии сейфа.", "MutedText");
            m.MaxWidth = 460; m.TextAlignment = TextAlignment.Center; m.Margin = new Thickness(0, 18, 0, 18);
            s.Children.Add(m);
            var b = U.Btn("Открыть в Windows", OpenExternal, G.Open, "Primary"); b.HorizontalAlignment = HorizontalAlignment.Center;
            s.Children.Add(b);
            return s;
        }

        UIElement ImageView(ImageSource src)
        {
            var bmp = (System.Windows.Media.Imaging.BitmapSource)src;
            var image = new Image { Source = src, Stretch = Stretch.Uniform };
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
            var scroll = new ScrollViewer { Content = image, Background = R.B("Bg") };
            double zoom = 0;   // 0 — по размеру окна
            Action apply = () =>
            {
                if (zoom <= 0)
                {
                    // по размеру окна: прокрутка выключена — картинка сама вписывается в окно
                    scroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
                    scroll.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
                    image.Width = double.NaN;
                }
                else
                {
                    scroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
                    scroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
                    image.Width = bmp.PixelWidth * zoom;
                }
            };
            Func<double> current = () => zoom > 0 ? zoom : (image.ActualWidth > 0 ? image.ActualWidth / bmp.PixelWidth : 1);
            scroll.PreviewMouseWheel += (o, e) =>
            {
                if ((Keyboard.Modifiers & ModifierKeys.Control) == 0) return;
                zoom = Math.Max(0.05, Math.Min(8, current() * (e.Delta > 0 ? 1.2 : 1 / 1.2)));
                apply(); e.Handled = true;
            };
            apply();
            var bar = U.Row(U.Btn("−", () => { zoom = Math.Max(0.05, current() / 1.25); apply(); }, null, "Ghost"),
                            U.M(U.Btn("По размеру окна", () => { zoom = 0; apply(); }, null, "Ghost"), 8, 0, 8, 0),
                            U.Btn("+", () => { zoom = Math.Min(8, current() * 1.25); apply(); }, null, "Ghost"),
                            U.M(U.Btn("100%", () => { zoom = 1; apply(); }, null, "Ghost"), 8, 0, 0, 0),
                            U.M(U.T("Ctrl + колесо мыши — масштаб", "MutedText", 12), 14, 0, 0, 0));
            foreach (FrameworkElement c in bar.Children) c.VerticalAlignment = VerticalAlignment.Center;
            bar.Margin = new Thickness(24, 0, 24, 10);
            var dock = new DockPanel();
            DockPanel.SetDock(bar, Dock.Top);
            dock.Children.Add(bar);
            dock.Children.Add(new Border { Child = scroll, Margin = new Thickness(24, 0, 24, 20), CornerRadius = new CornerRadius(10), ClipToBounds = true });
            return dock;
        }

        UIElement Player(MediaType type)
        {
            temp = TempFiles.Write(file);
            media = new MediaElement { LoadedBehavior = MediaState.Manual, UnloadedBehavior = MediaState.Manual, Source = new Uri(temp), Volume = 0.8 };
            var time = new TextBlock { Foreground = R.B("Muted"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(14, 0, 0, 0), FontFamily = (FontFamily)Application.Current.Resources["MonoFont"] };
            var seek = new Slider { Minimum = 0, Maximum = 1, Width = 420, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(14, 0, 0, 0) };
            bool dragging = false, playing = false;
            seek.PreviewMouseDown += delegate { dragging = true; };
            seek.PreviewMouseUp += delegate { dragging = false; if (media.NaturalDuration.HasTimeSpan) media.Position = TimeSpan.FromSeconds(seek.Value * media.NaturalDuration.TimeSpan.TotalSeconds); };
            Button play = null;
            play = U.Btn("Пауза", () =>
            {
                if (playing) { media.Pause(); playing = false; play.Content = "Играть"; }
                else { media.Play(); playing = true; play.Content = "Пауза"; }
            }, null, "Primary");
            play.Width = 110;
            var stop = U.Btn("Стоп", () => { media.Stop(); playing = false; play.Content = "Играть"; }, null, "Ghost");
            stop.Margin = new Thickness(8, 0, 0, 0);
            timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };
            timer.Tick += delegate
            {
                if (!media.NaturalDuration.HasTimeSpan) return;
                var total = media.NaturalDuration.TimeSpan;
                time.Text = Fmt(media.Position) + " / " + Fmt(total);
                if (!dragging && total.TotalSeconds > 0) seek.Value = media.Position.TotalSeconds / total.TotalSeconds;
            };
            timer.Start();
            media.MediaFailed += (o, e) => time.Text = "Не удалось воспроизвести: нет кодека. Нажмите «Открыть в Windows».";
            Loaded += delegate { media.Play(); playing = true; };
            var controls = U.Row(play, stop, seek, time);
            controls.Margin = new Thickness(24, 12, 24, 18);
            var dock = new DockPanel();
            DockPanel.SetDock(controls, Dock.Bottom);
            dock.Children.Add(controls);
            UIElement view = media;
            if (type == MediaType.Audio)
            {
                var g = new Grid();
                g.Children.Add(Center(U.Glyph("", 120, R.B("AccentSoft"))));
                g.Children.Add(media);
                view = g;
            }
            dock.Children.Add(new Border { Background = Brushes.Black, Child = view, Margin = new Thickness(24, 0, 24, 0), CornerRadius = new CornerRadius(10) });
            return dock;
        }

        static string Fmt(TimeSpan t) { return t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"m\:ss"); }

        public static string PrettyJson(string json)
        {
            var sb = new StringBuilder();
            int indent = 0; bool str = false, esc = false;
            foreach (char c in json)
            {
                if (str)
                {
                    sb.Append(c);
                    if (esc) esc = false; else if (c == '\\') esc = true; else if (c == '"') str = false;
                    continue;
                }
                switch (c)
                {
                    case '"': str = true; sb.Append(c); break;
                    case '{': case '[': sb.Append(c).Append('\n').Append(' ', ++indent * 2); break;
                    case '}': case ']': sb.Append('\n').Append(' ', Math.Max(0, --indent) * 2).Append(c); break;
                    case ',': sb.Append(c).Append('\n').Append(' ', indent * 2); break;
                    case ':': sb.Append(": "); break;
                    default: if (!char.IsWhiteSpace(c)) sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        void Save()
        {
            var d = new Microsoft.Win32.SaveFileDialog { FileName = file.Name, Title = Lang.T("Сохранить файл из сейфа") };
            if (d.ShowDialog(this) != true) return;
            File.WriteAllBytes(d.FileName, file.Data);
            Dlg.Info(this, "Файл сохранён в открытом виде:\n" + d.FileName + "\n\nУдалите его, когда он станет не нужен.");
        }

        /// <summary>Программы и скрипты из сейфа не запускаем: импортированный архив мог содержать вредоносный файл.</summary>
        static readonly string[] Dangerous =
        {
            ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
            ".msi", ".msp", ".lnk", ".url", ".reg", ".jar", ".cpl", ".dll", ".sys", ".inf", ".application", ".appref-ms", ".gadget",
            ".msc", ".scf", ".chm", ".iso", ".img", ".vhd", ".vhdx", ".docm", ".xlsm", ".pptm", ".library-ms", ".settingcontent-ms"
        };

        void OpenExternal()
        {
            string ext = Path.GetExtension(file.Name).ToLowerInvariant();
            if (Dangerous.Contains(ext))
            {
                Dlg.Warn(this, "Файлы «" + ext + "» — это программы или скрипты. Из сейфа они не запускаются: в импортированном архиве мог оказаться вирус.\n\nЕсли файл нужен — нажмите «Сохранить», проверьте его антивирусом и только потом открывайте.");
                return;
            }
            try
            {
                string p = TempFiles.Write(file);
                Process.Start(new ProcessStartInfo(p) { UseShellExecute = true });
            }
            catch (Exception ex) { Dlg.Error(this, "Не удалось открыть: " + ex.Message); }
        }

        void ScanQr()
        {
            string qr = Imaging.ScanQr(file.Data);
            if (qr == null) { Dlg.Info(this, "QR-код на картинке не найден."); return; }
            SecureClip.Copy(qr);
            Dlg.Info(this, "QR-код прочитан и скопирован:\n\n" + (qr.Length > 400 ? qr.Substring(0, 400) + "…" : qr));
        }
    }

    // ───────────────────────── Предпросмотр импорта ─────────────────────────
    class ImportWindow : ChromeWindow
    {
        public List<Entry> Result;
        readonly List<Found> found;
        readonly VaultData data;
        readonly List<CheckBox> checks = new List<CheckBox>();
        readonly List<Border> cards = new List<Border>();
        readonly TextBlock summary = new TextBlock { Foreground = R.B("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0) };
        Button go;

        public ImportWindow(Window owner, VaultData data, List<Found> list, string title) : base("Импорт", 900, 820, true)
        {
            if (owner != null) Owner = owner;
            this.data = data;
            found = list;
            var top = new StackPanel { Margin = new Thickness(28, 0, 28, 10) };
            top.Children.Add(U.T(title, "H1"));
            top.Children.Add(summary);
            var sel = U.Row(U.Btn("Выбрать всё", () => SetAll(true), G.Check, "Ghost"), U.M(U.Btn("Снять всё", () => SetAll(false), null, "Ghost"), 8, 0, 0, 0));
            sel.Margin = new Thickness(0, 12, 0, 0);
            top.Children.Add(sel);
            var rows = new StackPanel { Margin = new Thickness(28, 0, 28, 10) };
            top.Children.Add(U.M(U.T("Проверьте, что распознано. Если что-то не так — «Изменить»: можно сменить тип и поправить любые поля до импорта.", "MutedText", 12.5), 0, 10, 0, 0));
            foreach (var f in list)
            {
                var card = new Border { Background = R.B("Card"), CornerRadius = new CornerRadius(12), Padding = new Thickness(10, 10, 12, 10), Margin = new Thickness(0, 0, 0, 6) };
                cards.Add(card); checks.Add(null);
                Fill(cards.Count - 1);
                rows.Children.Add(card);
            }
            var dock = new DockPanel();
            DockPanel.SetDock(top, Dock.Top);
            dock.Children.Add(top);
            dock.Children.Add(new ScrollViewer { Content = rows, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            Body = dock;
            go = AddFooter("Импортировать", Ok, G.Check, "Primary");
            AddFooter("Отмена", Close);
            Update();
        }

        /// <summary>Строка записи: галочка, значок, название, что распознано, «Изменить». Перестраивается после правки.</summary>
        void Fill(int i)
        {
            var f = found[i];
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var cb = new CheckBox { Style = R.S("Check"), IsChecked = f.Selected, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(4, 0, 14, 0) };
            cb.Click += delegate { f.Selected = cb.IsChecked == true; Update(); };
            checks[i] = cb;
            g.Children.Add(cb);
            var av = U.Avatar(f.Entry, 38);
            Grid.SetColumn(av, 1); g.Children.Add(av);
            var info = new StackPanel { Margin = new Thickness(14, 0, 0, 0) };
            var title = U.Input("Название");
            title.Text = f.Entry.Title; title.Padding = new Thickness(8, 5, 8, 5);
            title.TextChanged += delegate { f.Entry.Title = title.Text; };
            info.Children.Add(title);
            var line = new WrapPanel { Margin = new Thickness(2, 5, 0, 0) };
            line.Children.Add(new TextBlock { Text = (f.What ?? Kinds.Name(f.Entry.Kind)), Foreground = R.B("Text"), FontSize = 12.5, Margin = new Thickness(0, 0, 10, 0) });
            if (f.Duplicate) line.Children.Add(U.Pill("уже есть в сейфе", "Warn"));
            if (f.Source != null) line.Children.Add(new TextBlock { Text = f.Source, Foreground = R.B("Faint"), FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = 520 });
            info.Children.Add(line);
            string inside = Inside(f.Entry);
            if (inside.Length > 0)
                info.Children.Add(new TextBlock { Text = inside, Foreground = R.B("Muted"), FontSize = 12.5, Margin = new Thickness(2, 4, 0, 0), TextWrapping = TextWrapping.Wrap });
            Grid.SetColumn(info, 2); g.Children.Add(info);
            var edit = U.Icon(G.Edit, "Изменить: тип, поля, срок", () => EditAt(i));
            edit.Margin = new Thickness(10, 0, 0, 0); edit.VerticalAlignment = VerticalAlignment.Top;
            Grid.SetColumn(edit, 3); g.Children.Add(edit);
            cards[i].Child = g;
        }

        /// <summary>Что распознано внутри записи — одной строкой, секреты точками.</summary>
        static string Inside(Entry e)
        {
            var parts = new List<string>();
            foreach (var d in Kinds.Fields(e))
            {
                if (d.Key == "keytype" || d.Key == "service") continue;
                string v = e[d.Key];
                if (string.IsNullOrEmpty(v)) continue;
                if (d.Secret) v = "••••••";
                else if (d.Multiline) v = "есть";   // в заметках бывают токены и пароли — не показываем
                else
                {
                    v = v.Split('\n')[0].Trim();
                    if (v.Length > 40) v = v.Substring(0, 40) + "…";
                }
                parts.Add(d.Label + ": " + v);
            }
            if (e.Custom.Count > 0) parts.Add("доп. полей: " + e.Custom.Count);
            if (e.Kind != EntryKind.Media && e.Files.Count > 0) parts.Add("файлов: " + e.Files.Count);
            return string.Join("  ·  ", parts);
        }

        void EditAt(int i)
        {
            var f = found[i];
            var w = new EntryEditor(this, data, f.Entry.Clone(), true);
            w.ShowDialog();
            if (!w.Saved) return;
            f.Entry = w.Result;
            f.What = null;   // тип мог смениться — подпись берём из записи
            f.Selected = true;
            Fill(i);
            Update();
        }

        void SetAll(bool on)
        {
            for (int i = 0; i < found.Count; i++) { found[i].Selected = on; checks[i].IsChecked = on; }
            Update();
        }

        void Update()
        {
            var sel = found.Where(f => f.Selected).ToList();
            Func<EntryKind, int> n = k => sel.Count(f => f.Entry.Kind == k);
            long bytes = sel.Sum(f => f.Entry.Files.Sum(x => (long)x.Data.Length));
            var parts = new List<string>();
            if (n(EntryKind.Email) > 0) parts.Add("почта: " + n(EntryKind.Email));
            if (n(EntryKind.Account) > 0) parts.Add("аккаунты: " + n(EntryKind.Account));
            if (n(EntryKind.KeyCert) > 0) parts.Add("ключи и токены: " + n(EntryKind.KeyCert));
            if (n(EntryKind.Note) > 0) parts.Add("заметки: " + n(EntryKind.Note));
            int mediaFiles = sel.Where(f => f.Entry.Kind == EntryKind.Media).Sum(f => f.Entry.Files.Count);
            if (mediaFiles > 0) parts.Add("медиафайлы: " + mediaFiles);
            summary.Text = "Найдено " + found.Count + ", выбрано " + sel.Count + (parts.Count > 0 ? " — " + string.Join(", ", parts) : "") +
                           (bytes > 0 ? ".  Файлы: " + Smart.Size(bytes) : "") +
                           (bytes > 100L * 1024 * 1024 ? ".  Сейф станет большим — каждое сохранение будет дольше." : "");
            summary.Foreground = R.B(bytes > 100L * 1024 * 1024 ? "Warn" : "Muted");
            go.IsEnabled = sel.Count > 0;
            ((TextBlock)((StackPanel)go.Content).Children[1]).Text = "Импортировать (" + sel.Count + ")";
        }

        void Ok()
        {
            Result = found.Where(f => f.Selected).Select(f => f.Entry).ToList();
            foreach (var e in Result) { if (e.Title.Trim().Length == 0) e.Title = Kinds.Name(e.Kind); e.Created = e.Modified = DateTime.Now; }
            Close();
        }
    }

    // ───────────────────────── Проверка паролей ─────────────────────────
    class HealthWindow : ChromeWindow
    {
        public string OpenId;

        public static List<KeyValuePair<Entry, string>> Issues(VaultData d)
        {
            var list = new List<KeyValuePair<Entry, string>>();
            var withPass = d.Entries.Where(e => e["password"].Length > 0).ToList();
            var reused = withPass.GroupBy(e => e["password"]).Where(g => g.Count() > 1).SelectMany(g => g).ToList();
            foreach (var e in d.Entries)
            {
                string p = e["password"];
                if (p.Length > 0 && Crypto.Strength(p) < 3) list.Add(new KeyValuePair<Entry, string>(e, "Слабый пароль"));
                if (reused.Contains(e)) list.Add(new KeyValuePair<Entry, string>(e, "Пароль повторяется в " + (withPass.Count(x => x["password"] == p) - 1) + " др. записях"));
                if (p.Length > 0 && (DateTime.Now - e.Modified).TotalDays > 365) list.Add(new KeyValuePair<Entry, string>(e, "Пароль не менялся больше года"));
                if (e.Kind == EntryKind.Email && e["totp"].Length == 0) list.Add(new KeyValuePair<Entry, string>(e, "Почта без 2FA — включите двухфакторную защиту"));
                if (e.IsExpired) list.Add(new KeyValuePair<Entry, string>(e, "Срок действия истёк"));
            }
            return list;
        }

        public HealthWindow(Window owner, VaultData d) : base("Проверка паролей", 760, 760, true)
        {
            Owner = owner;
            var issues = Issues(d);
            var s = new StackPanel { Margin = new Thickness(28, 0, 28, 16) };
            s.Children.Add(U.T("Проверка паролей", "H1"));
            if (issues.Count == 0)
            {
                s.Children.Add(U.M(U.Pill("Всё в порядке: слабых, повторяющихся и старых паролей нет", "Good", G.Shield), 0, 14, 0, 0));
            }
            else
            {
                s.Children.Add(U.M(U.T("Найдено замечаний: " + issues.Count + ". Нажмите на запись, чтобы открыть её.", "MutedText"), 0, 6, 0, 14));
                foreach (var grp in issues.GroupBy(x => x.Value.StartsWith("Пароль повторяется") ? "Пароль повторяется" : x.Value))
                {
                    s.Children.Add(U.T(grp.Key.ToUpperInvariant(), "Section"));
                    foreach (var it in grp)
                    {
                        var e = it.Key;
                        var g = new Grid();
                        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                        g.ColumnDefinitions.Add(new ColumnDefinition());
                        g.Children.Add(U.Avatar(e, 34));
                        var t = U.Stack(new TextBlock { Text = e.Title, Foreground = R.B("Text"), FontWeight = FontWeights.SemiBold },
                                        new TextBlock { Text = it.Value + "  ·  " + e.Subtitle, Foreground = R.B("Muted"), FontSize = 12.5 });
                        t.Margin = new Thickness(12, 0, 0, 0); t.VerticalAlignment = VerticalAlignment.Center;
                        Grid.SetColumn(t, 1); g.Children.Add(t);
                        var b = new Button { Style = R.S("Flat"), Content = g, Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 0, 0, 4) };
                        b.Click += delegate { OpenId = e.Id; Close(); };
                        s.Children.Add(b);
                    }
                }
            }
            Body = Scroll(s, 0, 0);
            AddFooter("Закрыть", Close, null, "Primary");
        }
    }

    // ───────────────────────── Синхронизация с флешкой ─────────────────────────
    static class SyncUi
    {
        /// <summary>
        /// «Синхронизировать всё»: все сейфы на всех подключённых дисках по очереди, потом второй круг — чтобы и первые получили
        /// записи последних. В конце — отчёт по каждому устройству. auto — само при подключении флешки: без вопросов,
        /// только копии этого же сейфа; если везде всё одинаково — короткое сообщение вместо окна.
        /// Сейфов нет нигде — обычная синхронизация (предложит создать файл на флешке).
        /// </summary>
        public static bool RunAll(Window owner, Session session, bool auto, Action<string> toast = null)
        {
            if (session.IsDuress)
            {
                // подставной сейф ничего не пишет; ответ — как при обычной ошибке
                if (!auto) Dlg.Warn(owner, "Флешка не найдена.\n\nПодключите флешку и нажмите ещё раз. Другой ПК или папка — «Настройки» → «Выбрать файл вручную».");
                return false;
            }
            var all = SelfStore.FindAllSyncTargets();
            var mine = new List<string>();
            var lines = new List<string>();
            foreach (var p in all)
            {
                byte[] head = null;
                try { head = SelfStore.ReadHead(p); } catch { }
                if (head != null && VaultCodec.SameKeys(head, session.Keys)) mine.Add(p);
                else lines.Add("—  " + Where(p) + " — другой сейф (свой мастер-пароль), не тронут. Синхронизировать: «Настройки» → «Выбрать файл вручную».");
            }
            if (mine.Count == 0)
            {
                if (auto) return false;
                if (lines.Count > 0) Dlg.Info(owner, "Копий этого сейфа на подключённых устройствах нет.\n\n" + string.Join("\n", lines));
                return Run(owner, session);
            }
            if (!auto && !PinConfirm.Ask(owner, session)) return false;   // первый слой: подтвердить ПИН перед синхронизацией

            var results = new Dictionary<string, SyncReport>();
            var failed = new Dictionary<string, string>();
            var damaged = new List<string>();
            int hereAdded = 0, hereChanged = 0, hereDeleted = 0;
            Action<string, bool> one = (p, allowSkew) =>
            {
                var r = session.SyncWith(p, null, allowSkew);
                hereAdded += r.AddedHere; hereChanged += r.ChangedHere; hereDeleted += r.DeletedHere;
                SyncReport prev;
                if (results.TryGetValue(p, out prev))
                { prev.AddedThere += r.AddedThere; prev.ChangedThere += r.ChangedThere; prev.DeletedThere += r.DeletedThere; }
                else results[p] = r;
            };
            Action<IEnumerable<string>> pass = list =>
            {
                foreach (var p in list)
                {
                    if (failed.ContainsKey(p)) continue;
                    try { one(p, false); }
                    catch (ClockSkewException cs) { failed[p] = "часы расходятся на " + (int)cs.Skew.TotalMinutes + " мин — синхронизируйте это устройство вручную"; }
                    catch (CorruptVaultException ex) { failed[p] = ex.Message; if (!damaged.Contains(p)) damaged.Add(p); }
                    catch (Exception ex) { failed[p] = ex.Message; }
                }
            };
            string wait = "Синхронизирую все устройства (" + mine.Count + ")…\nБольшой сейф пишется на флешку не сразу. Не вынимайте её.";
            try
            {
                BusyWindow.Run(owner, wait, () =>
                {
                    pass(mine);
                    // второй круг: записи, пришедшие с последних устройств, — на первые
                    int last = -1;
                    for (int i = 0; i < mine.Count; i++)
                    {
                        SyncReport r;
                        if (results.TryGetValue(mine[i], out r) && r.AddedHere + r.ChangedHere + r.DeletedHere > 0) last = i;
                    }
                    if (last > 0) pass(mine.Take(last));
                });
            }
            catch (Exception ex) { Dlg.Error(owner, "Синхронизация не выполнена:\n" + ex.Message + Hints.Write(ex)); return false; }

            // копия этого сейфа повреждена (флешку вынули во время записи): прочитать её нельзя — предложить записать заново
            foreach (var p in damaged.ToList())
            {
                if (!Dlg.Ask(owner, "Файл " + Where(p) + " повреждён — его нельзя прочитать (похоже, флешку вынули, пока шла запись).\n\n" +
                                    "Записать его заново из этого сейфа? Старый файл не удаляется — он останется рядом с припиской «повреждён».\n" +
                                    "Правки, которых нет ни здесь, ни на телефоне, были только в нём — их уже не прочитать.", "Записать заново", "Не сейчас")) continue;
                try
                {
                    SyncReport r = null;
                    BusyWindow.Run(owner, "Записываю сейф на флешку заново…\nНе вынимайте её до конца.", () => { r = Repair(session, p); });
                    failed.Remove(p); results[p] = r;
                }
                catch (Exception ex) { failed[p] = "повреждён, записать заново не вышло: " + ex.Message; }
            }

            bool any = hereAdded + hereChanged + hereDeleted > 0 || results.Values.Any(r => r.AddedThere + r.ChangedThere + r.DeletedThere > 0);
            var report = new List<string>();
            foreach (var p in mine)
            {
                SyncReport r; string err;
                if (failed.TryGetValue(p, out err)) report.Add("✗  " + Where(p) + " — НЕ синхронизировано: " + err);
                else if (results.TryGetValue(p, out r))
                {
                    int there = r.AddedThere + r.ChangedThere + r.DeletedThere;
                    report.Add(there > 0 ? "✓  " + Where(p) + " — обновлено: " + SyncReport.Line(r.AddedThere, r.ChangedThere, r.DeletedThere)
                                         : "=  " + Where(p) + " — уже было актуально, не менялось");
                }
            }
            if (auto && !any && failed.Count == 0)
            {
                if (toast != null) toast("Устройства проверены — везде всё одинаково (" + mine.Count + ")");
                return false;
            }
            Dlg.Info(owner, "Синхронизация всех устройств\n\n" +
                            "Этот ПК — " + SyncReport.Line(hereAdded, hereChanged, hereDeleted) + "\n" +
                            string.Join("\n", report) + (lines.Count > 0 ? "\n\n" + string.Join("\n", lines) : "") +
                            (hereDeleted + results.Values.Sum(r => r.DeletedThere) > 0 ? "\n\nУдалённое лежит в корзине " + TrashBin.Days + " дней: «Настройки» → «Корзина»." : ""));
            return any;
        }

        /// <summary>
        /// Повреждённую копию этого сейфа — переименовать в «… (повреждён дата)» и записать файл заново из сейфа.
        /// .exe — так же, программа берётся из этого сейфа.
        /// </summary>
        static SyncReport Repair(Session session, string path)
        {
            string dir = Path.GetDirectoryName(path), name = Path.GetFileNameWithoutExtension(path), ext = Path.GetExtension(path);
            string old = Path.Combine(dir, name + " (повреждён " + DateTime.Now.ToString("yyyy-MM-dd HH-mm") + ")" + ext + ".old");
            File.Move(path, old);
            try
            {
                if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)) { session.SaveCopy(path); return new SyncReport { AddedThere = session.Data.Entries.Count }; }
                return session.SyncWith(path, null);   // файла нет — создаётся с ПИН-слоем этого ПК
            }
            catch { if (!File.Exists(path)) File.Move(old, path); throw; }
        }

        static string Where(string p)
        {
            string root = Path.GetPathRoot(p);
            string label = "";
            try { var d = new DriveInfo(root); label = d.IsReady && !string.IsNullOrEmpty(d.VolumeLabel) ? " (" + d.VolumeLabel + ")" : ""; } catch { }
            return root.TrimEnd('\\') + label + " " + Path.GetFileName(p);
        }

        /// <summary>Кнопка «Синхронизировать»: сама находит флешку и сейф на ней. path — файл, выбранный вручную (или null).</summary>
        public static bool Run(Window owner, Session session, string path = null)
        {
            if (!PinConfirm.Ask(owner, session)) return false;   // первый слой: подтвердить ПИН перед синхронизацией
            if (session.IsDuress)
            {
                // подставной сейф ничего не пишет на флешку; сообщение — как при обычной ошибке, без слова «подставной»
                if (path == null) Dlg.Warn(owner, "Флешка не найдена.\n\nПодключите флешку и нажмите ещё раз. Другой ПК или папка — «Настройки» → «Выбрать файл вручную».");
                else Dlg.Error(owner, "Синхронизация не выполнена:\nУстройство недоступно. Подключите флешку и повторите.");
                return false;
            }
            if (path == null)
            {
                var found = SelfStore.FindSyncTargets();
                if (found.Count == 1) path = found[0];
                else if (found.Count > 1)
                {
                    int i = ChooseWindow.Ask(owner, "Найдено несколько сейфов", "С каким синхронизировать?", found);
                    if (i < 0) return false;
                    path = found[i];
                }
                else
                {
                    var drives = SelfStore.SyncDrives();
                    if (drives.Count == 0)
                    {
                        Dlg.Warn(owner, "Флешка не найдена.\n\nПодключите флешку и нажмите ещё раз. Другой ПК или папка — «Настройки» → «Выбрать файл вручную».");
                        return false;
                    }
                    var names = drives.Select(d => d.Name.TrimEnd('\\') + "  " + (string.IsNullOrEmpty(d.VolumeLabel) ? "Флешка" : d.VolumeLabel)).ToList();
                    int i = drives.Count == 1 ? 0 : ChooseWindow.Ask(owner, "Флешки", "На какой создать файл синхронизации?", names);
                    if (i < 0) return false;
                    if (!Dlg.Ask(owner, "На флешке " + names[i] + " ещё нет сейфа.\n\nСоздать файл " + Session.SyncFileName + "? В нём будут ваши записи в зашифрованном виде — " +
                                        "открыть его можно только мастер-паролем. Телефон и другой ПК найдут его сами.", "Создать", "Отмена")) return false;
                    path = Path.Combine(drives[i].RootDirectory.FullName, Session.SyncFileName);
                }
            }
            string pwd = null;
            try
            {
                if (File.Exists(path))
                {
                    byte[] head = SelfStore.ReadHead(path);   // только начало сейфа — файл с медиа может весить сотни МБ
                    if (head == null) { Dlg.Warn(owner, "В файле " + Path.GetFileName(path) + " нет сейфа WhiteDawn."); return false; }
                    if (!VaultCodec.SameKeys(head, session.Keys))
                    {
                        pwd = PasswordPrompt.Ask(owner, "Другой сейф", "Это не копия этого сейфа. Мастер-пароль того сейфа:");
                        if (pwd == null) return false;
                    }
                }
                bool created = !File.Exists(path);
                const string wait = "Синхронизирую с флешкой…\nБольшой сейф пишется на флешку не сразу. Не вынимайте её.";
                SyncReport r = null;
                try { BusyWindow.Run(owner, wait, () => { r = session.SyncWith(path, pwd); }); }
                catch (ClockSkewException cs)
                {
                    if (!Dlg.Ask(owner, cs.Text, "Всё равно синхронизировать", "Отмена")) return false;
                    BusyWindow.Run(owner, wait, () => { r = session.SyncWith(path, pwd, true); });
                }
                string where = Path.GetPathRoot(path).TrimEnd('\\') + " " + Path.GetFileName(path);
                Dlg.Info(owner, created ? "Файл синхронизации создан: " + where + "\nЗаписей в нём: " + r.AddedThere + "." :
                    r.NothingToDo ? "Сейфы уже одинаковые — менять нечего.\n" + where :
                    "Синхронизация готова.\n\nЗдесь: " + SyncReport.Line(r.AddedHere, r.ChangedHere, r.DeletedHere) +
                    "\nНа флешке (" + where + "): " + SyncReport.Line(r.AddedThere, r.ChangedThere, r.DeletedThere) +
                    (r.DeletedHere + r.DeletedThere > 0 ? "\n\nУдалённое лежит в корзине " + TrashBin.Days + " дней: «Настройки» → «Корзина»." : ""));
                return true;
            }
            catch (WrongPasswordException) { Dlg.Warn(owner, "Неверный пароль того сейфа."); }
            catch (Exception ex) { Dlg.Error(owner, "Синхронизация не выполнена:\n" + ex.Message + Hints.Write(ex)); }
            finally { owner.Cursor = null; }
            return false;
        }
    }

    /// <summary>Выбор одного варианта из списка — кнопками.</summary>
    class ChooseWindow : ChromeWindow
    {
        int result = -1;

        ChooseWindow(Window owner, string title, string text, IList<string> items) : base(title, 520, Math.Min(640, 220 + items.Count * 56))
        {
            if (owner != null && owner.IsVisible) Owner = owner;
            var s = new StackPanel { Margin = new Thickness(26, 4, 26, 16) };
            s.Children.Add(U.M(U.T(text, "Body"), 0, 0, 0, 12));
            for (int i = 0; i < items.Count; i++)
            {
                int n = i;
                var b = U.Btn(items[i], () => { result = n; Close(); }, null, "Ghost");
                b.HorizontalAlignment = HorizontalAlignment.Stretch; b.HorizontalContentAlignment = HorizontalAlignment.Left; b.Margin = new Thickness(0, 0, 0, 8);
                s.Children.Add(b);
            }
            Body = Scroll(s, 0, 0);
            AddFooter("Отмена", Close);
        }

        public static int Ask(Window owner, string title, string text, IList<string> items)
        {
            var w = new ChooseWindow(owner, title, text, items);
            w.ShowDialog();
            return w.result;
        }
    }

    // ───────────────────────── Корзина ─────────────────────────
    class TrashWindow : ChromeWindow
    {
        public bool Changed;
        readonly VaultData data;
        readonly StackPanel list = new StackPanel();

        public TrashWindow(Window owner, VaultData d) : base("Корзина", 720, 760, true)
        {
            if (owner != null) Owner = owner;
            data = d;
            var s = new StackPanel { Margin = new Thickness(28, 0, 28, 16) };
            s.Children.Add(U.T("Корзина", "H1"));
            s.Children.Add(U.M(U.T("Удалённые записи — здесь, вручную или при синхронизации, " + TrashBin.Days + " дней. Вернуть — кнопкой справа; " +
                                   "при следующей синхронизации запись вернётся и на флешку и телефон.", "MutedText", 13), 0, 6, 0, 14));
            s.Children.Add(list);
            Body = Scroll(s, 0, 0);
            AddFooter("Закрыть", Close, null, "Primary");
            Fill();
        }

        void Fill()
        {
            list.Children.Clear();
            var items = data.Trash.OrderByDescending(t => t.When).ToList();
            if (items.Count == 0) { list.Children.Add(U.T("Корзина пуста.", "MutedText")); return; }
            foreach (var t in items)
            {
                var item = t;
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.Children.Add(U.Avatar(t.Entry, 34));
                int left = Math.Max(0, TrashBin.Days - (int)(DateTime.Now - t.When).TotalDays);
                var info = U.Stack(new TextBlock { Text = t.Entry.Title.Length > 0 ? t.Entry.Title : Kinds.Name(t.Entry.Kind), Foreground = R.B("Text"), FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis },
                                   new TextBlock { Text = "удалено " + t.When.ToString("dd.MM.yyyy HH:mm") + "  ·  " + t.Entry.Subtitle + "  ·  удалится навсегда через " + left + " дн", Foreground = R.B("Muted"), FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis });
                info.Margin = new Thickness(12, 0, 12, 0); info.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(info, 1); g.Children.Add(info);
                var back = U.Btn("Вернуть", () => { TrashBin.Restore(data, item); Changed = true; Fill(); }, null, "Ghost");
                back.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(back, 2); g.Children.Add(back);
                list.Children.Add(new Border { Child = g, Background = R.B("Card"), CornerRadius = new CornerRadius(10), Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(0, 0, 0, 4) });
            }
        }
    }

    // ───────────────────────── Журнал изменений ─────────────────────────
    class JournalWindow : ChromeWindow
    {
        const int Shown = 500;
        readonly VaultData data;
        readonly StackPanel list = new StackPanel();
        readonly Chips filter = new Chips();

        public JournalWindow(Window owner, VaultData d) : base("Журнал изменений", 760, 800, true)
        {
            if (owner != null) Owner = owner;
            data = d;
            var s = new StackPanel { Margin = new Thickness(28, 0, 28, 16) };
            s.Children.Add(U.T("Журнал изменений", "H1"));
            s.Children.Add(U.M(U.T("Кто и когда добавил, изменил или удалил запись — на этом ПК, на флешке или телефоне. Пароли в журнал не пишутся.", "MutedText", 13), 0, 6, 0, 14));
            filter.Add("Все", 0, true);
            filter.Add("Добавлено", (int)ChangeAction.Added);
            filter.Add("Изменено", (int)ChangeAction.Changed);
            filter.Add("Удалено", (int)ChangeAction.Deleted);
            filter.Add("Синхронизации", (int)ChangeAction.Synced);
            filter.Changed += Fill;
            s.Children.Add(filter);
            s.Children.Add(U.M(list, 0, 10, 0, 0));
            Body = Scroll(s, 0, 0);
            AddFooter("Закрыть", Close, null, "Primary");
            Fill();
        }

        void Fill()
        {
            list.Children.Clear();
            int f = (int)filter.Selected;
            var items = data.Journal.Where(c => f == 0 || (int)c.Action == f).OrderByDescending(c => c.When).Take(Shown).ToList();
            if (items.Count == 0) { list.Children.Add(U.T("Пока пусто. Записи появятся после первых изменений.", "MutedText")); return; }
            var alive = new HashSet<string>(data.Entries.Select(e => e.Id));
            DateTime day = DateTime.MinValue;
            foreach (var c in items)
            {
                if (c.When.Date != day)
                {
                    day = c.When.Date;
                    string head = day == DateTime.Today ? "Сегодня" : day == DateTime.Today.AddDays(-1) ? "Вчера" : day.ToString("d MMMM yyyy");
                    list.Children.Add(U.T(head.ToUpperInvariant(), "Section"));
                }
                string glyph = c.Action == ChangeAction.Added ? G.Add : c.Action == ChangeAction.Changed ? G.Edit : c.Action == ChangeAction.Deleted ? G.Delete : G.Clock;
                string tone = c.Action == ChangeAction.Added ? "Good" : c.Action == ChangeAction.Deleted ? "Bad" : c.Action == ChangeAction.Changed ? "Warn" : "Muted";
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(56) });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.Children.Add(new TextBlock { Text = c.When.ToString("HH:mm"), Foreground = R.B("Muted"), FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center });
                var ic = U.M(U.Glyph(glyph, 15, R.B(tone)), 0, 0, 12, 0);
                ic.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(ic, 1); g.Children.Add(ic);
                string title = c.Action == ChangeAction.Synced ? "Синхронизация с " + c.Title : (c.Title.Length > 0 ? c.Title : "без названия");
                bool gone = c.Action != ChangeAction.Synced && c.Action != ChangeAction.Deleted && !alive.Contains(c.EntryId);
                var t = U.Stack(new TextBlock { Text = title, Foreground = R.B("Text"), FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis },
                                new TextBlock { Text = (c.Action == ChangeAction.Synced ? "" : c.Verb + "  ·  ") + c.Device + (gone ? "  ·  позже удалено" : ""), Foreground = R.B("Muted"), FontSize = 12 });
                Grid.SetColumn(t, 2); g.Children.Add(t);
                list.Children.Add(new Border { Child = g, Background = R.B("Card"), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 8, 14, 8), Margin = new Thickness(0, 0, 0, 4) });
            }
            if (items.Count == Shown) list.Children.Add(U.M(U.T("Показаны последние " + Shown + ".", "MutedText", 12), 0, 8, 0, 0));
        }
    }
}
