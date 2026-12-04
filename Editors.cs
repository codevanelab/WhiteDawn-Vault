// WhiteDawn Vault — редактор записи, продление срока, генератор паролей, настройки, смена пароля, почтовые сервисы.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace WhiteDawnSafe
{
    // ───────────────────────── Редактор записи ─────────────────────────
    class EntryEditor : ChromeWindow
    {
        public Entry Result;
        public bool Saved;
        readonly VaultData data;
        readonly bool isNew;
        readonly StackPanel form = new StackPanel { Margin = new Thickness(32, 4, 32, 10) };
        readonly Dictionary<string, Func<string>> values = new Dictionary<string, Func<string>>();
        readonly List<CustomRow> customRows = new List<CustomRow>();
        readonly DispatcherTimer tick = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        readonly List<Action> live = new List<Action>();
        TextBox title;
        Chips validity;
        DateBox from, to;
        TextBox remind;
        StackPanel customHost, filesHost;

        class CustomRow { public TextBox Name; public Func<string> Value; public bool Secret; }

        /// <summary>Открытый сейчас редактор — его черновик сохраняется при блокировке и выключении Windows.</summary>
        public static EntryEditor Open;
        string startHash;

        public EntryEditor(Window owner, VaultData data, Entry e, bool isNew) : base(isNew ? "Новая запись" : "Изменить запись", 780, 900, true)
        {
            Owner = owner; this.data = data; this.isNew = isNew; Result = e;
            MinWidth = 640; MinHeight = 520;
            Body = Scroll(form, 0, 0);
            AddFooter("Сохранить", Finish, G.Save, "Primary").IsDefault = false;
            AddFooter("Отмена", Close);
            tick.Tick += delegate { foreach (var a in live) a(); };
            tick.Start();
            Closed += delegate { tick.Stop(); if (Open == this) Open = null; };
            Build();
            bool prefilled = isNew && (e.Title.Length > 0 || e.Files.Count > 0);   // например, импортированный сертификат
            Collect();
            startHash = prefilled ? null : Serializer.Hash(e);
            Open = this;
            Loaded += delegate { title.Focus(); };
        }

        /// <summary>
        /// Черновик без проверок — для блокировки по времени и выключения Windows, чтобы введённое не пропало.
        /// null — сохранять нечего (новая запись пустая, ничего не менялось с прошлого черновика).
        /// Отдаётся копия: редактор остаётся открытым, если Windows всё-таки не выключилась.
        /// </summary>
        public Entry TakeDraft()
        {
            if (Saved || title == null) return null;
            Collect();
            string h = Serializer.Hash(Result);
            if (h == startHash) return null;
            startHash = h;
            var d = Result.Clone();
            if (d.Title.Length == 0) d.Title = Lang.T("Черновик ") + DateTime.Now.ToString("dd.MM.yyyy HH:mm");
            return d;
        }

        void Collect()
        {
            if (title == null) return;
            Result.Title = title.Text.Trim();
            foreach (var kv in values) Result[kv.Key] = kv.Value().Trim().Length == 0 ? "" : kv.Value();
            Result.Temporary = (string)validity.Selected == "temp";
            if (from.Valid) Result.ValidFrom = from.Value;
            if (to.Valid) Result.ValidTo = to.Value;
            int d;
            if (int.TryParse(remind.Text, out d)) Result.RemindDays = Math.Max(0, Math.Min(365, d));
            Result.Custom = customRows.Select(r => new CustomField { Name = r.Name.Text.Trim(), Value = r.Value(), Secret = r.Secret })
                                      .Where(c => c.Name.Length + c.Value.Length > 0).ToList();
        }

        void Build()
        {
            form.Children.Clear(); values.Clear(); live.Clear(); customRows.Clear();
            var e = Result;

            form.Children.Add(U.M(U.T(isNew ? "Новая запись" : "Изменить запись", "H1"), 0, 0, 0, 14));
            var kind = new Chips();
            kind.Add("Почта", EntryKind.Email, e.Kind == EntryKind.Email);
            kind.Add("Аккаунт", EntryKind.Account, e.Kind == EntryKind.Account);
            kind.Add("Ключ / сертификат", EntryKind.KeyCert, e.Kind == EntryKind.KeyCert);
            kind.Add("Заметка", EntryKind.Note, e.Kind == EntryKind.Note);
            kind.Add("Медиафайлы", EntryKind.Media, e.Kind == EntryKind.Media);
            kind.Changed += delegate { Collect(); Result.Kind = (EntryKind)kind.Selected; Dispatcher.BeginInvoke((Action)Build); };
            form.Children.Add(kind);

            if (e.Kind == EntryKind.Email) BuildService();
            if (e.Kind == EntryKind.KeyCert)
            {
                var imp = U.Btn("Загрузить файл — определю сам (ключ, сертификат, токен, .env)", () => { Collect(); if (SmartFill()) Build(); }, "\uE898", "Ghost");
                imp.HorizontalAlignment = HorizontalAlignment.Left; imp.Margin = new Thickness(0, 6, 0, 0);
                form.Children.Add(imp);
            }

            Caption("Название *");
            string hint = e.Kind == EntryKind.Email ? "Как вы различаете этот ящик: nova, рабочая, для покупок…"
                        : e.Kind == EntryKind.Account ? "Например: Steam, Kaspi, Wildberries"
                        : e.Kind == EntryKind.KeyCert ? "Например: Ключ Android WhiteDawn" : "О чём эта заметка";
            title = U.Input(hint);
            title.Text = e.Title;
            title.FontSize = 15;
            form.Children.Add(title);

            foreach (var f in Kinds.Fields(e))
            {
                if (f.Key == "service") continue;
                if (f.Key == "keytype") { BuildKeyType(); continue; }
                AddInput(f);
            }

            // срок действия
            Section("Срок действия");
            validity = new Chips();
            validity.Add("Постоянный — бессрочно", "perm", !e.Temporary);
            validity.Add("Временный — до даты и времени", "temp", e.Temporary);
            form.Children.Add(validity);
            var tempPanel = new StackPanel { Margin = new Thickness(0, 4, 0, 0) };
            from = new DateBox(e.ValidFrom ?? DateTime.Now);
            to = new DateBox(e.ValidTo ?? DateTime.Now.AddYears(1));
            remind = U.Input();
            remind.Width = 64; remind.Text = e.RemindDays.ToString();
            tempPanel.Children.Add(U.Wrap(U.M(U.T("с", "MutedText"), 0, 0, 8, 0), U.M(from, 0, 0, 14, 0), U.M(U.T("до", "MutedText"), 0, 0, 8, 0), U.M(to, 0, 0, 14, 0),
                                          U.M(U.T("напомнить за", "MutedText"), 0, 0, 8, 0), U.M(remind, 0, 0, 8, 0), U.T("дн", "MutedText")));
            foreach (UIElement c in ((WrapPanel)tempPanel.Children[0]).Children) ((FrameworkElement)c).VerticalAlignment = VerticalAlignment.Center;
            var quick = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            foreach (var q in new[] { new[] { "+1 месяц", "1" }, new[] { "+3 месяца", "3" }, new[] { "+6 месяцев", "6" }, new[] { "+1 год", "12" }, new[] { "+2 года", "24" } })
            {
                int months = int.Parse(q[1]);
                var b = U.Btn(q[0], () => { var start = from.Valid ? from.Value : DateTime.Now; to.Value = start.AddMonths(months); }, null, "Ghost");
                b.Margin = new Thickness(0, 0, 8, 0); b.Padding = new Thickness(12, 6, 12, 6);
                quick.Children.Add(b);
            }
            tempPanel.Children.Add(quick);
            form.Children.Add(tempPanel);
            Action sync = () => tempPanel.Visibility = (string)validity.Selected == "temp" ? Visibility.Visible : Visibility.Collapsed;
            validity.Changed += sync; sync();

            // свои поля
            Section("Дополнительные поля");
            form.Children.Add(U.M(U.T("Например: «PIN-код», «Кодовое слово», «Номер договора». Отметьте «Скрыто» для секретных.", "MutedText", 12.5), 0, 0, 0, 10));
            customHost = new StackPanel();
            form.Children.Add(customHost);
            foreach (var c in e.Custom) AddCustomRow(c.Name, c.Value, c.Secret);
            var addField = U.Btn("Добавить поле", () => AddCustomRow("", "", false), G.Add, "Ghost");
            addField.HorizontalAlignment = HorizontalAlignment.Left;
            form.Children.Add(addField);

            // файлы
            Section("Файлы: ключи, сертификаты, резервные коды");
            filesHost = new StackPanel();
            form.Children.Add(filesHost);
            FillFiles();
            var addFile = U.Btn("Добавить файл", AddFiles, G.Add, "Ghost");
            addFile.HorizontalAlignment = HorizontalAlignment.Left;
            form.Children.Add(addFile);
        }

        void Section(string text) { form.Children.Add(U.T(text.ToUpperInvariant(), "Section")); }
        void Caption(string text) { form.Children.Add(U.M(U.T(text, "Caption"), 0, 16, 0, 6)); }

        void BuildService()
        {
            Caption("Почтовый сервис");
            var chips = new Chips();
            string current = Mail.ServiceOf(Result);
            foreach (var p in Mail.All(data)) chips.Add(p[0], p[0], p[0] == current, Mail.ColorOf(p[0]) ?? "#7A84A6");
            if (current.Length > 0 && !Mail.All(data).Any(p => p[0] == current)) chips.Add(current, current, true, "#7A84A6");
            var own = U.Btn("Свой сервис", null, G.Add, "Ghost");
            own.Padding = new Thickness(12, 6, 14, 6); own.Margin = new Thickness(0, 0, 8, 8);
            own.Click += delegate
            {
                Collect();
                var name = MailServiceDialog.Ask(this, data);
                if (name == null) return;
                Result["service"] = name;
                var svc = Mail.All(data).First(p => p[0] == name);
                Result["url"] = svc[1];
                Build();
            };
            chips.Children.Add(own);
            values["service"] = () => (string)chips.Selected ?? "";
            chips.Changed += delegate
            {
                string name = (string)chips.Selected;
                var svc = Mail.All(data).FirstOrDefault(p => p[0] == name);
                if (svc == null) return;
                // ссылку подставляем, только если она пустая или от другого сервиса
                Func<string> url;
                if (values.TryGetValue("url", out url))
                {
                    string u = url();
                    if (u.Length == 0 || Mail.All(data).Any(p => p[1] == u)) { Collect(); Result["service"] = name; Result["url"] = svc[1]; Dispatcher.BeginInvoke((Action)Build); }
                }
            };
            form.Children.Add(chips);
        }

        void BuildKeyType()
        {
            Caption("Тип ключа");
            var chips = new Chips();
            foreach (var t in Kinds.KeyTypes) chips.Add(t, t, Result["keytype"] == t);
            if (Result["keytype"].Length > 0 && !Kinds.KeyTypes.Contains(Result["keytype"])) chips.Add(Result["keytype"], Result["keytype"], true);
            values["keytype"] = () => (string)chips.Selected ?? "";
            // у каждого типа ключа свои поля — перестраиваем форму сразу
            chips.Changed += delegate { Collect(); Dispatcher.BeginInvoke((Action)Build); };
            form.Children.Add(chips);
        }

        void AddInput(FieldDef f)
        {
            Caption(f.Label);
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition());
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(6, 2, 0, 0) };
            Func<string> get;
            Action<string> set;
            Action<Action> onChange;

            if (f.Secret && !f.Multiline)
            {
                var sb = new SecretBox(f.Mono, f.Hint);
                sb.Text = Result[f.Key];
                row.Children.Add(sb);
                get = () => sb.Text; set = v => sb.Text = v; onChange = a => sb.Changed += a;
                buttons.Children.Add(U.Icon(G.View, "Показать / скрыть", () => sb.Toggle()));
            }
            else
            {
                var tb = U.Input(f.Multiline ? null : f.Hint, f.Multiline, f.Mono);
                tb.Text = Result[f.Key];
                get = () => tb.Text; set = v => tb.Text = v; onChange = a => tb.TextChanged += delegate { a(); };
                if (f.Secret && f.Multiline)
                {
                    // многострочный секрет (закрытый ключ, резервные коды): закрыт шторкой, пока не нажать «глаз»
                    var host = new Grid();
                    host.Children.Add(tb);
                    var cover = new Border
                    {
                        Background = R.B("Input"), CornerRadius = new CornerRadius(9), BorderBrush = R.B("Line"), BorderThickness = new Thickness(1),
                        Child = new TextBlock { Text = Result[f.Key].Length > 0 ? "•••••••••••• скрыто — нажмите «глаз», чтобы изменить" : "Пусто — нажмите «глаз», чтобы вписать",
                                                Foreground = R.B("Faint"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(14, 0, 0, 0) }
                    };
                    host.Children.Add(cover);
                    row.Children.Add(host);
                    buttons.Children.Add(U.Icon(G.View, "Показать / скрыть", () => cover.Visibility = cover.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible));
                }
                else row.Children.Add(tb);
            }
            if (f.Action == FieldAction.Generate)
                buttons.Children.Add(U.Icon(G.Dice, "Сгенерировать пароль", () =>
                {
                    var g = new GeneratorWindow(this, true);
                    g.ShowDialog();
                    if (g.Value != null) set(g.Value);
                }));
            if (f.Action == FieldAction.KeyFile) buttons.Children.Add(U.Icon(G.Folder, "Загрузить из файла", () => LoadKeyText(set)));
            if (f.Action == FieldAction.Totp)
            {
                buttons.Children.Add(U.Icon(G.Folder, "Загрузить QR-код или файл с ключом 2FA", () => OtpFromFile(set)));
                buttons.Children.Add(U.Icon(G.Copy, "QR-код со скриншота в буфере (Win+Shift+S)", () => QrInto(set, true)));
                buttons.Children.Add(U.Icon(G.Settings, "Параметры 2FA: алгоритм, цифры, период", () =>
                {
                    var p = Totp.Parse(get());
                    if (p == null) { Dlg.Info(this, "Сначала вставьте ключ 2FA или загрузите QR-код."); return; }
                    string v = TotpParamsWindow.Ask(this, p, title.Text.Trim());
                    if (v != null) set(v);
                }));
            }
            if (!f.Multiline) buttons.Children.Add(U.Icon(G.Copy, "Копировать", () => SecureClip.Copy(get(), f.Secret)));
            Grid.SetColumn(buttons, 1);
            row.Children.Add(buttons);
            form.Children.Add(row);
            values[f.Key] = get;

            if (f.Action == FieldAction.Generate) form.Children.Add(U.Strength(get, onChange));
            if (f.Key == "recovery")
            {
                // резервные коды не переписывать руками: из файла, картинки (OCR Windows), QR или буфера
                var bar = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
                var fromFile = U.Btn("Загрузить коды из файла или картинки", () => CodesFromFile(set, get), G.Folder, "Ghost");
                fromFile.ToolTip = "Текстовый файл с кодами (Google, GitHub…), скриншот или фото кодов, QR-код";
                var fromClip = U.Btn("Вставить из буфера", () => CodesFromClipboard(set, get), G.Copy, "Ghost");
                fromClip.ToolTip = "Скопированный текст со страницы или скриншот (Win+Shift+S) — коды найдутся сами";
                fromClip.Margin = new Thickness(8, 0, 0, 0);
                bar.Children.Add(fromFile); bar.Children.Add(fromClip);
                form.Children.Add(bar);
            }
            if (f.Action == FieldAction.Totp)
            {
                var preview = new TextBlock { FontSize = 13, Margin = new Thickness(0, 7, 0, 0), TextWrapping = TextWrapping.Wrap };
                Action upd = () =>
                {
                    string v = get();
                    if (v.Trim().Length == 0) { preview.Text = "Вставьте ключ, который сайт показывает при включении 2FA (обычно под QR-кодом)."; preview.Foreground = R.B("Muted"); return; }
                    var p = Totp.Parse(v);
                    if (p == null) { preview.Text = "Ключ не распознан — проверьте, что скопирован полностью."; preview.Foreground = R.B("Bad"); return; }
                    preview.Text = "✓ Код сейчас: " + Totp.Pretty(Totp.Code(p, DateTime.UtcNow)) + "   ·   обновится через " + Totp.SecondsLeft(p, DateTime.UtcNow) + " с" +
                                   (p.Algorithm != "SHA1" || p.Digits != 6 || p.Period != 30 ? "   ·   " + p.Algorithm + ", " + p.Digits + " цифр, " + p.Period + " с" : "");
                    preview.Foreground = R.B("Good");
                };
                onChange(upd); upd(); live.Add(upd);
                var load = U.Btn("Загрузить QR или файл", () => OtpFromFile(set), G.Folder, "Ghost");
                load.HorizontalAlignment = HorizontalAlignment.Left; load.Margin = new Thickness(0, 8, 0, 0);
                load.ToolTip = "Картинка или скриншот с QR-кодом, или текстовый файл со ссылкой otpauth:// или ключом — ключ впишется сам";
                form.Children.Add(load);
                form.Children.Add(preview);
            }
        }

        void AddCustomRow(string name, string value, bool secret)
        {
            var row = new CustomRow { Secret = secret };
            var g = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.Name = U.Input("Название поля");
            row.Name.Text = name;
            g.Children.Add(row.Name);
            var valueHost = new ContentControl { Margin = new Thickness(8, 0, 0, 0) };
            Grid.SetColumn(valueHost, 1);
            g.Children.Add(valueHost);
            Action<string> makeValue = v =>
            {
                if (row.Secret)
                {
                    var sb = new SecretBox(false, "Значение"); sb.Text = v;
                    var inner = new Grid();
                    inner.ColumnDefinitions.Add(new ColumnDefinition());
                    inner.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    inner.Children.Add(sb);
                    var eye = U.Icon(G.View, "Показать / скрыть", () => sb.Toggle());
                    Grid.SetColumn(eye, 1); eye.Margin = new Thickness(4, 0, 0, 0);
                    inner.Children.Add(eye);
                    valueHost.Content = inner;
                    row.Value = () => sb.Text;
                }
                else
                {
                    var tb = U.Input("Значение"); tb.Text = v;
                    valueHost.Content = tb;
                    row.Value = () => tb.Text;
                }
            };
            makeValue(value);
            // галочка только переключает «скрыто» у этой строки — новых строк она не создаёт
            var hide = new CheckBox { Style = R.S("Check"), Content = "Скрыто", IsChecked = secret, Margin = new Thickness(12, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center };
            hide.Click += delegate { string v = row.Value(); row.Secret = hide.IsChecked == true; makeValue(v); };
            Grid.SetColumn(hide, 2);
            g.Children.Add(hide);
            var del = U.Icon(G.Delete, "Удалить поле", () => { customRows.Remove(row); customHost.Children.Remove(g); });
            Grid.SetColumn(del, 3);
            g.Children.Add(del);
            customRows.Add(row);
            customHost.Children.Add(g);
            if (name.Length == 0) Dispatcher.BeginInvoke((Action)(() => row.Name.Focus()), DispatcherPriority.Input);
        }

        void FillFiles()
        {
            filesHost.Children.Clear();
            foreach (var f in Result.Files.ToList())
            {
                var f0 = f;
                var g = new Grid { Margin = new Thickness(0, 0, 0, 6) };
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.Children.Add(U.M(U.Glyph(G.File, 15, R.B("Accent")), 4, 0, 12, 0));
                var t = U.T(f0.Name + "   ·   " + Math.Max(1, f0.Data.Length / 1024) + " КБ", "Body");
                t.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(t, 1); g.Children.Add(t);
                var del = U.Icon(G.Delete, "Убрать файл", () => { Result.Files.Remove(f0); FillFiles(); });
                Grid.SetColumn(del, 2); g.Children.Add(del);
                filesHost.Children.Add(new Border { Child = g, Background = R.B("Card"), CornerRadius = new CornerRadius(10), Padding = new Thickness(10, 4, 4, 4), Margin = new Thickness(0, 0, 0, 6) });
            }
        }

        void AddFiles()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Multiselect = true, Title = Lang.T("Добавить файлы в сейф") };
            if (d.ShowDialog(this) != true) return;
            foreach (string p in d.FileNames)
            {
                var info = new FileInfo(p);
                if (info.Length > 50L * 1024 * 1024) { Dlg.Warn(this, info.Name + ": больше 50 МБ — слишком большой для сейфа."); continue; }
                Result.Files.Add(new Attachment { Name = info.Name, Data = File.ReadAllBytes(p) });
            }
            FillFiles();
            Dlg.Info(this, "Файлы будут зашифрованы внутри сейфа. Оригиналы на диске остались — удалите их, если больше не нужны.");
        }

        /// <summary>QR-код 2FA из буфера (скриншот) → поле «2FA — секретный ключ».</summary>
        void QrInto(Action<string> set, bool fromClipboard)
        {
            if (!Clipboard.ContainsImage()) { Dlg.Info(this, "В буфере нет картинки. Сделайте скриншот QR-кода: Win+Shift+S, выделите код — и нажмите эту кнопку."); return; }
            string qr = Imaging.ScanQr(Clipboard.GetImage());
            if (qr == null) { Dlg.Warn(this, "QR-код не найден. Попробуйте скриншот покрупнее, чтобы код был целиком."); return; }
            ApplyOtp(set, qr);
        }

        /// <summary>
        /// Файл → ключ 2FA: картинка — читаю QR-код; текст (txt, json, csv, html…) — ищу ссылку otpauth:// или ключ Base32.
        /// Найденный ключ проверяется и вписывается сам.
        /// </summary>
        void OtpFromFile(Action<string> set)
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("QR-код или файл с ключом 2FA"),
                Filter = Lang.T("QR-код или файл с ключом|*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.webp;*.txt;*.json;*.csv;*.html;*.htm;*.xml;*.md|Все файлы|*.*") };
            if (d.ShowDialog(this) != true) return;
            byte[] b;
            try { b = File.ReadAllBytes(d.FileName); } catch (Exception ex) { Dlg.Error(this, "Файл не читается: " + ex.Message); return; }
            if (Aegis.Looks(b)) { OtpFromAegis(set, b); return; }
            var img = Imaging.TryLoad(b);
            if (img != null)
            {
                string qr = Imaging.ScanQr(img);
                if (qr == null) { Dlg.Warn(this, "QR-код на картинке не найден. Возьмите скриншот покрупнее, чтобы код был целиком."); return; }
                ApplyOtp(set, qr);
                return;
            }
            string text = b.Length < 5000000 ? Encoding.UTF8.GetString(b) : "";
            string key = Totp.FindInText(text), codes = Totp.FindBackupCodes(text);
            if (key == null && codes == null) { Dlg.Warn(this, "В файле нет ни QR-кода, ни ключа 2FA (ссылки otpauth:// или ключа из букв A–Z и цифр 2–7), ни резервных кодов."); return; }
            if (key != null) ApplyOtp(set, key);
            if (codes == null) return;
            // резервные коды — в своё поле (старые заменяются только с согласия)
            Collect();
            if (Result["recovery"].Trim().Length > 0 && Result["recovery"].Trim() != codes &&
                !Dlg.Ask(this, "В записи уже есть резервные коды. Заменить их кодами из файла (" + codes.Split('\n').Length + " шт.)?", "Заменить", "Оставить старые")) return;
            Result["recovery"] = codes;
            Dispatcher.BeginInvoke((Action)Build);
            if (key == null) Dlg.Info(this, "Ключа 2FA в файле нет, но найдены резервные коды: " + codes.Split('\n').Length + " шт. — они вписаны в «Резервные коды 2FA».");
        }

        /// <summary>Резервные коды из файла: картинка — QR-код или текст на ней (OCR Windows), иначе текстовый файл.</summary>
        void CodesFromFile(Action<string> set, Func<string> get)
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("Файл или картинка с резервными кодами"),
                Filter = Lang.T("Коды: текст или картинка|*.txt;*.csv;*.json;*.html;*.htm;*.md;*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.webp|Все файлы|*.*") };
            if (d.ShowDialog(this) != true) return;
            byte[] b;
            try { b = File.ReadAllBytes(d.FileName); } catch (Exception ex) { Dlg.Error(this, "Файл не читается: " + ex.Message); return; }
            var img = Imaging.TryLoad(b);
            if (img != null) { CodesFromImage(set, get, img); return; }
            PutCodes(set, get, b.Length < 5000000 ? Totp.FindBackupCodes(Encoding.UTF8.GetString(b)) : null, "файле", false);
        }

        /// <summary>Резервные коды из буфера: скопированный текст страницы или скриншот.</summary>
        void CodesFromClipboard(Action<string> set, Func<string> get)
        {
            if (Clipboard.ContainsImage()) { CodesFromImage(set, get, Clipboard.GetImage()); return; }
            if (Clipboard.ContainsText()) { PutCodes(set, get, Totp.FindBackupCodes(Clipboard.GetText()), "буфере", false); return; }
            Dlg.Info(this, "Буфер пуст. Скопируйте коды со страницы (выделить → Ctrl+C) или сделайте скриншот: Win+Shift+S — и нажмите ещё раз.");
        }

        void CodesFromImage(Action<string> set, Func<string> get, System.Windows.Media.Imaging.BitmapSource img)
        {
            string qr = Imaging.ScanQr(img);
            string codes = qr != null ? Totp.FindBackupCodes(qr) : null;
            if (codes != null) { PutCodes(set, get, codes, "QR-коде", false); return; }
            string text = null;
            byte[] png = Ocr.Prepare(img);
            BusyWindow.Run(this, "Читаю коды с картинки…", () => { text = Ocr.Read(png); });
            if (text == null) { Dlg.Warn(this, "Текст на картинке не распознан. Возьмите скриншот покрупнее и почётче — или скопируйте коды текстом."); return; }
            PutCodes(set, get, Totp.FindBackupCodes(text), "картинке", true);
        }

        /// <summary>Найденные коды → поле «Резервные коды 2FA» (старые заменяются только с согласия).</summary>
        void PutCodes(Action<string> set, Func<string> get, string codes, string where, bool recognized)
        {
            if (codes == null) { Dlg.Warn(this, "В " + where + " не нашлось резервных кодов: нужно хотя бы 4 кода (например «1234 5678» или «a1b2c-3d4e5»)."); return; }
            int n = codes.Split('\n').Length;
            string old = get().Trim();
            if (old.Length > 0 && old != codes &&
                !Dlg.Ask(this, "В записи уже есть резервные коды. Заменить их найденными (" + n + " шт.)?", "Заменить", "Оставить старые")) return;
            set(codes);
            Dlg.Info(this, "Вписано резервных кодов: " + n + "." + (recognized ? "\n\nКоды прочитаны с картинки — сверьте их с оригиналом (нажмите «глаз»): распознавание может спутать похожие символы, например 0 и O." : ""));
        }

        /// <summary>
        /// Экспорт Aegis у поля 2FA: ключ этой записи (тот же сервис и логин/почта) — сразу; подходящих нет или несколько — выбор из списка.
        /// Перенести всё разом — «Настройки» → «Перенести коды 2FA из Aegis».
        /// </summary>
        void OtpFromAegis(Action<string> set, byte[] file)
        {
            var items = AegisUi.Open(this, file);
            if (items == null) return;
            var ok = items.Where(x => x.Value != null).ToList();
            if (ok.Count == 0) { Dlg.Warn(this, "В экспорте Aegis нет поддерживаемых кодов (только коды по времени — TOTP)."); return; }
            Collect();
            var match = ok.Where(x => Aegis.Matches(Result, x)).ToList();
            Aegis.Item pick = match.Count == 1 ? match[0] : null;
            if (pick == null)
            {
                var list = match.Count > 1 ? match : ok;
                var names = list.Select(x => x.Issuer.Length > 0 && x.Name.Length > 0 ? x.Issuer + " · " + x.Name : (x.Issuer + x.Name).Length > 0 ? x.Issuer + x.Name : "без названия").ToList();
                int i = ChooseWindow.Ask(this, "Aegis", "Какой код 2FA вставить в эту запись?" +
                                         (match.Count == 0 ? " Подходящих по названию нет — выберите сами." : ""), names);
                if (i < 0) return;
                pick = list[i];
            }
            set(pick.Value);
            if (title.Text.Trim().Length == 0 && pick.Issuer.Length > 0) title.Text = pick.Issuer;
            Dlg.Info(this, "Ключ 2FA из Aegis вставлен: " + (pick.Issuer + " " + pick.Name).Trim() + ".\n\nНе забудьте «Сохранить». Перенести все коды разом — «Настройки» → «Перенести коды 2FA из Aegis».");
        }

        /// <summary>Строка из QR или файла → поле 2FA; из ссылки otpauth заодно название и почта, если они пустые.</summary>
        void ApplyOtp(Action<string> set, string qr)
        {
            if (!qr.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase) && Totp.Parse(qr) != null) { set(qr.Trim()); return; }   // голый ключ Base32
            if (!qr.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase)) { Dlg.Warn(this, "Это не QR-код 2FA. В нём:\n\n" + qr); return; }
            if (qr.StartsWith("otpauth-migration:", StringComparison.OrdinalIgnoreCase))
            { Dlg.Warn(this, "Это перенос из Google Authenticator (несколько аккаунтов сразу) — он не поддерживается. Возьмите QR-код с сайта для каждого аккаунта отдельно."); return; }
            if (Totp.Parse(qr) == null)
            { Dlg.Warn(this, "Этот QR-код 2FA не поддерживается: нужны коды по времени (TOTP) — SHA1/SHA256/SHA512, 6–8 цифр, как в Google Authenticator."); return; }
            set(qr);
            var f = Smart.FromOtpauth(qr, null);
            if (title.Text.Trim().Length == 0) title.Text = f.Entry.Title;
            Func<string> email;
            if (values.TryGetValue("email", out email) && email().Length == 0 && f.Entry["email"].Length > 0) { Collect(); Result["email"] = f.Entry["email"]; Dispatcher.BeginInvoke((Action)Build); }
        }

        /// <summary>Любой файл ключа: сам определяю тип и дополняю запись.</summary>
        bool SmartFill()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("Файл ключа, сертификата или токена — определю сам") };
            if (d.ShowDialog(this) != true) return false;
            var found = Smart.FromFile(d.FileName, File.ReadAllBytes(d.FileName), name => PasswordPrompt.Ask(this, "Пароль", "Пароль от " + name + ":"), null);
            var f = found.FirstOrDefault(x => x.Entry.Kind == EntryKind.KeyCert) ?? found.FirstOrDefault();
            if (f == null) { Dlg.Warn(this, "Не удалось распознать файл."); return false; }
            if (f.Entry.Kind != EntryKind.KeyCert)
            {
                Result.Files.AddRange(f.Entry.Files.Count > 0 ? f.Entry.Files : new List<Attachment> { new Attachment { Name = Path.GetFileName(d.FileName), Data = File.ReadAllBytes(d.FileName) } });
                Dlg.Info(this, "Это не ключ, а «" + f.What + "». Файл добавлен в запись.");
                return true;
            }
            foreach (var kv in f.Entry.F) if (Result[kv.Key].Length == 0 || kv.Key == "keytype") Result[kv.Key] = kv.Value;
            if (Result.Title.Length == 0) Result.Title = f.Entry.Title;
            Result.Files.AddRange(f.Entry.Files);
            Result.Custom.AddRange(f.Entry.Custom);
            if (f.Entry.Temporary) { Result.Temporary = true; Result.ValidFrom = f.Entry.ValidFrom; Result.ValidTo = f.Entry.ValidTo; }
            Dlg.Info(this, "Распознано: " + f.What + ". Поля заполнены — проверьте и сохраните.");
            return true;
        }

        /// <summary>
        /// Файл ключа → поле. Показываются все файлы: закрытый SSH-ключ обычно без расширения (id_ed25519), фильтр по расширениям его прятал.
        /// Рядом лежит пара (ключ ↔ ключ.pub) — подставляется и она; закрытый ключ всегда идёт в «Закрытый ключ», открытый — в «Открытый».
        /// </summary>
        void LoadKeyText(Action<string> set)
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("Файл ключа или сертификата (закрытый SSH-ключ — файл без расширения)"),
                Filter = Lang.T("Все файлы ключей|*.*|Ключи и сертификаты с расширением|*.pem;*.pub;*.key;*.crt;*.cer;*.asc;*.txt") };
            if (d.ShowDialog(this) != true) return;
            string own = ReadKeyText(d.FileName);
            if (own == null)
            {
                Result.Files.Add(new Attachment { Name = Path.GetFileName(d.FileName), Data = File.ReadAllBytes(d.FileName) });
                FillFiles();
                Dlg.Info(this, "Это двоичный файл — он добавлен в «Файлы» записи.");
                return;
            }
            string pairPath = d.FileName.EndsWith(".pub", StringComparison.OrdinalIgnoreCase) ? d.FileName.Substring(0, d.FileName.Length - 4) : d.FileName + ".pub";
            string pair = File.Exists(pairPath) ? ReadKeyText(pairPath) : null;
            if (!values.ContainsKey("privatekey") || !values.ContainsKey("publickey") || (!IsPrivateKey(own) && pair == null)) { set(own); return; }

            // раскладываем по полям: закрытый — в «Закрытый ключ», открытый — в «Открытый»
            Collect();
            string priv = IsPrivateKey(own) ? own : pair != null && IsPrivateKey(pair) ? pair : null;
            string pub = !IsPrivateKey(own) ? own : pair != null && !IsPrivateKey(pair) ? pair : null;
            var replace = new List<string>();
            if (priv != null && Result["privatekey"].Trim().Length > 0 && Result["privatekey"].Trim() != priv.Trim()) replace.Add("закрытый");
            if (pub != null && Result["publickey"].Trim().Length > 0 && Result["publickey"].Trim() != pub.Trim()) replace.Add("открытый");
            if (replace.Count > 0 && !Dlg.Ask(this, "В записи уже есть " + string.Join(" и ", replace) + " ключ. Заменить ключами из файлов?", "Заменить", "Отмена")) return;
            if (priv != null) Result["privatekey"] = priv;
            if (pub != null) Result["publickey"] = pub;
            Dispatcher.BeginInvoke((Action)Build);
            if (priv != null && pub != null)
                Dlg.Info(this, "Загружена пара ключей:\n• закрытый — " + Path.GetFileName(IsPrivateKey(own) ? d.FileName : pairPath) +
                               "\n• открытый — " + Path.GetFileName(IsPrivateKey(own) ? pairPath : d.FileName));
        }

        /// <summary>Текст ключа из файла; null — файл двоичный или большой.</summary>
        static string ReadKeyText(string path)
        {
            try
            {
                byte[] b = File.ReadAllBytes(path);
                bool text = b.Length < 200000 && b.All(x => x == 9 || x == 10 || x == 13 || (x >= 32 && x < 127));
                return text ? Encoding.ASCII.GetString(b) : null;
            }
            catch { return null; }
        }

        static bool IsPrivateKey(string text) { return text.Contains("PRIVATE KEY"); }

        public static bool ImportCertificate(Window owner, Entry e)
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("Файл сертификата"), Filter = Lang.T("Сертификаты и хранилища|*.cer;*.crt;*.pem;*.der;*.pfx;*.p12;*.jks;*.keystore|Все файлы|*.*") };
            if (d.ShowDialog(owner) != true) return false;
            string pwd = null;
            if (CertImport.NeedsPassword(d.FileName))
            {
                pwd = PasswordPrompt.Ask(owner, "Пароль хранилища", "Пароль от " + Path.GetFileName(d.FileName) + ":");
                if (pwd == null) return false;
            }
            try
            {
                byte[] bytes = File.ReadAllBytes(d.FileName);
                var cert = CertImport.Load(bytes, pwd);
                if (cert == null) throw new Exception("в файле нет сертификата");
                DateTime? oldTo = e.ValidTo;
                CertImport.Fill(e, cert);
                string ext = Path.GetExtension(d.FileName).ToLowerInvariant();
                if (e["keytype"].Length == 0) e["keytype"] = ext == ".jks" || ext == ".keystore" ? Kinds.KeyTypes[2] : Kinds.KeyTypes[0];
                if (pwd != null && e["keypass"].Length == 0) e["keypass"] = pwd;
                e.Files.RemoveAll(x => x.Name == Path.GetFileName(d.FileName));
                e.Files.Add(new Attachment { Name = Path.GetFileName(d.FileName), Data = bytes });
                if (oldTo.HasValue && e.ValidTo != oldTo)
                    e.History.Add(DateTime.Now.ToString("dd.MM.yyyy HH:mm") + ": загружен новый сертификат, действует до " + e.ValidTo.Value.ToString("dd.MM.yyyy HH:mm"));
                Dlg.Info(owner, "Сертификат прочитан.\n\nВладелец: " + e["subject"] + "\nИздатель: " + e["issuer"] +
                                "\nДействует: " + cert.NotBefore.ToString("dd.MM.yyyy HH:mm") + " — " + cert.NotAfter.ToString("dd.MM.yyyy HH:mm") + "\n\nФайл сохранён в записи.");
                return true;
            }
            catch (Exception ex)
            {
                Dlg.Warn(owner, "Не удалось прочитать сертификат: " + ex.Message +
                                "\n\nПроверьте пароль. Старые хранилища JKS не читаются — только PKCS#12 (.p12, .pfx, современные .jks). Данные можно ввести вручную.");
                return false;
            }
        }

        void Finish()
        {
            Collect();
            if (Result.Title.Length == 0) { Dlg.Warn(this, "Введите название — по нему вы будете находить запись."); title.Focus(); return; }
            if (Result["totp"].Length > 0 && Totp.Parse(Result["totp"]) == null) { Dlg.Warn(this, "Ключ 2FA не распознан. Исправьте его или очистите поле."); return; }
            if (Result.Temporary)
            {
                if (!from.Valid || !to.Valid) { Dlg.Warn(this, "Даты срока действия введите в виде дд.мм.гггг чч:мм."); return; }
                if (to.Value <= from.Value) { Dlg.Warn(this, "Дата «до» должна быть позже даты «с»."); return; }
            }
            Saved = true;
            Close();
        }
    }

    // ───────────────────────── Продление ─────────────────────────
    class RenewWindow : ChromeWindow
    {
        public bool Saved;
        readonly Entry e;
        readonly DateBox to;
        readonly CheckBox permanent = new CheckBox { Content = "Сделать постоянным (без срока)", Margin = new Thickness(0, 16, 0, 0) };

        public RenewWindow(Window owner, Entry entry) : base("Продлить срок", 600, 600)
        {
            Owner = owner; e = entry;
            permanent.Style = R.S("Check");
            var s = new StackPanel { Margin = new Thickness(30, 4, 30, 16) };
            s.Children.Add(U.T(e.Title, "H1"));
            string color = e.IsExpired ? "Bad" : e.ExpiresSoon ? "Warn" : "Good";
            s.Children.Add(U.M(U.Pill("Сейчас: до " + (e.ValidTo.HasValue ? e.ValidTo.Value.ToString("dd.MM.yyyy HH:mm") : "—") + " · " + e.TimeLeft, color), 0, 10, 0, 18));
            s.Children.Add(U.T("Новый срок — до", "Caption"));
            DateTime start = e.ValidTo.HasValue && e.ValidTo.Value > DateTime.Now ? e.ValidTo.Value : DateTime.Now;
            to = new DateBox(start.AddYears(1)) { HorizontalAlignment = HorizontalAlignment.Left };
            s.Children.Add(to);
            var quick = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            foreach (var q in new[] { new[] { "+1 месяц", "1" }, new[] { "+3 месяца", "3" }, new[] { "+6 месяцев", "6" }, new[] { "+1 год", "12" }, new[] { "+2 года", "24" } })
            {
                int m = int.Parse(q[1]);
                var b = U.Btn(q[0], () => to.Value = start.AddMonths(m), null, "Ghost");
                b.Margin = new Thickness(0, 0, 8, 8); b.Padding = new Thickness(12, 6, 12, 6);
                quick.Children.Add(b);
            }
            s.Children.Add(quick);
            permanent.Click += delegate { to.IsEnabled = quick.IsEnabled = permanent.IsChecked != true; };
            s.Children.Add(permanent);
            if (e.Kind == EntryKind.KeyCert)
            {
                var load = U.Btn("Загрузить новый сертификат из файла", () => { if (EntryEditor.ImportCertificate(this, e)) { Saved = true; Close(); } }, G.Cert, "Ghost");
                load.HorizontalAlignment = HorizontalAlignment.Left; load.Margin = new Thickness(0, 16, 0, 0);
                s.Children.Add(load);
            }
            var how = U.Card(U.Stack(U.T("Как это работает", "H2", 14), U.M(U.T(
                "Настоящий сертификат продлевает тот, кто его выдал: удостоверяющий центр, банк (ЭЦП), Let's Encrypt, Google Play. " +
                "Получили новый файл — загрузите его кнопкой выше, даты обновятся сами. Если срок продлён без нового файла " +
                "(подписка, временный пароль) — просто укажите новую дату.", "MutedText", 13), 0, 6, 0, 0)), 14);
            how.Margin = new Thickness(0, 20, 0, 0);
            s.Children.Add(how);
            Body = Scroll(s, 0, 0);
            AddFooter("Продлить", Apply, G.Refresh, "Primary");
            AddFooter("Отмена", Close);
        }

        void Apply()
        {
            string stamp = DateTime.Now.ToString("dd.MM.yyyy HH:mm") + ": ";
            if (permanent.IsChecked == true) { e.Temporary = false; e.History.Add(stamp + "сделан постоянным"); }
            else
            {
                if (!to.Valid) { Dlg.Warn(this, "Введите дату в виде дд.мм.гггг чч:мм."); return; }
                if (to.Value <= DateTime.Now) { Dlg.Warn(this, "Новая дата должна быть в будущем."); return; }
                e.ValidTo = to.Value;
                e.History.Add(stamp + "продлён до " + to.Value.ToString("dd.MM.yyyy HH:mm"));
            }
            Saved = true;
            Close();
        }
    }

    // ───────────────────────── Генератор паролей ─────────────────────────
    class GeneratorWindow : ChromeWindow
    {
        public string Value;
        readonly TextBlock output = new TextBlock { FontSize = 22, TextWrapping = TextWrapping.Wrap, Foreground = R.B("Text") };
        readonly Chips length = new Chips();
        readonly CheckBox upper = Opt("Заглавные A–Z"), lower = Opt("Строчные a–z"), digits = Opt("Цифры 0–9"), symbols = Opt("Символы !@#$"),
                          noLookAlike = Opt("Без похожих символов: I l 1 O 0");
        readonly StackPanel strengthHost = new StackPanel();
        event Action changed;

        static CheckBox Opt(string text) { return new CheckBox { Content = text, IsChecked = true, Margin = new Thickness(0, 0, 22, 12) }; }

        public GeneratorWindow(Window owner, bool pick) : base("Генератор паролей", 600, 560)
        {
            Owner = owner;
            output.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            var s = new StackPanel { Margin = new Thickness(30, 4, 30, 16) };
            s.Children.Add(U.M(U.T("Генератор паролей", "H1"), 0, 0, 0, 16));
            var box = new Border { Background = R.B("Input"), CornerRadius = new CornerRadius(12), Padding = new Thickness(18, 16, 18, 16), BorderBrush = R.B("Line"), BorderThickness = new Thickness(1) };
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.Children.Add(output);
            var tools = U.Row(U.Icon(G.Refresh, "Ещё вариант", Make), U.Icon(G.Copy, "Копировать", () => SecureClip.Copy(output.Text)));
            Grid.SetColumn(tools, 1);
            g.Children.Add(tools);
            box.Child = g;
            s.Children.Add(box);
            s.Children.Add(strengthHost);
            s.Children.Add(U.M(U.T("Длина", "Caption"), 0, 18, 0, 6));
            foreach (int n in new[] { 12, 16, 20, 24, 32, 48, 64 }) length.Add(n.ToString(), n, n == 20);
            length.Changed += Make;
            s.Children.Add(length);
            s.Children.Add(U.M(U.T("Символы", "Caption"), 0, 10, 0, 8));
            var opts = new WrapPanel();
            foreach (var c in new[] { upper, lower, digits, symbols, noLookAlike }) { c.Style = R.S("Check"); c.Click += delegate { Make(); }; opts.Children.Add(c); }
            s.Children.Add(opts);
            Body = s;
            strengthHost.Children.Add(U.Strength(() => output.Text, a => changed += a));
            if (pick) AddFooter("Использовать", () => { Value = output.Text; Close(); }, G.Check, "Primary");
            AddFooter("Копировать", () => SecureClip.Copy(output.Text), G.Copy);
            AddFooter("Закрыть", Close);
            Make();
        }

        void Make()
        {
            output.Text = Crypto.Generate((int)(length.Selected ?? 20), upper.IsChecked == true, lower.IsChecked == true, digits.IsChecked == true,
                                          symbols.IsChecked == true, noLookAlike.IsChecked == true);
            if (changed != null) changed();
        }
    }

    // ───────────────────────── Почтовый сервис ─────────────────────────
    class MailServiceDialog : ChromeWindow
    {
        string result;
        readonly VaultData data;
        readonly TextBox name = U.Input("Например: Tuta Mail, GMX, Zoho"), url = U.Input("https://…");

        MailServiceDialog(Window owner, VaultData d) : base("Почтовый сервис", 480, 360)
        {
            Owner = owner; data = d;
            var s = new StackPanel { Margin = new Thickness(28, 4, 28, 16) };
            s.Children.Add(U.T("Добавить почтовый сервис", "H2"));
            s.Children.Add(U.M(U.T("Он появится в разделе «Почта» и в быстром выборе при добавлении ящика.", "MutedText", 13), 0, 6, 0, 10));
            s.Children.Add(U.M(U.T("Название сервиса", "Caption"), 0, 10, 0, 6));
            s.Children.Add(name);
            s.Children.Add(U.M(U.T("Ссылка для входа", "Caption"), 0, 14, 0, 6));
            s.Children.Add(url);
            Body = s;
            AddFooter("Добавить", Ok, G.Add, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { name.Focus(); };
        }

        void Ok()
        {
            string n = name.Text.Trim(), u = url.Text.Trim();
            if (n.Length == 0) { Dlg.Warn(this, "Введите название сервиса."); return; }
            if (u.Length > 0 && !u.Contains("://")) u = "https://" + u;
            Mail.AddCustom(data, n, u);
            result = n;
            Close();
        }

        public static string Ask(Window owner, VaultData d)
        {
            var w = new MailServiceDialog(owner, d);
            w.ShowDialog();
            return w.result;
        }
    }

    // ───────────────────────── Настройки ─────────────────────────
    class SettingsWindow : ChromeWindow
    {
        public bool Changed;
        readonly Session session;
        readonly StackPanel s = new StackPanel { Margin = new Thickness(30, 4, 30, 20) };

        public SettingsWindow(Window owner, Session ses) : base("Настройки", 660, 820, true)
        {
            Owner = owner; session = ses;
            Body = Scroll(s, 0, 0);
            AddFooter("Готово", Close, null, "Primary");
            Build();
        }

        void Section(string t) { s.Children.Add(U.T(t.ToUpperInvariant(), "Section")); }

        Button Act(string text, string glyph, Action a)
        {
            var b = U.Btn(text, a, glyph, "Ghost");
            b.HorizontalAlignment = HorizontalAlignment.Left; b.Margin = new Thickness(0, 0, 0, 8);
            return b;
        }

        void Build()
        {
            s.Children.Clear();
            var d = session.Data;
            s.Children.Add(U.T("Настройки", "H1"));

            Section("Язык / Language");
            var langChips = new Chips();
            langChips.Add("Русский", "ru", !Lang.En);
            langChips.Add("English", "en", Lang.En);
            langChips.Changed += delegate { Lang.Set((string)langChips.Selected); };
            s.Children.Add(langChips);
            s.Children.Add(U.M(U.T("Язык интерфейса. Названия и содержимое ваших записей не переводятся.", "MutedText", 12), 0, 6, 0, 4));

            Section("Защита от скриншотов");
            bool on = ScreenGuard.On;
            var status = new TextBlock { Text = on ? "Защита от скриншотов включена" : "Защита от скриншотов выключена",
                                         Foreground = R.B(on ? "Good" : "Bad"), FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            var sw = new CheckBox { Style = R.S("Switch"), IsChecked = on, VerticalAlignment = VerticalAlignment.Center };
            sw.Click += delegate { d.ScreenProtect = sw.IsChecked == true; ScreenGuard.Set(d.ScreenProtect); Changed = true; Build(); };
            var top = new Grid();
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            top.ColumnDefinitions.Add(new ColumnDefinition());
            top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            top.Children.Add(U.M(U.Glyph(G.Shield, 20, R.B(on ? "Good" : "Bad")), 0, 0, 14, 0));
            Grid.SetColumn(status, 1); top.Children.Add(status);
            Grid.SetColumn(sw, 2); top.Children.Add(sw);
            var card = U.Card(U.Stack(top, U.M(U.T(on
                ? "Окна сейфа на скриншотах, записи экрана и в демонстрации (Zoom, Discord, Telegram) видны чёрными."
                : "Сейчас окна сейфа видны на скриншотах, записи и демонстрации экрана. Включите, если не делитесь экраном с поддержкой.", "MutedText", 13), 34, 8, 0, 0),
                U.M(U.T("Окно входа скрыто от записи экрана всегда, независимо от этой настройки.", "MutedText", 12), 34, 6, 0, 0)), 18);
            card.Background = R.B(on ? "GoodSoft" : "BadSoft");
            s.Children.Add(card);

            Section("Безопасность");
            s.Children.Add(U.T("Автоблокировка без действий", "Caption"));
            var lockChips = new Chips();
            foreach (int m in new[] { 1, 3, 5, 10, 15, 30, 0 }) lockChips.Add(m == 0 ? "никогда" : m + " мин", m, d.AutoLockMinutes == m);
            lockChips.Changed += delegate { d.AutoLockMinutes = (int)lockChips.Selected; Changed = true; };
            s.Children.Add(lockChips);
            s.Children.Add(U.M(U.T("Очищать буфер обмена через", "Caption"), 0, 8, 0, 5));
            var clipChips = new Chips();
            foreach (int c in new[] { 10, 20, 30, 60 }) clipChips.Add(c + " с", c, d.ClipboardSeconds == c);
            clipChips.Changed += delegate { d.ClipboardSeconds = (int)clipChips.Selected; Changed = true; };
            s.Children.Add(clipChips);
            s.Children.Add(U.M(Act("Сменить мастер-пароль", G.Key, ChangePassword), 0, 10, 0, 8));
            s.Children.Add(Act("Проверка целостности", G.Shield, Integrity));

            PinSection();

            Section("Почтовые сервисы");
            var custom = Mail.Custom(d);
            if (custom.Count == 0) s.Children.Add(U.M(U.T("Своих сервисов пока нет. Готовые: Gmail, Proton, Tuta, Outlook, Яндекс, Mail.ru, iCloud.", "MutedText", 13), 0, 0, 0, 10));
            foreach (var c in custom)
            {
                string n = c[0];
                var g = new Grid { Margin = new Thickness(0, 0, 0, 6) };
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                g.Children.Add(U.Stack(U.T(n, "Body"), U.T(c[1], "MutedText", 12)));
                var del = U.Icon(G.Delete, "Удалить сервис (ящики останутся)", () => { Mail.RemoveCustom(d, n); Changed = true; Build(); });
                Grid.SetColumn(del, 1); g.Children.Add(del);
                s.Children.Add(new Border { Child = g, Background = R.B("Card"), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 8, 6, 8), Margin = new Thickness(0, 0, 0, 6) });
            }
            s.Children.Add(Act("Добавить почтовый сервис", G.Add, () => { if (MailServiceDialog.Ask(this, d) != null) { Changed = true; Build(); } }));

            Section("Синхронизация");
            var last = d.Journal.LastOrDefault(c => c.Action == ChangeAction.Synced);
            s.Children.Add(U.M(U.T("Сейф на флешке или другом ПК: изменения объединяются в обе стороны. Если запись правили в двух местах — остаётся более свежая правка, " +
                                   "старый пароль сохраняется в истории. Удалённое удаляется и там.", "MutedText", 13), 0, 0, 0, 6));
            s.Children.Add(U.M(U.T(last == null ? "Синхронизаций ещё не было." : "Последняя: " + last.When.ToString("dd.MM.yyyy HH:mm") + " — " + last.Title, "Caption"), 0, 0, 0, 10));
            s.Children.Add(Act("Синхронизировать всё: флешки и диски", "", () => { if (SyncUi.RunAll(this, session, false)) { Changed = true; Build(); } }));
            s.Children.Add(Act("Выбрать файл вручную (другой ПК, папка)…", G.Open, SyncNow));
            s.Children.Add(Act("Журнал изменений (" + d.Journal.Count + ")", G.Clock, () => new JournalWindow(this, d).ShowDialog()));
            s.Children.Add(Act("Корзина — удалённые записи (" + d.Trash.Count + ")", G.Delete, () =>
            {
                var w = new TrashWindow(this, d);
                w.ShowDialog();
                if (w.Changed) { Changed = true; Build(); }
            }));

            Section("Данные");
            s.Children.Add(Act("Перенести записи из другого сейфа (.exe / .wds)", G.Folder, Import));
            s.Children.Add(Act("Перенести коды 2FA из Aegis (файл экспорта .json)", G.Shield, () => { if (AegisUi.Run(this, session)) { Changed = true; Build(); } }));
            s.Children.Add(Act("Чистая копия программы — без данных", G.Save, CleanCopy));
            s.Children.Add(Act("Ярлык на рабочем столе", G.Open, () =>
            {
                try { SelfStore.DesktopShortcut(); Dlg.Info(this, "Ярлык создан. Если переместите сейф — создайте ярлык заново."); }
                catch (Exception ex) { Dlg.Error(this, ex.Message); }
            }));

            Section("Где хранится сейф");
            s.Children.Add(U.Card(U.Stack(U.T("Внутри файла", "Caption"), U.T(SelfStore.ExePath, "Body"),
                U.M(U.T("Отпечаток программы", "Caption"), 0, 12, 0, 5), MonoText(LoginWindow.Fingerprint(SelfStore.ProgramHash())),
                U.M(U.T("Скопируйте файл на флешку или другой компьютер — откроется с вашими данными. Рядом ничего не нужно: ни папок, ни установки.", "MutedText", 13), 0, 12, 0, 0)), 16));
        }

        void PinSection()
        {
            Section("Защита входа — ПИН и метка");
            if (session.IsDuress)
            {
                // подставной сейф: метка и журнал видны как обычно, менять первый слой нельзя (кнопок нет, а не «запрещено»)
                var dm = session.Mark;
                var drow = U.Row(U.M(MarkBadge.Pattern(dm.Pattern, 56), 0, 0, 14, 0),
                                 U.Stack(U.T(string.IsNullOrEmpty(dm.Name) ? "ПИН включён" : dm.Name, "Body"),
                                         U.T(string.IsNullOrEmpty(dm.Phrase) ? "Личная метка задана" : "« " + dm.Phrase + " »", "MutedText", 12.5),
                                         U.T("Входов: " + dm.LoginCount, "MutedText", 12)));
                s.Children.Add(U.M(U.Card(drow, 14), 0, 0, 0, 10));
                s.Children.Add(Act("Журнал входов (" + dm.Attempts.Count + ")", G.Clock, () => new AttemptsWindow(this, dm).ShowDialog()));
                return;
            }

            if (session.HasPin)
            {
                bool progOk = session.Mark.TrustedHash != null && Crypto.Same(session.Mark.TrustedHash, SelfStore.ProgramHash());
                var row = U.Row(U.M(MarkBadge.Pattern(session.Mark.Pattern, 56), 0, 0, 14, 0),
                                U.Stack(U.T(string.IsNullOrEmpty(session.Mark.Name) ? "ПИН включён" : session.Mark.Name, "Body"),
                                        U.T(string.IsNullOrEmpty(session.Mark.Phrase) ? "Личная метка задана" : "« " + session.Mark.Phrase + " »", "MutedText", 12.5),
                                        U.T("Входов: " + session.Mark.LoginCount + (progOk ? " · программа совпадает" : " · программа отличается"), "MutedText", 12)));
                s.Children.Add(U.M(U.Card(row, 14), 0, 0, 0, 10));
                s.Children.Add(U.M(U.T("ПИН открывает только метку. Он не защищает сами записи — их по-прежнему держит мастер-пароль. ПИН из 6 цифр с чужой копии файла можно подобрать, поэтому главный знак подлинности — ваша метка, а не надпись.", "MutedText", 12.5), 0, 0, 0, 10));
                s.Children.Add(Act("Сменить ПИН и метку", G.Key, () => { var w = new PinSetupWindow(this, session); w.ShowDialog(); if (w.Saved) { Changed = true; Build(); } }));
                s.Children.Add(Act("Журнал входов (" + session.Mark.Attempts.Count + ")", G.Clock, () => new AttemptsWindow(this, session.Mark).ShowDialog()));
                s.Children.Add(Act(session.HasDuressPin ? "Убрать ПИН под принуждением" : "Задать ПИН под принуждением…", G.Shield, Duress));
                s.Children.Add(Act("Убрать ПИН и метку", G.Delete, RemovePin));
            }
            else if (session.EnteredWithoutPin)
            {
                s.Children.Add(U.M(U.T("Вы вошли без ПИНа. Чтобы задать новый ПИН, сначала уберите старый (это удалит метку и подставной ПИН).", "MutedText", 13), 0, 0, 0, 8));
                s.Children.Add(Act("Убрать ПИН и метку", G.Delete, RemovePin));
            }
            else
            {
                s.Children.Add(U.M(U.T("Первый слой: ПИН открывает вашу личную метку (имя, фразу, узор) до мастер-пароля. По метке вы сразу видите, что перед вами ваш настоящий сейф, а не подделка.", "MutedText", 13), 0, 0, 0, 8));
                s.Children.Add(Act("Настроить ПИН и метку", G.Lock, () => { var w = new PinSetupWindow(this, session); w.ShowDialog(); if (w.Saved) { Changed = true; Build(); } }));
            }
        }

        void RemovePin()
        {
            if (!Dlg.Ask(this, "Убрать ПИН и личную метку? При следующих запусках ПИН спрашиваться не будет, вход сразу по мастер-паролю. Данные не пострадают.", "Убрать", "Отмена")) return;
            try { session.RemovePin(); Changed = true; Build(); }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
        }

        void Duress()
        {
            if (session.HasDuressPin)
            {
                if (!Dlg.Ask(this, "Убрать ПИН под принуждением и его подставной сейф?", "Убрать", "Отмена")) return;
                try { session.RemoveDuressPin(); Changed = true; Build(); } catch (Exception ex) { Dlg.Error(this, ex.Message); }
                return;
            }
            var w = new DuressSetupWindow(this, session);
            w.ShowDialog();
            if (w.Saved) { Changed = true; Build(); }
        }

        static TextBlock MonoText(string t)
        {
            var x = U.T(t, "Body", 15);
            x.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            return x;
        }

        void ChangePassword()
        {
            var f = new ChangePasswordWindow(this);
            f.ShowDialog();
            if (f.NewPassword == null) return;
            if (!session.IsDuress)   // подставной сейф пароль «принимает» любой — проверка выдала бы его
            {
                try { Session.Open(f.Current).Close(); }
                catch (WrongPasswordException) { Dlg.Warn(this, "Текущий пароль неверный."); return; }
            }
            try { session.ChangePassword(f.NewPassword); Dlg.Info(this, "Мастер-пароль изменён.\n\nСтарые резервные копии открываются старым паролем — сделайте новую копию."); }
            catch (Exception ex) { Dlg.Error(this, "Не удалось сменить пароль: " + ex.Message); }
        }

        void Integrity()
        {
            byte[] now = SelfStore.ProgramHash();
            bool same = Crypto.Same(now, session.TrustedProgramHash);
            Dlg.Info(this, (same ? "✓ Программа совпадает с доверенной версией." : "⚠ Программа отличается от доверенной версии!") +
                           "\nОтпечаток: " + LoginWindow.Fingerprint(now) +
                           "\n\n✓ Данные сейфа целы: подлинность проверена при входе (HMAC-SHA256)." +
                           "\n\nШифрование AES-256, ключ из мастер-пароля через PBKDF2-SHA256, " + VaultKeys.DefaultIterations.ToString("N0") + " итераций.");
        }

        void Import()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = Lang.T("Сейф WhiteDawn (*.exe;*.wds)|*.exe;*.wds"), Title = Lang.T("Другой сейф") };
            if (dlg.ShowDialog(this) != true) return;
            if (string.Equals(Path.GetFullPath(dlg.FileName), Path.GetFullPath(SelfStore.ExePath), StringComparison.OrdinalIgnoreCase)) return;
            string pwd = PasswordPrompt.Ask(this, "Другой сейф", "Мастер-пароль того сейфа:");
            if (pwd == null) return;
            try
            {
                var other = Session.ReadForeign(dlg.FileName, pwd);
                var ids = new HashSet<string>(session.Data.Entries.Select(x => x.Id));
                int added = 0;
                foreach (var e in other.Entries) if (ids.Add(e.Id)) { session.Data.Entries.Add(e); added++; }
                Changed = true;
                Dlg.Info(this, "Добавлено записей: " + added + (other.Entries.Count > added ? "\nУже были в сейфе: " + (other.Entries.Count - added) : ""));
            }
            catch (WrongPasswordException) { Dlg.Warn(this, "Неверный пароль."); }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
        }

        void SyncNow()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = Lang.T("Сейф WhiteDawn (*.wdsync;*.exe)|*.wdsync;*.exe"), Title = Lang.T("Другой сейф — флешка, другой ПК, папка") };
            var usb = SelfStore.SyncDrives().FirstOrDefault();
            if (usb != null) dlg.InitialDirectory = usb.RootDirectory.FullName;
            if (dlg.ShowDialog(this) != true) return;
            if (string.Equals(Path.GetFullPath(dlg.FileName), Path.GetFullPath(SelfStore.ExePath), StringComparison.OrdinalIgnoreCase))
            {
                Dlg.Warn(this, "Это этот же сейф. Выберите копию на флешке или другом диске.");
                return;
            }
            if (SyncUi.Run(this, session, dlg.FileName)) { Changed = true; Build(); }
        }

        void CleanCopy()
        {
            var dlg = new Microsoft.Win32.SaveFileDialog { Filter = Lang.T("Программа (*.exe)|*.exe"), FileName = Lang.T("WhiteDawnSafe-чистый.exe"), Title = Lang.T("Чистая копия программы") };
            if (dlg.ShowDialog(this) != true) return;
            try { SelfStore.SaveClean(dlg.FileName); Dlg.Info(this, "Готово. В этой копии нет ваших данных — при запуске она предложит создать новый сейф."); }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
        }
    }

    class ChangePasswordWindow : ChromeWindow
    {
        public string Current, NewPassword;
        readonly SecretBox current = new SecretBox(), pass1 = new SecretBox(), pass2 = new SecretBox();

        /// <summary>knownCurrent — текущий пароль уже известен (перенос из слабого сейфа): поле «текущий» не спрашивается.</summary>
        public ChangePasswordWindow(Window owner, string knownCurrent = null) : base("Сменить мастер-пароль", 480, knownCurrent == null ? 520 : 440)
        {
            if (owner != null && owner.IsVisible) Owner = owner;
            var s = new StackPanel { Margin = new Thickness(28, 4, 28, 16) };
            s.Children.Add(U.T(knownCurrent == null ? "Сменить мастер-пароль" : "Новый мастер-пароль", "H2"));
            if (knownCurrent == null) { s.Children.Add(U.M(U.T("Текущий мастер-пароль", "Caption"), 0, 16, 0, 6)); s.Children.Add(current); }
            else current.Text = knownCurrent;
            s.Children.Add(U.M(U.T("Новый — не меньше 12 символов, без повторов, 1234 и qwerty", "Caption"), 0, 16, 0, 6)); s.Children.Add(pass1);
            s.Children.Add(U.Strength(() => pass1.Text, a => pass1.Changed += a));
            s.Children.Add(U.M(U.T("Повторите новый", "Caption"), 0, 12, 0, 6)); s.Children.Add(pass2);
            Body = s;
            AddFooter("Сменить", () =>
            {
                string weak = Crypto.MasterProblem(pass1.Text);
                if (weak != null) { Dlg.Warn(this, weak); return; }   // слабый мастер-пароль не принимается
                if (pass1.Text != pass2.Text) { Dlg.Warn(this, "Новые пароли не совпадают."); return; }
                if (pass1.Text == current.Text) { Dlg.Warn(this, "Новый пароль совпадает с текущим."); return; }
                Current = current.Text; NewPassword = pass1.Text;
                Close();
            }, G.Key, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { if (knownCurrent == null) current.Focus(); else pass1.Focus(); };
        }
    }

    /// <summary>
    /// Параметры 2FA вручную: алгоритм, цифры, период. Результат — новое значение поля «2FA»: ключ (обычные настройки)
    /// или ссылка otpauth://totp/ с параметрами — тот же формат, что в QR-коде и на телефоне. Сам ключ на экран не выводится.
    /// </summary>
    class TotpParamsWindow : ChromeWindow
    {
        public string Value;
        readonly Totp.Params p;
        readonly string label;
        readonly StackPanel body = new StackPanel();
        string alg;
        int digits, period;

        public TotpParamsWindow(Window owner, Totp.Params p, string label) : base("Параметры 2FA", 520, 450)
        {
            if (owner != null && owner.IsVisible) Owner = owner;
            SizeToContent = SizeToContent.Height;
            this.p = p; this.label = p.Label.Length > 0 ? p.Label : label;
            alg = p.Algorithm; digits = p.Digits; period = p.Period;
            Body = U.M(body, 26, 6, 26, 18);
            Build();
            AddFooter("Готово", () => { Value = Totp.Build(p.Secret, alg, digits, period, this.label); Close(); }, null, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
        }

        void Build()
        {
            body.Children.Clear();
            var hint = U.T("Обычно менять не нужно: почти все сайты используют SHA1, 6 цифр и 30 секунд. Меняйте, только если сайт указал другое.", "MutedText");
            hint.TextWrapping = TextWrapping.Wrap;
            body.Children.Add(U.M(hint, 0, 0, 0, 8));
            body.Children.Add(Choice("Алгоритм", Totp.Algorithms, alg, v => alg = v));
            body.Children.Add(Choice("Цифр в коде", new[] { "6", "7", "8" }, digits.ToString(CultureInfo.InvariantCulture), v => digits = int.Parse(v, CultureInfo.InvariantCulture)));
            var periods = new List<string> { "15", "30", "60", "90", "120" };
            string cur = period.ToString(CultureInfo.InvariantCulture);
            if (!periods.Contains(cur)) periods.Add(cur);
            body.Children.Add(Choice("Новый код каждые, секунд", periods.ToArray(), cur, v => period = int.Parse(v, CultureInfo.InvariantCulture)));
            var test = Totp.Parse(Totp.Build(p.Secret, alg, digits, period, label));
            if (test != null)
            {
                var now = U.T("Код с этими параметрами сейчас: " + Totp.Pretty(Totp.Code(test, DateTime.UtcNow)) + " — сверьте с тем, что ждёт сайт.", "Body", 13, R.B("Good"));
                now.TextWrapping = TextWrapping.Wrap;
                body.Children.Add(U.M(now, 0, 12, 0, 0));
            }
        }

        UIElement Choice(string title, string[] options, string current, Action<string> pick)
        {
            var row = new WrapPanel();
            foreach (var o in options)
            {
                string v = o;
                var b = U.Btn(v, () => { pick(v); Build(); }, null, v == current ? "Primary" : "BaseButton");
                b.Margin = new Thickness(0, 0, 6, 6); b.MinWidth = 58;
                row.Children.Add(b);
            }
            return U.Stack(U.M(U.T(title, "Caption"), 0, 8, 0, 6), row);
        }

        public static string Ask(Window owner, Totp.Params p, string label)
        {
            var w = new TotpParamsWindow(owner, p, label);
            w.ShowDialog();
            return w.Value;
        }
    }
}
