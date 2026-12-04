// WhiteDawn Vault — первый слой входа: ПИН, личная метка с узором, журнал попыток, ПИН под принуждением.
// ПИН открывает только метку (фразу, узор, имя, отчёт о программе). Данные по-прежнему под мастер-паролем.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace WhiteDawnSafe
{
    /// <summary>Блокировка перебора ПИНа в пределах этого процесса: 5 ошибок → 1 мин, далее 5, 15, 30, 60 мин.</summary>
    static class PinGate
    {
        public static int Fails;
        public static DateTime LockUntil;
        public static readonly List<DateTime> SessionFails = new List<DateTime>();
        static readonly int[] Tiers = { 1, 5, 15, 30, 60 };

        public static void Wrong()
        {
            Fails++; SessionFails.Add(DateTime.Now);
            if (Fails >= 5)
            {
                int idx = Math.Min(Fails - 5, Tiers.Length - 1);
                LockUntil = DateTime.Now.AddMinutes(Tiers[idx]);
            }
        }

        public static void Reset() { Fails = 0; LockUntil = DateTime.MinValue; }
        public static int LockSecondsLeft { get { return LockUntil > DateTime.Now ? (int)Math.Ceiling((LockUntil - DateTime.Now).TotalSeconds) : 0; } }
    }

    /// <summary>Личная метка владельца: узор (из зерна Pattern), фраза и имя сейфа. Подделка их не знает.</summary>
    static class MarkBadge
    {
        static readonly string[] Pal = { "#F08A3C", "#5B8DEF", "#3CCB7F", "#A66BE8", "#E8577A", "#2BB5C4", "#C9A24A", "#6FB1FF" };

        public static Color ColorOf(int seed, int shift)
        {
            string hex = Pal[(int)(((uint)seed + (uint)shift * 2246822519u) % (uint)Pal.Length)];
            return (Color)ColorConverter.ConvertFromString(hex);
        }

        /// <summary>Квадратный узор-идентикон из зерна Pattern (симметричный, узнаваемый с одного взгляда).</summary>
        public static Border Pattern(int seed, double size)
        {
            var c1 = ColorOf(seed, 0);
            var c2 = ColorOf(seed, 3);
            var grid = new Grid { Width = size, Height = size };
            for (int i = 0; i < 5; i++) { grid.ColumnDefinitions.Add(new ColumnDefinition()); grid.RowDefinitions.Add(new RowDefinition()); }
            for (int col = 0; col < 3; col++)
                for (int row = 0; row < 5; row++)
                {
                    uint h = (uint)seed * 2654435761u + (uint)(col * 5 + row) * 40503u;
                    if (((h >> 17) & 1) == 0) continue;
                    foreach (int c in (col == 2 ? new[] { 2 } : new[] { col, 4 - col }))
                    {
                        var cell = new Border { Background = new SolidColorBrush(((col + row) & 1) == 0 ? c1 : c2), Margin = new Thickness(size * 0.03), CornerRadius = new CornerRadius(size * 0.04) };
                        Grid.SetColumn(cell, c); Grid.SetRow(cell, row);
                        grid.Children.Add(cell);
                    }
                }
            return new Border
            {
                Width = size, Height = size, CornerRadius = new CornerRadius(size * 0.16), Padding = new Thickness(size * 0.1),
                Background = new LinearGradientBrush(Color.FromRgb(28, 31, 44), Color.FromRgb(18, 20, 28), 45),
                BorderBrush = new SolidColorBrush(c1) { Opacity = 0.5 }, BorderThickness = new Thickness(1.5), Child = grid
            };
        }

        /// <summary>Метка целиком: узор + фраза + имя сейфа.</summary>
        public static FrameworkElement Full(PinMark m, double patternSize = 92)
        {
            var s = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center };
            var p = Pattern(m.Pattern, patternSize); p.HorizontalAlignment = HorizontalAlignment.Center;
            s.Children.Add(p);
            if (!string.IsNullOrEmpty(m.Name))
            {
                var name = U.T(m.Name, "H2"); name.HorizontalAlignment = HorizontalAlignment.Center; name.Margin = new Thickness(0, 12, 0, 0);
                s.Children.Add(name);
            }
            if (!string.IsNullOrEmpty(m.Phrase))
            {
                var ph = U.T("« " + m.Phrase + " »", "Body"); ph.HorizontalAlignment = HorizontalAlignment.Center;
                ph.TextAlignment = TextAlignment.Center; ph.TextWrapping = TextWrapping.Wrap; ph.MaxWidth = 320; ph.Margin = new Thickness(0, 4, 0, 0);
                ph.Foreground = R.B("Text");
                s.Children.Add(ph);
            }
            return s;
        }

        /// <summary>Строки отчёта: совпадает ли программа, какой вход по счёту, прошлый вход, путь.</summary>
        public static FrameworkElement Report(PinMark m)
        {
            var s = new StackPanel { Margin = new Thickness(0, 14, 0, 0) };
            bool progOk = m.TrustedHash != null && Crypto.Same(m.TrustedHash, SelfStore.ProgramHash());
            s.Children.Add(Line(progOk, progOk ? "Программа совпадает с подтверждённой"
                : "Программа отличается от подтверждённой. Не обновляли её — не вводите пароль. Обновляли — введите пароль и подтвердите «Да, я обновил»"));
            s.Children.Add(Line(true, "Вход № " + (m.LoginCount + 1)));
            if (m.LoginCount > 0 && m.LastLogin.Ticks > 0)
                s.Children.Add(Line(true, "Прошлый вход: " + m.LastLogin.ToString("dd.MM.yyyy HH:mm") + (string.IsNullOrEmpty(m.LastDevice) ? "" : ", " + m.LastDevice)));
            int fails = PinGate.SessionFails.Count;
            if (fails > 0) s.Children.Add(Line(false, "Неудачных попыток ПИНа перед этим входом: " + fails));
            return s;
        }

        static FrameworkElement Line(bool ok, string text)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 3, 0, 3) };
            row.Children.Add(U.M(U.Glyph(ok ? G.Check : G.Warn, 13, R.B(ok ? "Good" : "Bad")), 0, 1, 9, 0));
            row.Children.Add(new TextBlock { Text = text, Foreground = R.B(ok ? "Muted" : "Bad"), FontSize = 12.5, TextWrapping = TextWrapping.Wrap, MaxWidth = 330, VerticalAlignment = VerticalAlignment.Center });
            return row;
        }
    }

    /// <summary>Окно ПИНа — первый слой. Открывает метку обычным ПИНом или подставной сейф ПИНом под принуждением.</summary>
    class PinWindow : ChromeWindow
    {
        public PinMark Mark;      // открытая метка (обычная или подставная)
        public string Pin;        // введённый ПИН (или восстановленный по секретному слову)

        readonly byte[] payload;
        string buffer = "";
        readonly StackPanel dots = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 4) };
        readonly TextBlock error = new TextBlock { FontSize = 13, Foreground = R.B("Bad"), Margin = new Thickness(0, 10, 0, 0), TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center };
        readonly Button openBtn;
        readonly DispatcherTimer lockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        Grid pad;

        public PinWindow() : base("WhiteDawn Vault", 440, 660, false, false)
        {
            AlwaysGuarded = true;
            AddLanguageButton();
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            payload = SelfStore.ReadPayload(SelfStore.ExePath);

            var s = new StackPanel { Margin = new Thickness(44, 10, 44, 20) };
            s.Children.Add(U.M(U.LogoImage(72), 0, 4, 0, 10));
            var title = U.T("WhiteDawn Vault", "H1"); title.HorizontalAlignment = HorizontalAlignment.Center;
            s.Children.Add(title);
            var sub = U.T("Введите ПИН", "MutedText"); sub.HorizontalAlignment = HorizontalAlignment.Center; sub.Margin = new Thickness(0, 2, 0, 16);
            s.Children.Add(sub);
            s.Children.Add(dots);
            s.Children.Add(error);

            pad = new Grid { Margin = new Thickness(0, 18, 0, 0), HorizontalAlignment = HorizontalAlignment.Center };
            for (int i = 0; i < 3; i++) pad.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
            for (int i = 0; i < 4; i++) pad.RowDefinitions.Add(new RowDefinition { Height = new GridLength(62) });
            string[] keys = { "1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "⌫" };
            for (int i = 0; i < keys.Length; i++)
            {
                if (keys[i].Length == 0) continue;
                string k = keys[i];
                var b = new Button { Content = k, Style = R.S("BaseButton"), FontSize = 20, Margin = new Thickness(6), Height = 50 };
                b.Click += delegate { Press(k); };
                Grid.SetColumn(b, i % 3); Grid.SetRow(b, i / 3);
                pad.Children.Add(b);
            }
            s.Children.Add(pad);

            openBtn = U.Btn("Открыть", Submit, G.Lock, "Primary");
            openBtn.IsDefault = true; openBtn.Margin = new Thickness(0, 18, 0, 0); openBtn.Padding = new Thickness(16, 12, 16, 12);
            s.Children.Add(openBtn);

            var forgot = U.Btn("Забыл ПИН", OnForgot);
            forgot.HorizontalAlignment = HorizontalAlignment.Center; forgot.Margin = new Thickness(0, 14, 0, 0);
            s.Children.Add(forgot);

            Body = s;
            Draw();
            lockTimer.Tick += delegate { Draw(); if (PinGate.LockSecondsLeft == 0) { lockTimer.Stop(); error.Text = ""; } };
            if (PinGate.LockSecondsLeft > 0) lockTimer.Start();
            Loaded += delegate { Focus(); };
            PreviewKeyDown += OnKey;
        }

        void OnKey(object sender, KeyEventArgs e)
        {
            if (PinGate.LockSecondsLeft > 0) return;
            if (e.Key >= Key.D0 && e.Key <= Key.D9) { Press(((int)(e.Key - Key.D0)).ToString()); e.Handled = true; }
            else if (e.Key >= Key.NumPad0 && e.Key <= Key.NumPad9) { Press(((int)(e.Key - Key.NumPad0)).ToString()); e.Handled = true; }
            else if (e.Key == Key.Back) { Press("⌫"); e.Handled = true; }
        }

        void Press(string k)
        {
            if (PinGate.LockSecondsLeft > 0) return;
            error.Text = "";
            if (k == "⌫") { if (buffer.Length > 0) buffer = buffer.Substring(0, buffer.Length - 1); }
            else if (buffer.Length < 20) buffer += k;
            Draw();
        }

        void Draw()
        {
            dots.Children.Clear();
            int n = Math.Max(buffer.Length, 6);
            for (int i = 0; i < n; i++)
                dots.Children.Add(new Ellipse { Width = 12, Height = 12, Margin = new Thickness(5, 0, 5, 0), Fill = i < buffer.Length ? R.B("Accent") : R.B("Line") });
            int left = PinGate.LockSecondsLeft;
            bool locked = left > 0;
            openBtn.IsEnabled = !locked && buffer.Length > 0;
            if (pad != null) foreach (Button b in pad.Children.OfType<Button>()) b.IsEnabled = !locked;
            if (locked)
            {
                error.Foreground = R.B("Bad");
                error.Text = left >= 60 ? "Слишком много попыток. Подождите " + (left / 60) + " мин " + (left % 60) + " с"
                                        : "Слишком много попыток. Подождите " + left + " с";
            }
        }

        void Submit()
        {
            if (PinGate.LockSecondsLeft > 0 || buffer.Length == 0) return;
            var m = MarkCodec.TryOpen(payload, buffer);
            if (m == null)
            {
                PinGate.Wrong();
                buffer = "";
                error.Foreground = R.B("Bad");
                error.Text = "Неверный ПИН.";
                Draw();
                if (PinGate.LockSecondsLeft > 0) lockTimer.Start();
                return;
            }
            PinGate.Reset();
            Mark = m; Pin = buffer;
            DialogResult = true;
        }

        void OnForgot()
        {
            if (PinGate.LockSecondsLeft > 0) return;   // подбор секретного слова — под той же блокировкой, что и ПИН
            string word = PasswordPrompt.Ask(this, "Забыл ПИН", "Введите секретное слово, заданное при настройке ПИНа:");
            if (word == null) return;
            string recovered = RecCodec.TryOpen(payload, word);
            if (recovered == null)
            {
                PinGate.Wrong();
                error.Foreground = R.B("Bad"); error.Text = "Секретное слово неверное.";
                Draw();
                if (PinGate.LockSecondsLeft > 0) lockTimer.Start();
                return;
            }
            var m = MarkCodec.TryOpen(payload, recovered);
            if (m == null) { error.Foreground = R.B("Bad"); error.Text = "Не удалось открыть метку."; return; }
            Mark = m; Pin = recovered;
            DialogResult = true;
        }
    }

    /// <summary>Настройка или смена ПИНа и личной метки (фраза, узор, имя сейфа).</summary>
    class PinSetupWindow : ChromeWindow
    {
        public bool Saved;
        readonly Session session;
        // ПИН и секретное слово — точками (через плечо и на записи экрана их не видно)
        readonly SecretBox pin1 = new SecretBox(true), pin2 = new SecretBox(true), secret = new SecretBox();
        readonly TextBox phrase = U.Input("Например: Белый рассвет над городом");
        readonly TextBox name = U.Input("Например: Рассвет");
        readonly TextBlock match = new TextBlock { FontSize = 12.5, Margin = new Thickness(0, 6, 0, 0) };
        int pattern;
        readonly Border previewHost = new Border { Margin = new Thickness(0, 0, 16, 0) };

        public PinSetupWindow(Window owner, Session s) : base(s.HasPin ? "Сменить ПИН" : "Настроить ПИН", 540, 760)
        {
            session = s;
            AlwaysGuarded = true;   // скрыто от записи экрана независимо от настройки
            if (owner != null && owner.IsVisible) Owner = owner;
            pattern = s.Mark != null ? s.Mark.Pattern : new Random().Next();
            pin1.Box.MaxLength = pin2.Box.MaxLength = 20;
            pin1.Box.PreviewTextInput += Digits; pin2.Box.PreviewTextInput += Digits;
            phrase.Text = s.Mark != null ? s.Mark.Phrase : "";
            name.Text = s.Mark != null ? s.Mark.Name : "";

            var panel = new StackPanel { Margin = new Thickness(34, 4, 34, 10) };
            panel.Children.Add(U.T("Первый слой: ПИН", "H1"));
            panel.Children.Add(U.M(U.T("ПИН открывает вашу личную метку до мастер-пароля. По метке вы сразу видите, что перед вами ваш настоящий сейф, а не подделка. Данные по-прежнему под мастер-паролем.", "MutedText"), 0, 8, 0, 20));

            panel.Children.Add(U.T("Личное имя сейфа", "Caption"));
            panel.Children.Add(U.M(name, 0, 5, 0, 14));
            panel.Children.Add(U.T("Фраза-метка (её знаете только вы)", "Caption"));
            panel.Children.Add(U.M(phrase, 0, 5, 0, 14));

            panel.Children.Add(U.T("Узор", "Caption"));
            previewHost.Child = MarkBadge.Pattern(pattern, 92);
            var shuffle = U.Btn("Другой узор", () => { pattern = new Random().Next(); previewHost.Child = MarkBadge.Pattern(pattern, 92); }, G.Refresh);
            panel.Children.Add(U.M(U.Row(previewHost, new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { shuffle } }), 0, 6, 0, 16));

            panel.Children.Add(U.T("Секретное слово (если забудете ПИН)", "Caption"));
            panel.Children.Add(U.M(secret, 0, 5, 0, 2));
            panel.Children.Add(U.M(U.T("Его спросят, если нажать «Забыл ПИН». Без него войти в обход ПИНа нельзя. Запомните его отдельно.", "MutedText", 12), 0, 0, 0, 14));

            panel.Children.Add(U.T("ПИН — не меньше 6 цифр", "Caption"));
            panel.Children.Add(U.M(pin1, 0, 5, 0, 12));
            panel.Children.Add(U.T("Повторите ПИН", "Caption"));
            panel.Children.Add(U.M(pin2, 0, 5, 0, 0));
            panel.Children.Add(match);
            pin1.Changed += CheckMatch; pin2.Changed += CheckMatch;

            Body = Scroll(panel, 0, 0);
            AddFooter(s.HasPin ? "Сохранить" : "Включить ПИН", Finish, G.Save, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { name.Focus(); };
        }

        static void Digits(object sender, TextCompositionEventArgs e) { e.Handled = !e.Text.All(char.IsDigit); }

        void CheckMatch()
        {
            if (pin2.Text.Length == 0) { match.Text = ""; return; }
            bool same = pin1.Text == pin2.Text;
            match.Text = same ? "✓ ПИН совпадает" : "ПИН не совпадает";
            match.Foreground = R.B(same ? "Good" : "Bad");
        }

        void Finish()
        {
            if (pin1.Text.Length < 6 || !pin1.Text.All(char.IsDigit)) { Dlg.Warn(this, "ПИН — только цифры, не меньше 6."); return; }
            if (pin1.Text != pin2.Text) { Dlg.Warn(this, "ПИН не совпадает."); return; }
            if (new string(pin1.Text.Distinct().ToArray()).Length < 2 || AllSequential(pin1.Text))
            { Dlg.Warn(this, "Слишком простой ПИН (одни и те же цифры или подряд). Выберите другой."); return; }
            if (string.IsNullOrWhiteSpace(phrase.Text) && string.IsNullOrWhiteSpace(name.Text))
            { Dlg.Warn(this, "Задайте имя сейфа или фразу-метку — по ней вы узнаёте свой Сейф."); return; }
            if (secret.Text.Trim().Length < 4) { Dlg.Warn(this, "Секретное слово должно быть не короче 4 символов. Оно нужно, чтобы войти, если забудете ПИН."); return; }
            if (secret.Text.Trim() == pin1.Text) { Dlg.Warn(this, "Секретное слово не должно совпадать с ПИНом."); return; }
            if (session.ClashesWithDuress(pin1.Text)) { Dlg.Warn(this, "Этот ПИН совпадает с ПИНом под принуждением. Выберите другой."); return; }
            try
            {
                Cursor = Cursors.Wait;
                bool duressDropped = session.SetPin(pin1.Text, phrase.Text.Trim(), pattern, name.Text.Trim(), secret.Text.Trim());
                Saved = true;
                if (duressDropped)
                    Dlg.Info(this, "Метка изменилась, поэтому ПИН под принуждением снят: подставной сейф показывал бы старую метку и выдал бы себя.\n\nЗадайте его заново в Настройках.");
                Close();
            }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
            finally { Cursor = null; }
        }

        static bool AllSequential(string p)
        {
            if (p.Length < 2) return false;
            int dir = Math.Sign(p[1] - p[0]);
            if (dir == 0) return false;
            for (int i = 1; i < p.Length; i++) if (p[i] - p[i - 1] != dir) return false;
            return Math.Abs(dir) == 1;
        }
    }

    /// <summary>Настройка ПИНа под принуждением: открывает подставной сейф вместо настоящего.</summary>
    class DuressSetupWindow : ChromeWindow
    {
        public bool Saved;
        readonly Session session;
        readonly SecretBox pin1 = new SecretBox(true), pin2 = new SecretBox(true);
        readonly TextBlock match = new TextBlock { FontSize = 12.5, Margin = new Thickness(0, 6, 0, 0) };

        public DuressSetupWindow(Window owner, Session s) : base("ПИН под принуждением", 540, 560)
        {
            session = s;
            AlwaysGuarded = true;
            if (owner != null && owner.IsVisible) Owner = owner;
            pin1.Box.MaxLength = pin2.Box.MaxLength = 20;
            pin1.Box.PreviewTextInput += (o, e) => e.Handled = !e.Text.All(char.IsDigit);
            pin2.Box.PreviewTextInput += (o, e) => e.Handled = !e.Text.All(char.IsDigit);
            pin1.Changed += Check; pin2.Changed += Check;

            var p = new StackPanel { Margin = new Thickness(34, 4, 34, 10) };
            p.Children.Add(U.T("ПИН под принуждением", "H1"));
            p.Children.Add(U.M(U.T("Если ПИН требуют силой — введите этот ПИН. Откроется пустой подставной сейф с парой неважных записей, а настоящие данные останутся скрыты. Снаружи его не отличить от обычного входа.", "MutedText"), 0, 8, 0, 16));
            p.Children.Add(U.M(U.T("Записи в подставной сейф добавите сами: войдите этим ПИНом и любым паролем, затем заполните его как обычный Сейф.", "MutedText", 12.5), 0, 0, 0, 16));
            p.Children.Add(U.T("Подставной ПИН — не меньше 6 цифр", "Caption"));
            p.Children.Add(U.M(pin1, 0, 5, 0, 12));
            p.Children.Add(U.T("Повторите", "Caption"));
            p.Children.Add(U.M(pin2, 0, 5, 0, 0));
            p.Children.Add(match);
            Body = Scroll(p, 0, 0);
            AddFooter("Включить", Finish, G.Save, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { pin1.Focus(); };
        }

        void Check()
        {
            if (pin2.Text.Length == 0) { match.Text = ""; return; }
            bool same = pin1.Text == pin2.Text;
            match.Text = same ? "✓ ПИН совпадает" : "ПИН не совпадает";
            match.Foreground = R.B(same ? "Good" : "Bad");
        }

        void Finish()
        {
            if (pin1.Text.Length < 6 || !pin1.Text.All(char.IsDigit)) { Dlg.Warn(this, "ПИН — только цифры, не меньше 6."); return; }
            if (pin1.Text != pin2.Text) { Dlg.Warn(this, "ПИН не совпадает."); return; }
            if (session.Pin != null && pin1.Text == session.Pin) { Dlg.Warn(this, "Подставной ПИН должен отличаться от обычного."); return; }
            try
            {
                Cursor = Cursors.Wait;
                session.SetDuressPin(pin1.Text, new VaultData());
                Saved = true;
                Dlg.Info(this, "Подставной ПИН задан. Чтобы наполнить подставной сейф — войдите этим ПИНом и любым паролем.");
                Close();
            }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
            finally { Cursor = null; }
        }
    }

    /// <summary>Подтверждение ПИНом перед синхронизацией — чтобы со стороны данные не слили, пока сейф открыт.</summary>
    class PinConfirm : ChromeWindow
    {
        bool ok;
        readonly Session session;
        readonly SecretBox box = new SecretBox(true);
        readonly TextBlock err = new TextBlock { FontSize = 12.5, Foreground = R.B("Bad"), Margin = new Thickness(0, 8, 0, 0) };
        int tries;

        PinConfirm(Window owner, Session s) : base("Подтвердите ПИН", 420, 280)
        {
            session = s;
            AlwaysGuarded = true;
            if (owner != null && owner.IsVisible) Owner = owner;
            box.Box.MaxLength = 20;
            box.Box.PreviewTextInput += (o, e) => e.Handled = !e.Text.All(char.IsDigit);
            Body = U.M(U.Stack(U.M(U.T("Введите ПИН, чтобы синхронизировать.", "MutedText"), 0, 0, 0, 10), box, err), 26, 6, 26, 18);
            AddFooter("Подтвердить", Check, null, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { box.Focus(); };
        }

        void Check()
        {
            if (box.Text == session.Pin) { ok = true; Close(); return; }
            tries++;
            box.Clear();
            err.Text = "Неверный ПИН.";
            if (tries >= 3) { Dlg.Warn(this, "Слишком много попыток."); Close(); }
        }

        public static bool Ask(Window owner, Session s)
        {
            if (!s.HasPin) return true;
            var p = new PinConfirm(owner, s);
            p.ShowDialog();
            return p.ok;
        }
    }

    /// <summary>Журнал попыток входа по ПИНу (из метки).</summary>
    class AttemptsWindow : ChromeWindow
    {
        public AttemptsWindow(Window owner, PinMark m) : base("Журнал входов", 520, 620, true)
        {
            if (owner != null && owner.IsVisible) Owner = owner;
            var s = new StackPanel { Margin = new Thickness(30, 6, 30, 16) };
            s.Children.Add(U.T("Входы и попытки", "H1"));
            s.Children.Add(U.M(U.T("Всего входов: " + m.LoginCount, "MutedText"), 0, 6, 0, 16));
            if (m.Attempts.Count == 0) s.Children.Add(U.T("Пока записей нет.", "MutedText"));
            foreach (var a in Enumerable.Reverse(m.Attempts))
            {
                string what = a.Kind == PinAttempt.Ok ? "Вход" : a.Kind == PinAttempt.Duress ? "Вход под принуждением" : "Неверный ПИН";
                string color = a.Kind == PinAttempt.Fail ? "Bad" : a.Kind == PinAttempt.Duress ? "Warn" : "Good";
                var row = U.Row(U.M(U.Glyph(a.Kind == PinAttempt.Fail ? G.Warn : G.Check, 13, R.B(color)), 0, 2, 10, 0),
                                U.Stack(new TextBlock { Text = what, Foreground = R.B("Text"), FontSize = 13.5 },
                                        new TextBlock { Text = a.When.ToString("dd.MM.yyyy HH:mm") + (string.IsNullOrEmpty(a.Device) ? "" : " · " + a.Device), Foreground = R.B("Muted"), FontSize = 12 }));
                s.Children.Add(U.M(U.Card(row, 12), 0, 0, 0, 8));
            }
            Body = Scroll(s, 0, 0);
            AddFooter("Закрыть", Close, null, "Primary").IsDefault = true;
        }
    }
}
