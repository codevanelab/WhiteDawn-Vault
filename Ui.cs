// WhiteDawn Vault — набор элементов интерфейса (WPF, встроен в Windows): окна со своим заголовком, диалоги,
// поля для секретов, аватарки, уведомления, буфер обмена, автоблокировка, защита от скриншотов.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shell;
using System.Windows.Threading;

namespace WhiteDawnSafe
{
    static class G
    {
        public const string Copy = "", View = "", Hide = "", Open = "", Edit = "", Delete = "",
            Add = "", Lock = "", Search = "", Settings = "", Key = "", Mail = "", Person = "",
            Note = "", Clock = "", Warn = "", Star = "", StarFill = "", All = "", Save = "",
            Refresh = "", Backup = "", Dice = "", Folder = "", Shield = "", Cert = "", Close = "",
            Min = "", Max = "", Restore = "", Check = "", Chevron = "", ChevronUp = "", Info = "",
            Error = "", Question = "", File = "", Globe = "", Phone = "", Link = "", History = "";
    }

    static class R
    {
        public static void Load(Application app)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("WhiteDawnSafe.Styles.xaml"))
                app.Resources = (ResourceDictionary)XamlReader.Load(s);
        }
        public static Brush B(string key) { return (Brush)Application.Current.Resources[key]; }
        public static Style S(string key) { return (Style)Application.Current.Resources[key]; }
        public static ImageSource Logo { get { return (ImageSource)Application.Current.Resources["Logo"]; } }
        public static Brush Hex(string hex) { var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)); b.Freeze(); return b; }
    }

    static class U
    {
        public static TextBlock T(string text, string style = "Body", double size = 0, Brush color = null)
        {
            var t = new TextBlock { Text = text, Style = R.S(style) };
            if (size > 0) t.FontSize = size;
            if (color != null) t.Foreground = color;
            return t;
        }

        public static TextBlock Glyph(string g, double size = 15, Brush color = null)
        {
            var t = new TextBlock { Text = g, Style = R.S("Glyph"), FontSize = size };
            if (color != null) t.Foreground = color;
            return t;
        }

        public static Button Btn(string text, Action click, string glyph = null, string style = "BaseButton")
        {
            var b = new Button { Style = R.S(style) };
            if (glyph == null) b.Content = text;
            else
            {
                var sp = new StackPanel { Orientation = Orientation.Horizontal };
                sp.Children.Add(new TextBlock { Text = glyph, FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = 14, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 1, text.Length > 0 ? 9 : 0, 0) });
                if (text.Length > 0) sp.Children.Add(new TextBlock { Text = text, VerticalAlignment = VerticalAlignment.Center });
                b.Content = sp;
            }
            if (click != null) b.Click += delegate { click(); };
            return b;
        }

        public static Button Icon(string glyph, string tip, Action click)
        {
            var b = new Button { Style = R.S("IconButton"), Content = glyph, ToolTip = tip };
            if (click != null) b.Click += delegate { click(); };
            return b;
        }

        public static TextBox Input(string hint = null, bool multiline = false, bool mono = false)
        {
            var t = new TextBox { Style = R.S("InputBox"), Tag = hint ?? "" };
            if (multiline)
            {
                t.AcceptsReturn = true; t.TextWrapping = TextWrapping.Wrap; t.MinHeight = 92; t.MaxHeight = 220;
                t.VerticalContentAlignment = VerticalAlignment.Top; t.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            }
            if (mono) t.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            return t;
        }

        public static Border Card(UIElement child, double pad = 18)
        {
            return new Border { Background = R.B("Card"), CornerRadius = new CornerRadius(14), Padding = new Thickness(pad), Child = child,
                                BorderBrush = R.B("LineSoft"), BorderThickness = new Thickness(1) };
        }

        public static StackPanel Stack(params UIElement[] items)
        {
            var s = new StackPanel();
            foreach (var i in items) s.Children.Add(i);
            return s;
        }

        public static WrapPanel Wrap(params UIElement[] items)
        {
            var s = new WrapPanel();
            foreach (var i in items) s.Children.Add(i);
            return s;
        }

        public static StackPanel Row(params UIElement[] items)
        {
            var s = new StackPanel { Orientation = Orientation.Horizontal };
            foreach (var i in items) s.Children.Add(i);
            return s;
        }

        public static T M<T>(T e, double l, double t, double r, double b) where T : FrameworkElement { e.Margin = new Thickness(l, t, r, b); return e; }

        public static Image LogoImage(double size) { return new Image { Source = R.Logo, Width = size, Height = size }; }

        /// <summary>Плашка-статус: точка + текст на мягком фоне.</summary>
        public static Border Pill(string text, string colorKey, string glyph = null)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal };
            if (glyph != null) row.Children.Add(U.M(Glyph(glyph, 12, R.B(colorKey)), 0, 0, 7, 0));
            else row.Children.Add(new System.Windows.Shapes.Ellipse { Width = 8, Height = 8, Fill = R.B(colorKey), Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center });
            row.Children.Add(new TextBlock { Text = text, Foreground = R.B(colorKey), FontSize = 12.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            return new Border { Child = row, Background = R.B(colorKey + "Soft"), CornerRadius = new CornerRadius(12), Padding = new Thickness(10, 4, 12, 5),
                                HorizontalAlignment = HorizontalAlignment.Left };
        }

        static readonly string[] Palette = { "#F08A3C", "#5B8DEF", "#3CCB7F", "#A66BE8", "#E8577A", "#2BB5C4", "#C9A24A", "#7A84A6" };

        /// <summary>Аватарка: для почты — цвет и буква сервиса, для аккаунта — первая буква, для ключа и заметки — значок.</summary>
        public static Border Avatar(Entry e, double size)
        {
            string service = e.Kind == EntryKind.Email ? Mail.ServiceOf(e) : "";
            string color = service.Length > 0 ? Mail.ColorOf(service) : null;
            string basis = service.Length > 0 ? service : e.Title;
            if (color == null)
            {
                int h = 0;
                foreach (char c in basis) h = h * 31 + c;
                color = Palette[(h & 0x7fffffff) % Palette.Length];
            }
            UIElement inner;
            bool letter = (e.Kind == EntryKind.Account || e.Kind == EntryKind.Email) && basis.Length > 0;
            if (letter)
                inner = new TextBlock { Text = basis.Substring(0, 1).ToUpperInvariant(), Foreground = Brushes.White, FontWeight = FontWeights.SemiBold,
                                        FontSize = size * 0.42, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            else inner = Glyph(e.Kind == EntryKind.KeyCert ? G.Key : e.Kind == EntryKind.Note ? G.Note : e.Kind == EntryKind.Media ? "" : G.Person, size * 0.42, Brushes.White);
            ((FrameworkElement)inner).HorizontalAlignment = HorizontalAlignment.Center;
            return new Border { Width = size, Height = size, CornerRadius = new CornerRadius(size * 0.3), Background = R.Hex(color), Child = inner };
        }

        /// <summary>Полоска надёжности пароля: 4 деления.</summary>
        public static FrameworkElement Strength(Func<string> value, Action<Action> subscribe)
        {
            var bars = new Grid { Height = 4, Margin = new Thickness(0, 8, 0, 0) };
            var label = new TextBlock { FontSize = 12, Margin = new Thickness(0, 5, 0, 0), Foreground = R.B("Muted") };
            for (int i = 0; i < 4; i++)
            {
                bars.ColumnDefinitions.Add(new ColumnDefinition());
                var seg = new Border { CornerRadius = new CornerRadius(2), Margin = new Thickness(i == 0 ? 0 : 3, 0, 0, 0), Background = R.B("Line") };
                Grid.SetColumn(seg, i);
                bars.Children.Add(seg);
            }
            Action upd = () =>
            {
                int s = Crypto.Strength(value());
                string[] words = { "", "Надёжность: слабый", "Надёжность: средний", "Надёжность: хороший", "Надёжность: отличный" };
                string[] keys = { "Line", "Bad", "Warn", "Good", "Good" };
                for (int i = 0; i < 4; i++) ((Border)bars.Children[i]).Background = R.B(i < s ? keys[s] : "Line");
                label.Text = words[s];
                label.Foreground = R.B(s == 0 ? "Muted" : keys[s]);
            };
            subscribe(upd);
            upd();
            return Stack(bars, label);
        }
    }

    /// <summary>Поле секрета: точки или текст, переключается кнопкой-глазом.</summary>
    class SecretBox : Grid
    {
        readonly PasswordBox pb = new PasswordBox { Style = R.S("Secret") };
        readonly TextBox tb;
        bool revealed, syncing;
        public event Action Changed;

        public SecretBox(bool mono = false, string hint = null)
        {
            tb = U.Input(hint, false, mono);
            if (mono) pb.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            tb.Visibility = Visibility.Collapsed;
            Children.Add(pb); Children.Add(tb);
            pb.PasswordChanged += delegate { if (syncing) return; syncing = true; tb.Text = pb.Password; syncing = false; if (Changed != null) Changed(); };
            tb.TextChanged += delegate { if (syncing) return; syncing = true; pb.Password = tb.Text; syncing = false; if (Changed != null) Changed(); };
        }

        public string Text { get { return pb.Password; } set { pb.Password = value ?? ""; } }
        public bool Revealed { get { return revealed; } }

        public void Toggle()
        {
            revealed = !revealed;
            tb.Visibility = revealed ? Visibility.Visible : Visibility.Collapsed;
            pb.Visibility = revealed ? Visibility.Collapsed : Visibility.Visible;
            (revealed ? (Control)tb : pb).Focus();
        }

        public new void Focus() { (revealed ? (Control)tb : pb).Focus(); }
        public void SelectAll() { if (revealed) tb.SelectAll(); else pb.SelectAll(); }
        public void Clear() { Text = ""; }
        public PasswordBox Box { get { return pb; } }
    }

    /// <summary>Окно со своим заголовком в стиле сейфа: логотип, название, свернуть/развернуть/закрыть.</summary>
    class ChromeWindow : Window
    {
        protected readonly Grid Root = new Grid();
        readonly ContentControl body = new ContentControl();
        protected readonly StackPanel FooterLeft = new StackPanel { Orientation = Orientation.Horizontal };
        protected readonly StackPanel FooterRight = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        readonly Border footer;
        readonly TextBlock titleText;
        Button maxButton;
        StackPanel titleButtons;
        /// <summary>Скрывать от записи экрана независимо от настройки.</summary>
        public bool AlwaysGuarded;

        public ChromeWindow(string title, double w, double h, bool resizable = false, bool dialog = true)
        {
            Style = R.S("WindowStyle");
            Title = title; Width = w; Height = h;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            ResizeMode = resizable ? ResizeMode.CanResize : ResizeMode.CanMinimize;
            ShowInTaskbar = !dialog;
            Icon = R.Logo;
            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 40, ResizeBorderThickness = new Thickness(resizable ? 6 : 0), GlassFrameThickness = new Thickness(0),
                CornerRadius = new CornerRadius(0), UseAeroCaptionButtons = false
            });
            Root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(40) });
            Root.RowDefinitions.Add(new RowDefinition());
            Root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var bar = new Grid();
            var left = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(14, 0, 0, 0) };
            left.Children.Add(new Image { Source = R.Logo, Width = 18, Height = 18, VerticalAlignment = VerticalAlignment.Center });
            titleText = new TextBlock { Text = title, Foreground = R.B("Muted"), FontSize = 12.5, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(titleText);
            bar.Children.Add(left);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top };
            titleButtons = buttons;
            if (!dialog)
            {
                buttons.Children.Add(TitleBtn(G.Min, "TitleButton", () => WindowState = WindowState.Minimized));
                if (resizable) { maxButton = TitleBtn(G.Max, "TitleButton", () => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized); buttons.Children.Add(maxButton); }
            }
            buttons.Children.Add(TitleBtn(G.Close, "CloseButton", Close));
            bar.Children.Add(buttons);
            Root.Children.Add(bar);

            Grid.SetRow(body, 1);
            Root.Children.Add(body);

            var fg = new Grid();
            fg.Children.Add(FooterLeft); fg.Children.Add(FooterRight);
            footer = new Border { Child = fg, Padding = new Thickness(22, 14, 22, 16), Background = R.B("Panel"), BorderBrush = R.B("LineSoft"),
                                  BorderThickness = new Thickness(0, 1, 0, 0), Visibility = Visibility.Collapsed };
            Grid.SetRow(footer, 2);
            Root.Children.Add(footer);

            Content = new Border { Child = Root, BorderBrush = R.B("Line"), BorderThickness = new Thickness(1) };
            StateChanged += delegate
            {
                ((Border)Content).Margin = new Thickness(WindowState == WindowState.Maximized ? 7 : 0);
                if (maxButton != null) maxButton.Content = WindowState == WindowState.Maximized ? G.Restore : G.Max;
            };
            SourceInitialized += delegate { Native.Decorate(this); ScreenGuard.Apply(this); Placement.Apply(this); };
            Loaded += delegate { Placement.Apply(this); };   // второй раз — уже с настоящим размером окна
            PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape && dialog) Close(); };
        }

        /// <summary>Кнопка языка RU / EN в заголовке окна (вход, ПИН, первый запуск) — до входа в сейф.</summary>
        protected void AddLanguageButton()
        {
            var b = new Button { Content = Lang.En ? "EN" : "RU", Style = R.S("TitleButton"), FontFamily = new FontFamily("Segoe UI"),
                                 FontSize = 11.5, FontWeight = FontWeights.SemiBold, ToolTip = "Язык / Language" };
            WindowChrome.SetIsHitTestVisibleInChrome(b, true);
            b.Click += delegate { Lang.Set(Lang.En ? "ru" : "en"); b.Content = Lang.En ? "EN" : "RU"; };
            titleButtons.Children.Insert(0, b);
        }

        static Button TitleBtn(string glyph, string style, Action a)
        {
            var b = new Button { Content = glyph, Style = R.S(style) };
            WindowChrome.SetIsHitTestVisibleInChrome(b, true);
            b.Click += delegate { a(); };
            return b;
        }

        public UIElement Body { set { body.Content = value; } }

        protected Button AddFooter(string text, Action a, string glyph = null, string style = "BaseButton", bool left = false)
        {
            footer.Visibility = Visibility.Visible;
            var b = U.Btn(text, a, glyph, style);
            b.Margin = new Thickness(left ? 0 : 10, 0, left ? 10 : 0, 0);
            (left ? FooterLeft : FooterRight).Children.Add(b);
            return b;
        }

        /// <summary>Прокручиваемое тело с отступами.</summary>
        protected static ScrollViewer Scroll(UIElement content, double padX = 26, double padY = 8)
        {
            return new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(padX, padY, padX - 12, 18) };
        }
    }

    /// <summary>
    /// Монитор, где работали с сейфом: после блокировки окна ПИН и входа открываются на нём, а не где решит Windows.
    /// Точка — центр рабочей области монитора в пикселях экрана; передаётся новому процессу ключом --at x,y.
    /// </summary>
    static class Placement
    {
        static System.Drawing.Point? anchor;
        static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Window, object> placed = new System.Runtime.CompilerServices.ConditionalWeakTable<Window, object>();

        public static string Arg { get { return anchor.HasValue ? " --at " + anchor.Value.X + "," + anchor.Value.Y : ""; } }

        public static void Parse(string s)
        {
            var p = (s ?? "").Split(',');
            int x, y;
            if (p.Length == 2 && int.TryParse(p[0], out x) && int.TryParse(p[1], out y)) anchor = new System.Drawing.Point(x, y);
        }

        /// <summary>Запомнить монитор окна (при блокировке).</summary>
        public static void Remember(Window w)
        {
            try
            {
                var area = System.Windows.Forms.Screen.FromHandle(new WindowInteropHelper(w).Handle).WorkingArea;
                anchor = new System.Drawing.Point(area.X + area.Width / 2, area.Y + area.Height / 2);
            }
            catch { }
        }

        /// <summary>Окно «по центру экрана» без владельца — по центру запомненного монитора.</summary>
        public static void Apply(Window w)
        {
            if (!anchor.HasValue || w.Owner != null) return;
            object mark;
            if (w.WindowStartupLocation == WindowStartupLocation.CenterScreen) { if (!placed.TryGetValue(w, out mark)) placed.Add(w, true); }
            else if (!placed.TryGetValue(w, out mark)) return;   // своё положение окна не трогаем
            try
            {
                var src = PresentationSource.FromVisual(w);
                if (src == null || src.CompositionTarget == null) return;
                var area = System.Windows.Forms.Screen.FromPoint(anchor.Value).WorkingArea;   // монитор могли отключить — тогда ближайший
                var toDip = src.CompositionTarget.TransformFromDevice;
                var tl = toDip.Transform(new Point(area.Left, area.Top));
                var br = toDip.Transform(new Point(area.Right, area.Bottom));
                double ww = w.ActualWidth > 0 ? w.ActualWidth : double.IsNaN(w.Width) ? 480 : w.Width;
                double wh = w.ActualHeight > 0 ? w.ActualHeight : double.IsNaN(w.Height) ? 400 : w.Height;
                w.WindowStartupLocation = WindowStartupLocation.Manual;
                w.Left = tl.X + Math.Max(0, (br.X - tl.X - ww) / 2);
                w.Top = tl.Y + Math.Max(0, (br.Y - tl.Y - wh) / 2);
            }
            catch { }
        }
    }

    static class Native
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int value, int size);
        [DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool ShutdownBlockReasonCreate(IntPtr hwnd, string reason);
        [DllImport("user32.dll")] public static extern bool ShutdownBlockReasonDestroy(IntPtr hwnd);

        /// <summary>Тёмная рамка и скруглённые углы Windows 11 (на Windows 10 просто игнорируется).</summary>
        public static void Decorate(Window w)
        {
            try
            {
                var h = new WindowInteropHelper(w).Handle;
                int dark = 1, round = 2;
                DwmSetWindowAttribute(h, 20, ref dark, 4);
                DwmSetWindowAttribute(h, 33, ref round, 4);
            }
            catch { }
        }
    }

    /// <summary>Защита от скриншотов, записи и демонстрации экрана (Windows 10 2004+).</summary>
    static class ScreenGuard
    {
        public static bool On;
        public static event Action Changed;

        public static void Apply(Window w)
        {
            try { Native.SetWindowDisplayAffinity(new WindowInteropHelper(w).Handle, On || Always(w) ? 0x11u : 0u); } catch { }
        }

        /// <summary>Окно входа, первого запуска и всё, что из них открыто, скрыты всегда — настройки ещё не прочитаны.</summary>
        static bool Always(Window w)
        {
            for (; w != null; w = w.Owner)
                if (w is ChromeWindow && ((ChromeWindow)w).AlwaysGuarded) return true;
            return false;
        }

        public static void Set(bool on)
        {
            On = on;
            foreach (Window w in Application.Current.Windows) Apply(w);
            if (Changed != null) Changed();
        }
    }

    /// <summary>Диалог-сообщение в стиле сейфа (вместо серого системного окна).</summary>
    class Dlg : ChromeWindow
    {
        bool result;

        Dlg(Window owner, string title, string text, string glyph, string color, string ok, string cancel)
            : base(title, 470, 260)
        {
            if (owner != null && owner.IsVisible) Owner = owner; else WindowStartupLocation = WindowStartupLocation.CenterScreen;
            SizeToContent = SizeToContent.Height;
            var g = new Grid { Margin = new Thickness(26, 6, 26, 22) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            var icon = new Border { Width = 42, Height = 42, CornerRadius = new CornerRadius(21), Background = R.B(color + "Soft"),
                                    Child = U.Glyph(glyph, 19, R.B(color)), VerticalAlignment = VerticalAlignment.Top };
            ((TextBlock)icon.Child).HorizontalAlignment = HorizontalAlignment.Center;
            g.Children.Add(icon);
            var t = U.T(text, "Body"); t.Margin = new Thickness(16, 2, 0, 0); t.LineHeight = 21;
            Grid.SetColumn(t, 1);
            g.Children.Add(t);
            Body = g;
            var okBtn = AddFooter(ok, () => { result = true; Close(); }, null, cancel == null ? "Primary" : (color == "Bad" ? "Primary" : "Primary"));
            okBtn.IsDefault = true;
            if (cancel != null) AddFooter(cancel, Close);
        }

        static string Plain(string s) { return s; }

        public static void Info(Window o, string t) { new Dlg(o, "WhiteDawn Vault", t, G.Info, "Good", "Понятно", null).ShowDialog(); }
        public static void Warn(Window o, string t) { new Dlg(o, "Внимание", t, G.Warn, "Warn", "Понятно", null).ShowDialog(); }
        public static void Error(Window o, string t) { new Dlg(o, "Ошибка", t, G.Error, "Bad", "Закрыть", null).ShowDialog(); }
        public static bool Ask(Window o, string t, string yes = "Да", string no = "Отмена")
        {
            var d = new Dlg(o, "Подтверждение", t, G.Question, "Warn", yes, no);
            d.ShowDialog();
            return d.result;
        }
    }

    /// <summary>Окно ввода пароля (старый сейф, хранилище сертификата).</summary>
    class PasswordPrompt : ChromeWindow
    {
        public string Value;
        PasswordPrompt(Window owner, string title, string text) : base(title, 440, 250)
        {
            if (owner != null && owner.IsVisible) Owner = owner;
            var box = new SecretBox();
            var eye = U.Icon(G.View, "Показать", () => box.Toggle());
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition());
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.Children.Add(box);
            Grid.SetColumn(eye, 1); eye.Margin = new Thickness(6, 0, 0, 0);
            row.Children.Add(eye);
            Body = U.M(U.Stack(U.M(U.T(text, "MutedText"), 0, 0, 0, 10), row), 26, 6, 26, 18);
            AddFooter("OK", () => { Value = box.Text; Close(); }, null, "Primary").IsDefault = true;
            AddFooter("Отмена", Close);
            Loaded += delegate { box.Focus(); };
        }

        public static string Ask(Window owner, string title, string text)
        {
            var p = new PasswordPrompt(owner, title, text);
            p.ShowDialog();
            return p.Value;
        }
    }

    /// <summary>
    /// Долгая работа (запись сейфа на флешку) в фоне с окошком «Подождите»: окно программы не «зависает» и не пишет «Не отвечает».
    /// Закрыть окошко до конца работы нельзя; ошибка работы пробрасывается вызывающему.
    /// </summary>
    class BusyWindow : ChromeWindow
    {
        Exception error;
        bool done;

        BusyWindow(Window owner, string text) : base("WhiteDawn Vault", 440, 200)
        {
            if (owner != null && owner.IsVisible) Owner = owner; else WindowStartupLocation = WindowStartupLocation.CenterScreen;
            SizeToContent = SizeToContent.Height;
            var bar = new System.Windows.Controls.ProgressBar { IsIndeterminate = true, Height = 4, Margin = new Thickness(0, 16, 0, 0),
                                                                Foreground = R.B("Accent"), Background = R.B("Line"), BorderThickness = new Thickness(0) };
            var t = U.T(text, "Body"); t.TextWrapping = TextWrapping.Wrap; t.LineHeight = 21;
            Body = U.M(U.Stack(t, bar), 26, 8, 26, 26);
            Closing += (s, e) => { if (!done) e.Cancel = true; };
        }

        public static void Run(Window owner, string text, Action work)
        {
            var w = new BusyWindow(owner, text);
            w.Loaded += delegate
            {
                var th = new System.Threading.Thread(() =>
                {
                    try { work(); } catch (Exception ex) { w.error = ex; }
                    w.Dispatcher.BeginInvoke((Action)(() => { w.done = true; w.Close(); }));
                });
                th.IsBackground = true;
                th.Start();
            };
            w.ShowDialog();
            if (w.error != null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(w.error).Throw();
        }
    }

    /// <summary>Всплывающее уведомление внизу окна.</summary>
    class Toaster
    {
        readonly Border box;
        readonly TextBlock text;
        readonly DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2.6) };

        public Toaster(Grid host)
        {
            text = new TextBlock { Foreground = R.B("Text"), FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center };
            var row = U.Row(U.M(U.Glyph(G.Check, 13, R.B("Good")), 0, 0, 10, 0), text);
            box = new Border { Child = row, Background = R.B("CardHover"), CornerRadius = new CornerRadius(12), Padding = new Thickness(16, 11, 18, 11),
                               HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(0, 0, 0, 26),
                               Effect = (System.Windows.Media.Effects.Effect)Application.Current.Resources["Shadow"], Opacity = 0, IsHitTestVisible = false,
                               BorderBrush = R.B("Line"), BorderThickness = new Thickness(1) };
            Grid.SetRowSpan(box, 99); Grid.SetColumnSpan(box, 99);
            host.Children.Add(box);
            timer.Tick += delegate { timer.Stop(); box.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, TimeSpan.FromMilliseconds(250))); };
        }

        public void Show(string message)
        {
            text.Text = message;
            box.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(1, TimeSpan.FromMilliseconds(160)));
            timer.Stop(); timer.Start();
        }
    }

    /// <summary>Копирование секретов: мимо журнала буфера Windows (Win+V) и облака, с автоочисткой.</summary>
    static class SecureClip
    {
        static DispatcherTimer timer;
        static string last;
        public static int Seconds = 20;

        public static void Copy(string text, bool secret = true)
        {
            if (string.IsNullOrEmpty(text)) return;
            var d = new DataObject();
            d.SetData(DataFormats.UnicodeText, text);
            if (secret)
            {
                d.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(BitConverter.GetBytes(1)));
                d.SetData("CanIncludeInClipboardHistory", new MemoryStream(BitConverter.GetBytes(0)));
                d.SetData("CanUploadToCloudClipboard", new MemoryStream(BitConverter.GetBytes(0)));
            }
            for (int i = 0; i < 5; i++)
            {
                try { Clipboard.SetDataObject(d, true); break; }
                catch (COMException) { System.Threading.Thread.Sleep(60); }
            }
            last = text;
            if (timer == null) { timer = new DispatcherTimer(); timer.Tick += delegate { ClearNow(); }; }
            timer.Interval = TimeSpan.FromSeconds(Math.Max(5, Seconds));
            timer.Stop(); timer.Start();
        }

        public static void ClearNow()
        {
            if (timer != null) timer.Stop();
            try { if (last != null && Clipboard.ContainsText() && Clipboard.GetText() == last) Clipboard.Clear(); } catch { }
            last = null;
        }
    }

    /// <summary>Последнее действие мыши или клавиатуры — для автоблокировки.</summary>
    static class Idle
    {
        public static DateTime Last = DateTime.Now;
        static bool hooked;
        public static void Hook()
        {
            if (hooked) return;
            hooked = true;
            ComponentDispatcher.ThreadPreprocessMessage += delegate(ref MSG m, ref bool handled)
            {
                int msg = m.message;
                if (msg == 0x100 || msg == 0x104 || msg == 0x200 || msg == 0x201 || msg == 0x204 || msg == 0x20A) Last = DateTime.Now;
            };
        }
    }

    /// <summary>Поле даты и времени «дд.мм.гггг чч:мм» с проверкой.</summary>
    class DateBox : TextBox
    {
        public DateBox(DateTime v)
        {
            Style = R.S("InputBox");
            Width = 170;
            FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            Tag = "дд.мм.гггг чч:мм";
            Value = v;
            TextChanged += delegate { BorderBrush = Valid ? R.B("Line") : R.B("Bad"); };
        }

        public DateTime Value
        {
            get
            {
                DateTime d;
                return DateTime.TryParseExact(Text.Trim(), new[] { "dd.MM.yyyy HH:mm", "dd.MM.yyyy" }, System.Globalization.CultureInfo.InvariantCulture,
                                              System.Globalization.DateTimeStyles.None, out d) ? d : DateTime.MinValue;
            }
            set { Text = value.ToString("dd.MM.yyyy HH:mm"); }
        }

        public bool Valid { get { return Value != DateTime.MinValue; } }
    }

    /// <summary>Группа плашек-переключателей (вместо выпадающих списков).</summary>
    class Chips : WrapPanel
    {
        public event Action Changed;
        readonly string group = Guid.NewGuid().ToString("N");

        public RadioButton Add(string text, object tag, bool selected = false, string dotColor = null)
        {
            object content = text;
            if (dotColor != null)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal };
                row.Children.Add(new System.Windows.Shapes.Ellipse { Width = 9, Height = 9, Fill = R.Hex(dotColor), Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center });
                row.Children.Add(new TextBlock { Text = text });
                content = row;
            }
            var r = new RadioButton { Style = R.S("Chip"), Content = content, Tag = tag, GroupName = group, IsChecked = selected };
            r.Checked += delegate { if (Changed != null) Changed(); };
            Children.Add(r);
            return r;
        }

        public object Selected
        {
            get { var r = Children.OfType<RadioButton>().FirstOrDefault(x => x.IsChecked == true); return r == null ? null : r.Tag; }
            set { foreach (var r in Children.OfType<RadioButton>()) r.IsChecked = Equals(r.Tag, value); }
        }
    }
}
