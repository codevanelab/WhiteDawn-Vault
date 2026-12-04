// WhiteDawn Vault — окна: первый запуск, вход, главное окно.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Path = System.IO.Path;

namespace WhiteDawnSafe
{
    static class Hints
    {
        public static string Write(Exception ex)
        {
            if (ex is UnauthorizedAccessException || ex is IOException)
                return "\n\nПохоже, в эту папку нельзя записывать (Program Files или защищённая флешка). Перенесите WhiteDawnSafe.exe в обычную папку.";
            return "";
        }
    }

    // ───────────────────────── Первый запуск ─────────────────────────
    class FirstRunWindow : ChromeWindow
    {
        public Session Session;
        readonly SecretBox pass1 = new SecretBox(), pass2 = new SecretBox();
        readonly TextBlock match = new TextBlock { FontSize = 12.5, Margin = new Thickness(0, 6, 0, 0) };
        readonly TextBox movePath = U.Input("Файл не выбран");
        readonly CheckBox shortcut = new CheckBox { Content = "Создать ярлык на рабочем столе", Margin = new Thickness(0, 18, 0, 0) };
        readonly Chips mode = new Chips();
        readonly StackPanel newPanel = new StackPanel(), movePanel = new StackPanel { Visibility = Visibility.Collapsed };

        public FirstRunWindow() : base("WhiteDawn Vault — первый запуск", 560, 760, false, false)
        {
            AlwaysGuarded = true;
            AddLanguageButton();
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            shortcut.Style = R.S("Check");
            var s = new StackPanel { Margin = new Thickness(36, 4, 36, 10) };
            s.Children.Add(U.M(U.LogoImage(76), 0, 4, 0, 14));
            s.Children.Add(U.T("Добро пожаловать", "H1"));
            s.Children.Add(U.M(U.T("WhiteDawn Vault живёт прямо внутри этого файла — " + System.IO.Path.GetFileName(SelfStore.ExePath) +
                                   ". Скопируйте его на флешку или другой компьютер, и он откроется с вашими данными. Устанавливать ничего не нужно.", "MutedText"), 0, 8, 0, 22));

            mode.Add("Создать новый сейф", "new", true);
            mode.Add("Перенести из другого сейфа", "move");
            mode.Changed += delegate
            {
                bool n = (string)mode.Selected == "new";
                newPanel.Visibility = n ? Visibility.Visible : Visibility.Collapsed;
                movePanel.Visibility = n ? Visibility.Collapsed : Visibility.Visible;
            };
            s.Children.Add(mode);

            newPanel.Children.Add(U.M(U.T("Мастер-пароль — не меньше 12 символов", "Caption"), 0, 14, 0, 5));
            newPanel.Children.Add(WithEye(pass1));
            newPanel.Children.Add(U.Strength(() => pass1.Text, a => pass1.Changed += a));
            newPanel.Children.Add(U.M(U.T("Повторите мастер-пароль", "Caption"), 0, 14, 0, 5));
            newPanel.Children.Add(WithEye(pass2));
            newPanel.Children.Add(match);
            pass1.Changed += CheckMatch; pass2.Changed += CheckMatch;
            var warn = new Border
            {
                Background = R.B("BadSoft"), CornerRadius = new CornerRadius(12), Padding = new Thickness(14, 11, 14, 12), Margin = new Thickness(0, 18, 0, 0),
                Child = U.Row(U.M(U.Glyph(G.Warn, 16, R.B("Bad")), 0, 1, 12, 0),
                              new TextBlock { Text = "Запомните мастер-пароль. Восстановить его невозможно — без него сейф не откроет никто, даже вы.",
                                              TextWrapping = TextWrapping.Wrap, Foreground = R.B("Text"), MaxWidth = 400 })
            };
            newPanel.Children.Add(warn);
            s.Children.Add(newPanel);

            movePanel.Children.Add(U.M(U.T("Другой WhiteDawnSafe.exe или старый файл vault.wds. Мастер-пароль останется тем же.", "MutedText"), 0, 14, 0, 10));
            var pick = new Grid();
            pick.ColumnDefinitions.Add(new ColumnDefinition());
            pick.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            movePath.IsReadOnly = true;
            pick.Children.Add(movePath);
            var choose = U.Btn("Выбрать…", Pick, G.Folder);
            choose.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(choose, 1);
            pick.Children.Add(choose);
            movePanel.Children.Add(pick);
            s.Children.Add(movePanel);
            s.Children.Add(shortcut);
            Body = Scroll(s, 0, 0);

            AddFooter("Создать сейф", Finish, G.Lock, "Primary").IsDefault = true;
            AddFooter("Выход", Close);
            Loaded += delegate { pass1.Focus(); };
        }

        static Grid WithEye(SecretBox box)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.Children.Add(box);
            var eye = U.Icon(G.View, "Показать / скрыть", () => box.Toggle());
            eye.Margin = new Thickness(6, 0, 0, 0);
            Grid.SetColumn(eye, 1);
            g.Children.Add(eye);
            return g;
        }

        void CheckMatch()
        {
            if (pass2.Text.Length == 0) { match.Text = ""; return; }
            bool same = pass1.Text == pass2.Text;
            match.Text = same ? "✓ Пароли совпадают" : "Пароли не совпадают";
            match.Foreground = R.B(same ? "Good" : "Bad");
        }

        void Pick()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Filter = Lang.T("Сейф WhiteDawn (*.exe;*.wds)|*.exe;*.wds"), Title = Lang.T("Другой сейф") };
            if (d.ShowDialog(this) == true) movePath.Text = d.FileName;
        }

        void Finish()
        {
            try
            {
                if ((string)mode.Selected == "new")
                {
                    string weak = Crypto.MasterProblem(pass1.Text);
                    if (weak != null) { Dlg.Warn(this, weak); return; }   // слабый мастер-пароль не принимается
                    if (pass1.Text != pass2.Text) { Dlg.Warn(this, "Пароли не совпадают."); return; }
                    Cursor = Cursors.Wait;
                    Session = Session.Create(pass1.Text);
                    pass1.Clear(); pass2.Clear();
                }
                else
                {
                    if (!File.Exists(movePath.Text)) { Dlg.Warn(this, "Выберите файл другого сейфа."); return; }
                    string pwd = PasswordPrompt.Ask(this, "Другой сейф", "Мастер-пароль того сейфа:");
                    if (pwd == null) return;
                    Cursor = Cursors.Wait;
                    var data = Session.ReadForeign(movePath.Text, pwd);
                    Cursor = null;
                    // у старого сейфа мог быть слабый пароль — слабость не переносим: новый сейф получает новый пароль
                    string weak = Crypto.MasterProblem(pwd);
                    if (weak != null)
                    {
                        Dlg.Warn(this, "Пароль того сейфа слабый — новому сейфу нужен другой.\n\n" + weak);
                        var cp = new ChangePasswordWindow(this, pwd);
                        cp.ShowDialog();
                        if (cp.NewPassword == null) return;
                        pwd = cp.NewPassword;
                    }
                    Cursor = Cursors.Wait;
                    Session = Session.CreateFrom(data, pwd);
                    Dlg.Info(this, "Перенесено записей: " + data.Entries.Count + ".\nСтарый сейф можно удалить, когда убедитесь, что всё на месте.");
                }
                if (shortcut.IsChecked == true) { try { SelfStore.DesktopShortcut(); } catch { } }
                DialogResult = true;
            }
            catch (WrongPasswordException) { Dlg.Warn(this, "Неверный пароль другого сейфа."); }
            catch (Exception ex) { Dlg.Error(this, "Не удалось создать сейф:\n" + ex.Message + Hints.Write(ex)); }
            finally { Cursor = null; }
        }
    }

    // ───────────────────────── Вход ─────────────────────────
    class LoginWindow : ChromeWindow
    {
        public Session Session;
        readonly SecretBox pass = new SecretBox();
        readonly TextBlock caps = new TextBlock { FontSize = 12.5, Foreground = R.B("Warn"), Margin = new Thickness(0, 8, 0, 0) };
        readonly TextBlock error = new TextBlock { FontSize = 13, Foreground = R.B("Bad"), Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap };
        readonly Button open;
        readonly DispatcherTimer wait = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        int attempts, waitLeft;
        readonly PinMark mark;    // метка первого слоя (если входили по ПИНу)
        readonly string pin;      // ПИН этого сеанса
        readonly bool duress;     // вход под принуждением → показать подставной сейф

        public LoginWindow() : this(null, null) { }

        public LoginWindow(PinMark mark, string pin) : base("WhiteDawn Vault", 440, mark != null ? 720 : 640, false, false)
        {
            this.mark = mark; this.pin = pin; this.duress = mark != null && mark.Duress;
            AlwaysGuarded = true;
            AddLanguageButton();
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            byte[] saved = VaultCodec.PeekProgramHash(SelfStore.ReadPayload(SelfStore.ExePath));
            byte[] now = SelfStore.ProgramHash();
            bool same = Crypto.Same(saved, now);

            var s = new StackPanel { Margin = new Thickness(44, 10, 44, 20) };
            var halo = new Border
            {
                Width = 124, Height = 124, CornerRadius = new CornerRadius(62), HorizontalAlignment = HorizontalAlignment.Center,
                Background = new RadialGradientBrush(Color.FromArgb(70, 240, 138, 60), Color.FromArgb(0, 240, 138, 60)), Child = U.LogoImage(84)
            };
            s.Children.Add(halo);
            var title = U.T("WhiteDawn Vault", "H1"); title.HorizontalAlignment = HorizontalAlignment.Center; title.Margin = new Thickness(0, 6, 0, 4);
            s.Children.Add(title);
            var sub = U.T("Введите мастер-пароль", "MutedText"); sub.HorizontalAlignment = HorizontalAlignment.Center;   // одинаково и под принуждением — иначе подставной вход видно
            s.Children.Add(sub);
            if (mark != null)
            {
                // по ПИНу открыта личная метка — показываем её и короткий отчёт вместо плашки
                s.Children.Add(U.M(MarkBadge.Full(mark, 86), 0, 16, 0, 2));
                var rep = MarkBadge.Report(mark); rep.HorizontalAlignment = HorizontalAlignment.Center;
                s.Children.Add(U.M(rep, 0, 0, 0, 18));
            }
            else
            {
                var pill = same ? U.Pill("Программа не изменялась", "Good", G.Shield) : U.Pill("Файл программы изменился", "Warn", G.Warn);
                pill.HorizontalAlignment = HorizontalAlignment.Center; pill.Margin = new Thickness(0, 16, 0, 22);
                s.Children.Add(pill);
            }

            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition());
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            pass.Box.FontSize = 16; pass.Box.Padding = new Thickness(12, 11, 12, 11);
            row.Children.Add(pass);
            var eye = U.Icon(G.View, "Показать / скрыть", () => pass.Toggle());
            eye.Margin = new Thickness(6, 0, 0, 0); eye.Height = 46; eye.Width = 46;
            Grid.SetColumn(eye, 1);
            row.Children.Add(eye);
            s.Children.Add(row);
            s.Children.Add(caps);
            s.Children.Add(error);
            open = U.Btn("Открыть сейф", TryOpen, G.Lock, "Primary");
            open.IsDefault = true; open.Margin = new Thickness(0, 14, 0, 0); open.Padding = new Thickness(16, 12, 16, 12);
            s.Children.Add(open);

            var fp = U.T("Отпечаток программы: " + Fingerprint(now), "MutedText", 11.5);
            fp.HorizontalAlignment = HorizontalAlignment.Center; fp.Margin = new Thickness(0, 26, 0, 2);
            fp.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            fp.ToolTip = "Перепишите отпечаток один раз и иногда сверяйте: если он изменился, а вы программу не обновляли — не вводите пароль.";
            s.Children.Add(fp);
            var path = U.T(SelfStore.ExePath, "MutedText", 11); path.Foreground = R.B("Faint"); path.TextAlignment = TextAlignment.Center;
            s.Children.Add(path);
            Body = s;

            pass.Box.KeyUp += delegate { UpdateCaps(); };
            Loaded += delegate { pass.Focus(); UpdateCaps(); };
            wait.Tick += delegate
            {
                waitLeft--;
                if (waitLeft <= 0) { wait.Stop(); open.IsEnabled = pass.IsEnabled = true; error.Text = "Неверный пароль. Попробуйте ещё раз."; pass.Focus(); }
                else error.Text = "Неверный пароль. Следующая попытка через " + waitLeft + " с";
            };
        }

        public static string Fingerprint(byte[] h)
        {
            string x = BitConverter.ToString(h, 0, 8).Replace("-", "");
            return x.Substring(0, 4) + " " + x.Substring(4, 4) + " " + x.Substring(8, 4) + " " + x.Substring(12, 4);
        }

        void UpdateCaps() { caps.Text = Keyboard.IsKeyToggled(Key.CapsLock) ? "Включён Caps Lock" : ""; }

        void TryOpen()
        {
            if (pass.Text.Length == 0) return;
            open.IsEnabled = false; error.Foreground = R.B("Muted"); error.Text = "Проверяю…";
            Cursor = Cursors.Wait;
            string pwd = pass.Text;
            // расшифровка ~2 с — в фоне, чтобы окно не замирало
            var t = new System.Threading.Thread(() =>
            {
                Session s = null; Exception err = null;
                try
                {
                    if (duress) s = Session.OpenDuress(mark, pin);
                    else { s = Session.Open(pwd, mark, pin); s.WeakMaster = Crypto.MasterProblem(pwd); }
                    if (mark != null)
                    {
                        foreach (var f in PinGate.SessionFails) s.Mark.Attempts.Add(new PinAttempt { When = f, Device = Journal.Device, Kind = PinAttempt.Fail });
                        PinGate.SessionFails.Clear();
                        s.RecordLogin(duress ? PinAttempt.Duress : PinAttempt.Ok);
                    }
                }
                catch (Exception ex) { err = ex; }
                Dispatcher.BeginInvoke((Action)(() => Done(s, err)));
            });
            t.IsBackground = true;
            t.Start();
        }

        void Done(Session s, Exception err)
        {
            Cursor = null;
            error.Foreground = R.B("Bad");
            if (err == null) { pass.Clear(); Session = s; DialogResult = true; return; }
            if (err is WrongPasswordException)
            {
                attempts++;
                pass.SelectAll();
                waitLeft = attempts < 3 ? 0 : Math.Min(60, 1 << (attempts - 2));
                if (waitLeft > 0) { pass.IsEnabled = false; error.Text = "Неверный пароль. Следующая попытка через " + waitLeft + " с"; wait.Start(); }
                else { error.Text = "Неверный пароль."; open.IsEnabled = true; pass.Focus(); }
                return;
            }
            error.Text = "";
            open.IsEnabled = true;
            Dlg.Error(this, err.Message);
        }
    }

    // ───────────────────────── Главное окно ─────────────────────────
    class MainWindow : ChromeWindow
    {
        public bool Locked;
        readonly Session session;
        VaultData Data { get { return session.Data; } }
        string category = "all", service;
        readonly StackPanel nav = new StackPanel();
        readonly StackPanel navBottom = new StackPanel();
        readonly ListBox list = new ListBox();
        readonly TextBox search;
        readonly TextBlock listTitle = new TextBlock { Style = null, FontSize = 19, FontWeight = FontWeights.SemiBold };
        readonly TextBlock listCount = new TextBlock();
        readonly ScrollViewer detail = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        readonly Toaster toast;
        readonly DispatcherTimer tick = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        readonly List<Action> live = new List<Action>();
        /// <summary>Живые коды в списке раздела «Коды 2FA» (обновляются каждую секунду, сбрасываются при перестройке списка).</summary>
        readonly List<Action> listLive = new List<Action>();
        readonly HashSet<string> revealed = new HashSet<string>();
        Button addButton;
        Border busy;
        TextBlock busyText;
        readonly Dictionary<Attachment, ImageSource> thumbs = new Dictionary<Attachment, ImageSource>();

        public MainWindow(Session s) : base("WhiteDawn Vault", 1320, 840, true, false)
        {
            session = s;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            MinWidth = 1080; MinHeight = 640;
            Background = R.B("Sidebar");
            SecureClip.Seconds = Data.ClipboardSeconds;
            ScreenGuard.On = Data.ScreenProtect;

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(262) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(392) });
            grid.ColumnDefinitions.Add(new ColumnDefinition());

            // ── боковое меню
            var side = new DockPanel { Margin = new Thickness(14, 0, 14, 16), LastChildFill = true };
            var brand = U.Row(U.LogoImage(38), U.M(U.Stack(U.T("WhiteDawn", "H2"), U.T("Vault", "MutedText", 12.5)), 12, 0, 0, 0));
            brand.Margin = new Thickness(8, 2, 0, 22);
            DockPanel.SetDock(brand, Dock.Top);
            side.Children.Add(brand);
            DockPanel.SetDock(navBottom, Dock.Bottom);
            side.Children.Add(navBottom);
            side.Children.Add(new ScrollViewer { Content = nav, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            grid.Children.Add(side);

            // ── список
            var listPanel = new DockPanel { Margin = new Thickness(0, 0, 0, 0) };
            var listBg = new Border { Background = R.B("Panel"), CornerRadius = new CornerRadius(18, 0, 0, 0), Child = listPanel, Padding = new Thickness(18, 20, 14, 0) };
            Grid.SetColumn(listBg, 1);
            var head = new Grid { Margin = new Thickness(4, 0, 4, 14) };
            listTitle.Foreground = R.B("Text");
            head.Children.Add(listTitle);
            listCount.Foreground = R.B("Muted"); listCount.HorizontalAlignment = HorizontalAlignment.Right; listCount.VerticalAlignment = VerticalAlignment.Center;
            head.Children.Add(listCount);
            DockPanel.SetDock(head, Dock.Top);
            listPanel.Children.Add(head);

            var searchGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            search = U.Input("Поиск: название, логин, почта, сайт…");
            search.Padding = new Thickness(32, 9, 10, 9);
            searchGrid.Children.Add(search);
            searchGrid.Children.Add(U.M(new TextBlock { Text = G.Search, FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = 13, Foreground = R.B("Faint"),
                                                         VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false }, 13, 0, 0, 0));
            search.TextChanged += delegate { Fill(); };
            DockPanel.SetDock(searchGrid, Dock.Top);
            listPanel.Children.Add(searchGrid);

            addButton = U.Btn("Добавить запись", ShowAddMenu, G.Add, "Primary");
            addButton.Margin = new Thickness(0, 0, 0, 14);
            DockPanel.SetDock(addButton, Dock.Top);
            listPanel.Children.Add(addButton);

            list.Style = R.S("EntryList");
            list.SelectionChanged += delegate { revealed.Clear(); ShowDetail(); };
            list.MouseDoubleClick += delegate { Edit(); };
            list.KeyDown += (o, e) => { if (e.Key == Key.Delete) Delete(); if (e.Key == Key.Enter) Edit(); };
            listPanel.Children.Add(list);
            grid.Children.Add(listBg);

            // ── карточка записи
            var detailBg = new Border { Background = R.B("Bg"), Child = detail };
            Grid.SetColumn(detailBg, 2);
            grid.Children.Add(detailBg);

            Body = grid;
            toast = new Toaster(Root);

            Idle.Hook();
            Idle.Last = DateTime.Now;
            tick.Tick += delegate
            {
                foreach (var a in live.ToList()) a();
                foreach (var a in listLive.ToList()) a();
                if (Data != null && Data.AutoLockMinutes > 0 && (DateTime.Now - Idle.Last).TotalMinutes >= Data.AutoLockMinutes) Lock();
            };
            tick.Start();
            Microsoft.Win32.SystemEvents.SessionSwitch += OnSessionSwitch;
            SourceInitialized += delegate { System.Windows.Interop.HwndSource.FromHwnd(new System.Windows.Interop.WindowInteropHelper(this).Handle).AddHook(OnWindowsMessage); };
            ScreenGuard.Changed += BuildBottom;
            deviceTimer.Tick += delegate { OnDeviceArrived(); };
            Closed += delegate
            {
                tick.Stop();
                deviceTimer.Stop();
                Microsoft.Win32.SystemEvents.SessionSwitch -= OnSessionSwitch;
                ScreenGuard.Changed -= BuildBottom;
                SecureClip.ClearNow();
            };
            BuildBottom();
            Fill();
            busy = new Border { Background = new SolidColorBrush(Color.FromArgb(200, 12, 14, 20)), Visibility = Visibility.Collapsed };
            busyText = new TextBlock { Foreground = R.B("Text"), FontSize = 16, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, TextAlignment = TextAlignment.Center, TextWrapping = TextWrapping.Wrap, MaxWidth = 600 };
            busy.Child = busyText;
            Grid.SetRow(busy, 0); Grid.SetRowSpan(busy, 3);
            Root.Children.Add(busy);
            AllowDrop = true;
            Drop += (o, e) =>
            {
                if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
                var paths = (string[])e.Data.GetData(DataFormats.FileDrop);
                Dispatcher.BeginInvoke((Action)(() => ImportPaths(paths)));
            };
            PreviewKeyDown += (o, e) =>
            {
                bool ctrl = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
                if (!ctrl) return;
                if (e.Key == Key.F) { search.Focus(); search.SelectAll(); e.Handled = true; }
                else if (e.Key == Key.N) { ShowAddMenu(); e.Handled = true; }
                else if (e.Key == Key.L) { Lock(); e.Handled = true; }
                else if (e.Key == Key.O) { PickFiles(); e.Handled = true; }
                else if (e.Key == Key.V && !(Keyboard.FocusedElement is TextBox) && !(Keyboard.FocusedElement is PasswordBox)) { PasteClipboard(); e.Handled = true; }
            };
            Loaded += delegate { Dispatcher.BeginInvoke((Action)(() => { OfferStrongerMaster(); RemindExpiring(); }), DispatcherPriority.ApplicationIdle); };
        }

        /// <summary>Сейф создан до запрета слабых паролей: при каждом входе — предложение сменить мастер-пароль.</summary>
        void OfferStrongerMaster()
        {
            if (session.WeakMaster == null) return;
            if (!Dlg.Ask(this, "Ваш мастер-пароль слабый — если файл сейфа украдут, его подберут.\n\n" + session.WeakMaster + "\n\nСменить сейчас?", "Сменить", "Позже")) return;
            var f = new ChangePasswordWindow(this);
            f.ShowDialog();
            if (f.NewPassword == null) return;
            try { Session.Open(f.Current).Close(); }
            catch (WrongPasswordException) { Dlg.Warn(this, "Текущий пароль неверный."); return; }
            try
            {
                session.ChangePassword(f.NewPassword);
                session.WeakMaster = null;
                Dlg.Info(this, "Мастер-пароль изменён.\n\nКопия на флешке и телефоне откроется старым паролем, пока не синхронизируете: при синхронизации Сейф спросит пароль того сейфа.");
            }
            catch (Exception ex) { Dlg.Error(this, "Не удалось сменить пароль: " + ex.Message); }
        }

        /// <summary>
        /// Перезагрузка или выключение Windows: сначала сохранить открытую запись, потом отпустить систему.
        /// Пока пишется файл, на экране Windows видна причина, почему сейф держит выключение.
        /// </summary>
        IntPtr OnWindowsMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            const int WM_QUERYENDSESSION = 0x11, WM_ENDSESSION = 0x16;
            if (msg == WM_QUERYENDSESSION && !Locked)
            {
                bool reason = false;
                if (EntryEditor.Open != null)
                    try { reason = Native.ShutdownBlockReasonCreate(hwnd, "Сохраняю открытую запись в сейф…"); } catch { }
                SaveDraft();
                if (reason) try { Native.ShutdownBlockReasonDestroy(hwnd); } catch { }
            }
            if (msg == WM_ENDSESSION && wParam != IntPtr.Zero) SecureClip.ClearNow();
            // подключили флешку или диск — через пару секунд (пока Windows её смонтирует) синхронизировать копии этого сейфа
            const int WM_DEVICECHANGE = 0x219, DBT_DEVICEARRIVAL = 0x8000;
            if (msg == WM_DEVICECHANGE && wParam.ToInt64() == DBT_DEVICEARRIVAL && !Locked) { deviceTimer.Stop(); deviceTimer.Start(); }
            return IntPtr.Zero;
        }

        readonly DispatcherTimer deviceTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };

        /// <summary>Автосинхронизация при подключении: только когда открыто одно главное окно (не посреди правки записи или диалога).</summary>
        void OnDeviceArrived()
        {
            deviceTimer.Stop();
            if (Locked || Data == null) return;
            if (Application.Current.Windows.OfType<Window>().Any(w => w != this && w.IsVisible)) { deviceTimer.Start(); return; }   // открыт диалог — подождём
            if (SyncUi.RunAll(this, session, true, Toast)) { BuildBottom(); Fill(); }
        }

        /// <summary>Черновик открытого редактора — в сейф (блокировка по времени, выключение Windows). Проверки не нужны: главное не потерять введённое.</summary>
        void SaveDraft()
        {
            var f = EntryEditor.Open;
            if (f == null || Data == null) return;
            Entry r;
            try { r = f.TakeDraft(); } catch { return; }
            if (r == null) return;
            r.Modified = DateTime.Now;
            int i = Data.Entries.FindIndex(x => x.Id == r.Id);
            if (i >= 0) { RememberOldPasswords(Data.Entries[i], r); Data.Entries[i] = r; }
            else Data.Entries.Add(r);
            try { session.Save(); } catch { }
        }

        void OnSessionSwitch(object s, Microsoft.Win32.SessionSwitchEventArgs e)
        {
            if (e.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock) Dispatcher.BeginInvoke((Action)Lock);
        }

        void Toast(string text) { toast.Show(text); }

        public void ShowEntry(Entry e) { category = "all"; service = null; Fill(e); }

        // ── боковое меню
        Button NavItem(string glyph, string text, int count, bool selected, Action click, string dot = null, bool indent = false, bool alert = false)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(indent ? 40 : 30) });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            UIElement icon;
            if (dot != null) icon = new Ellipse { Width = 9, Height = 9, Fill = R.Hex(dot), HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 0, 13, 0) };
            else icon = U.Glyph(glyph, 15, R.B(selected ? "Accent" : "Muted"));
            g.Children.Add(icon);
            var t = new TextBlock { Text = text, Foreground = R.B(selected ? "Text" : "Muted"), FontWeight = selected ? FontWeights.SemiBold : FontWeights.Normal,
                                    VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, FontSize = indent ? 13.5 : 14 };
            Grid.SetColumn(t, 1);
            g.Children.Add(t);
            if (count >= 0)
            {
                var c = new TextBlock { Text = count.ToString(), FontSize = 12, VerticalAlignment = VerticalAlignment.Center,
                                        Foreground = R.B(alert && count > 0 ? "Bad" : "Faint"), FontWeight = alert && count > 0 ? FontWeights.SemiBold : FontWeights.Normal };
                Grid.SetColumn(c, 2);
                g.Children.Add(c);
            }
            var b = new Button { Style = R.S("Flat"), Content = g, Padding = new Thickness(10, indent ? 5 : 7, 12, indent ? 5 : 7), Margin = new Thickness(0, 1, 0, 1) };
            if (selected) b.Background = R.B("AccentSoft");
            b.Click += delegate { click(); };
            return b;
        }

        void BuildNav()
        {
            nav.Children.Clear();
            Func<Func<Entry, bool>, int> count = f => Data.Entries.Count(f);
            nav.Children.Add(NavItem(G.All, "Все записи", Data.Entries.Count, category == "all", () => Select("all")));
            nav.Children.Add(NavItem(G.Star, "Избранное", count(x => x.Favorite), category == "fav", () => Select("fav")));
            nav.Children.Add(NavItem("", "Коды 2FA", count(x => x["totp"].Length > 0), category == "totp", () => Select("totp")));
            nav.Children.Add(NavItem(G.Person, "Аккаунты", count(x => x.Kind == EntryKind.Account), category == "account", () => Select("account")));
            nav.Children.Add(NavItem(G.Mail, "Почта", count(x => x.Kind == EntryKind.Email), category == "mail" && service == null, () => Select("mail")));
            // подразделы почты: сервисы, где есть ящики, и свои добавленные сервисы
            var used = Data.Entries.Where(x => x.Kind == EntryKind.Email).Select(Mail.ServiceOf).Where(x => x.Length > 0).Distinct().ToList();
            var services = Mail.All(Data).Where(p => used.Contains(p[0]) || Mail.Custom(Data).Any(c => c[0] == p[0])).ToList();
            foreach (var u in used.Where(u => !services.Any(p => p[0] == u))) services.Add(new[] { u, "", "" });
            foreach (var p in services)
            {
                string name = p[0];
                nav.Children.Add(NavItem(null, name, count(x => x.Kind == EntryKind.Email && Mail.ServiceOf(x) == name),
                                         category == "mail" && service == name, () => Select("mail", name), Mail.ColorOf(name) ?? "#7A84A6", true));
            }
            var addSvc = new Button { Style = R.S("Flat"), Padding = new Thickness(40, 6, 10, 6), Margin = new Thickness(0, 0, 0, 4),
                                      Content = new TextBlock { Text = "＋ Почтовый сервис", Foreground = R.B("Faint"), FontSize = 12.5 } };
            addSvc.Click += delegate { var n = MailServiceDialog.Ask(this, Data); if (n != null && TrySave()) { Select("mail", n); Toast("Сервис «" + n + "» добавлен"); } };
            nav.Children.Add(addSvc);
            nav.Children.Add(NavItem(G.Key, "Ключи и сертификаты", count(x => x.Kind == EntryKind.KeyCert), category == "key", () => Select("key")));
            nav.Children.Add(NavItem(G.Note, "Заметки", count(x => x.Kind == EntryKind.Note), category == "note", () => Select("note")));
            nav.Children.Add(NavItem("\uEB9F", "Медиафайлы", count(x => x.Kind == EntryKind.Media), category == "media" && service == null, () => Select("media")));
            foreach (var grpName in new[] { "Фото", "Видео", "Аудио", "Документы", "Другое" })
            {
                string gname = grpName;
                int c = count(x => x.Kind == EntryKind.Media && x.Files.Any(f => FileKinds.Group(FileKinds.Of(f.Name)) == gname));
                if (c == 0) continue;
                nav.Children.Add(NavItem(null, gname, c, category == "media" && service == gname, () => Select("media", gname), "#8C91A6", true));
            }
            nav.Children.Add(NavItem(G.Clock, "Срок истекает", count(x => x.IsExpired || x.ExpiresSoon), category == "exp", () => Select("exp"), alert: true));
            int issues = HealthWindow.Issues(Data).Select(x => x.Key).Distinct().Count();
            nav.Children.Add(NavItem(G.Shield, "Проверка паролей", issues, false, OpenHealth, alert: true));
        }

        void BuildBottom()
        {
            navBottom.Children.Clear();
            bool on = ScreenGuard.On;
            var guardText = new TextBlock
            {
                Text = on ? "Защита от скриншотов включена" : "Защита от скриншотов выключена",
                Foreground = R.B(on ? "Good" : "Bad"), FontWeight = FontWeights.SemiBold, FontSize = 12.5, TextWrapping = TextWrapping.Wrap
            };
            var guardRow = new Grid();
            guardRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(30) });
            guardRow.ColumnDefinitions.Add(new ColumnDefinition());
            guardRow.Children.Add(U.Glyph(G.Shield, 15, R.B(on ? "Good" : "Bad")));
            Grid.SetColumn(guardText, 1);
            guardRow.Children.Add(guardText);
            var guard = new Button { Style = R.S("Flat"), Content = guardRow, Padding = new Thickness(10, 9, 10, 9), Background = R.B(on ? "GoodSoft" : "BadSoft"),
                                     Margin = new Thickness(0, 10, 0, 10), ToolTip = on ? "Нажмите, чтобы выключить" : "Нажмите, чтобы включить: окна сейфа станут чёрными на скриншотах, записи и демонстрации экрана" };
            guard.Click += delegate { Data.ScreenProtect = !ScreenGuard.On; ScreenGuard.Set(Data.ScreenProtect); if (TrySave()) Toast(ScreenGuard.On ? "Защита от скриншотов включена" : "Защита от скриншотов выключена"); };
            navBottom.Children.Add(guard);
            string lb;
            long ticks;
            DateTime? last = Data.Settings.TryGetValue("lastBackup", out lb) && long.TryParse(lb, out ticks) ? new DateTime(ticks) : (DateTime?)null;
            bool stale = !last.HasValue || (DateTime.Now - last.Value).TotalDays > 30;
            var backupInfo = new TextBlock
            {
                Text = !last.HasValue ? "Резервной копии ещё нет" : "Резервная копия: " + Ago(last.Value),
                Foreground = R.B(stale && Data.Entries.Count > 0 ? "Warn" : "Faint"), FontSize = 12, Margin = new Thickness(12, 0, 0, 8), Cursor = Cursors.Hand
            };
            backupInfo.MouseLeftButtonUp += delegate { Backup(); };
            navBottom.Children.Add(backupInfo);
            // нижняя строка — значками, чтобы разделы слева помещались целиком
            var tools = new UniformGrid { Rows = 1, Margin = new Thickness(0, 2, 0, 0) };
            Func<string, string, Action, Button> tool = (glyph, tip, act) =>
            {
                var b = U.Icon(glyph, tip, act);
                b.Width = double.NaN; b.Height = 40; b.FontSize = 16; b.Margin = new Thickness(2, 0, 2, 0);
                return b;
            };
            tools.Children.Add(tool(G.Dice, "Генератор паролей", () => new GeneratorWindow(this, false).ShowDialog()));
            tools.Children.Add(tool(G.Backup, "Резервная копия", Backup));
            tools.Children.Add(tool("", "Синхронизировать всё: флешки и диски (телефон, другой ПК)", () => { if (SyncUi.RunAll(this, session, false, Toast)) { BuildBottom(); Fill(); } }));
            tools.Children.Add(tool(G.Settings, "Настройки", OpenSettings));
            tools.Children.Add(tool(G.Lock, "Заблокировать (Ctrl+L)", Lock));
            navBottom.Children.Add(tools);
        }

        /// <summary>Открыть раздел списка (для --render).</summary>
        public void ShowCategory(string cat) { Select(cat); }

        void Select(string cat, string svc = null)
        {
            category = cat; service = svc;
            Fill();
        }

        bool InCategory(Entry e)
        {
            switch (category)
            {
                case "fav": return e.Favorite;
                case "totp": return e["totp"].Length > 0;
                case "account": return e.Kind == EntryKind.Account;
                case "mail": return e.Kind == EntryKind.Email && (service == null || Mail.ServiceOf(e) == service);
                case "key": return e.Kind == EntryKind.KeyCert;
                case "note": return e.Kind == EntryKind.Note;
                case "exp": return e.IsExpired || e.ExpiresSoon;
                case "media": return e.Kind == EntryKind.Media && (service == null || e.Files.Any(f => FileKinds.Group(FileKinds.Of(f.Name)) == service));
                default: return true;
            }
        }

        string CategoryTitle
        {
            get
            {
                switch (category)
                {
                    case "fav": return "Избранное";
                    case "totp": return "Коды 2FA";
                    case "account": return "Аккаунты";
                    case "mail": return service ?? "Почта";
                    case "key": return "Ключи и сертификаты";
                    case "note": return "Заметки";
                    case "exp": return "Срок истекает";
                    case "media": return service ?? "Медиафайлы";
                    default: return "Все записи";
                }
            }
        }

        Entry Selected { get { var i = list.SelectedItem as ListBoxItem; return i == null ? null : (Entry)i.Tag; } }

        void Fill(Entry select = null)
        {
            if (Data == null) return;
            Entry keep = select ?? Selected;
            BuildNav();
            listTitle.Text = CategoryTitle;
            string q = search.Text.Trim();
            var items = Data.Entries.Where(x => InCategory(x) && x.Matches(q))
                                    .OrderByDescending(x => x.Favorite).ThenBy(x => x.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
            listCount.Text = items.Count + " " + Plural(items.Count, "запись", "записи", "записей");
            list.Items.Clear();
            listLive.Clear();
            ListBoxItem toSelect = null;
            foreach (var e in items)
            {
                var it = new ListBoxItem { Content = EntryRow(e), Tag = e };
                list.Items.Add(it);
                if (keep != null && e.Id == keep.Id) toSelect = it;
            }
            if (toSelect == null && list.Items.Count > 0) toSelect = (ListBoxItem)list.Items[0];
            if (toSelect != null) { list.SelectedItem = toSelect; list.ScrollIntoView(toSelect); }
            ShowDetail();
        }

        static string Plural(int n, string one, string few, string many)
        {
            int m = n % 100, d = n % 10;
            return m >= 11 && m <= 14 ? many : d == 1 ? one : d >= 2 && d <= 4 ? few : many;
        }

        UIElement EntryRow(Entry e)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.Children.Add(U.Avatar(e, 40));
            var text = new StackPanel { Margin = new Thickness(13, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
            var title = new TextBlock { Text = e.Title, FontWeight = FontWeights.SemiBold, FontSize = 14.5, Foreground = R.B("Text"), TextTrimming = TextTrimming.CharacterEllipsis };
            text.Children.Add(title);
            text.Children.Add(new TextBlock { Text = e.Subtitle, FontSize = 12.5, Foreground = R.B("Muted"), TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 2, 0, 0) });
            Grid.SetColumn(text, 1);
            g.Children.Add(text);
            var right = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (e.Favorite) right.Children.Add(U.M(U.Glyph(G.StarFill, 12, R.B("Accent")), 0, 0, 6, 0));
            var otp = category == "totp" ? Totp.Parse(e["totp"]) : null;
            if (otp != null)
            {
                // раздел «Коды 2FA»: живой код прямо в списке, как в приложении-аутентификаторе
                var code = new TextBlock { FontSize = 19, FontWeight = FontWeights.Bold, FontFamily = (FontFamily)Application.Current.Resources["MonoFont"], Margin = new Thickness(0, 2, 0, 0) };
                text.Children.Insert(1, code);
                var secs = new TextBlock { FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, MinWidth = 26, TextAlignment = TextAlignment.Right };
                right.Children.Add(secs);
                var copy = U.Icon(G.Copy, "Копировать код", () => { SecureClip.Copy(Totp.Code(otp, DateTime.UtcNow)); Toast("Код «" + e.Title + "» скопирован"); });
                copy.Margin = new Thickness(6, 0, 0, 0);
                right.Children.Add(copy);
                Action upd = () =>
                {
                    int left = Totp.SecondsLeft(otp, DateTime.UtcNow);
                    code.Text = Totp.Pretty(Totp.Code(otp, DateTime.UtcNow));
                    code.Foreground = R.B(left <= 5 ? "Bad" : "Accent");
                    secs.Text = left + " с";
                    secs.Foreground = R.B(left <= 5 ? "Bad" : "Muted");
                };
                upd(); listLive.Add(upd);
            }
            else if (e.IsExpired) right.Children.Add(Badge("истёк", "Bad"));
            else if (e.ExpiresSoon) right.Children.Add(Badge("истекает", "Warn"));
            else if (e["totp"].Length > 0) right.Children.Add(Badge("2FA", "Good"));
            Grid.SetColumn(right, 2);
            g.Children.Add(right);
            return g;
        }

        static Border Badge(string text, string color)
        {
            return new Border { Background = R.B(color + "Soft"), CornerRadius = new CornerRadius(8), Padding = new Thickness(7, 2, 7, 3),
                                Child = new TextBlock { Text = text, FontSize = 11, FontWeight = FontWeights.SemiBold, Foreground = R.B(color) } };
        }

        // ── карточка записи
        void ShowDetail()
        {
            live.Clear();
            var e = Selected;
            if (e == null) { detail.Content = Empty(); return; }
            var s = new StackPanel { Margin = new Thickness(40, 26, 40, 40), MaxWidth = 780 };

            // шапка
            var head = new Grid { Margin = new Thickness(0, 0, 0, 22) };
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.ColumnDefinitions.Add(new ColumnDefinition());
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.Children.Add(U.Avatar(e, 64));
            var info = new StackPanel { Margin = new Thickness(18, 2, 12, 0), VerticalAlignment = VerticalAlignment.Center };
            info.Children.Add(U.T(e.Title, "H1"));
            var pills = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            string svc = e.Kind == EntryKind.Email ? Mail.ServiceOf(e) : "";
            pills.Children.Add(U.M(U.Pill(svc.Length > 0 ? "Почта · " + svc : e.Kind == EntryKind.KeyCert && e["keytype"].Length > 0 ? e["keytype"] : Kinds.Name(e.Kind), "Accent"), 0, 0, 8, 4));
            if (e.Temporary) pills.Children.Add(U.M(U.Pill(e.IsExpired ? "Срок истёк" : e.ExpiresSoon ? "Срок истекает" : "Временный", e.IsExpired ? "Bad" : e.ExpiresSoon ? "Warn" : "Good"), 0, 0, 8, 4));
            if (e["totp"].Length > 0) pills.Children.Add(U.M(U.Pill("2FA", "Good", G.Shield), 0, 0, 8, 4));
            info.Children.Add(pills);
            Grid.SetColumn(info, 1);
            head.Children.Add(info);
            var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top };
            actions.Children.Add(U.M(U.Btn("Изменить", Edit, G.Edit, "Primary"), 0, 0, 6, 0));
            if (e.Temporary) actions.Children.Add(U.M(U.Btn("Продлить", () => Renew(e), G.Refresh), 0, 0, 6, 0));
            var fav = U.Icon(e.Favorite ? G.StarFill : G.Star, e.Favorite ? "Убрать из избранного" : "В избранное", () => { e.Favorite = !e.Favorite; if (TrySave()) Fill(e); });
            if (e.Favorite) fav.Foreground = R.B("Accent");
            fav.Width = fav.Height = 40;
            actions.Children.Add(fav);
            var del = U.Icon(G.Delete, "Удалить запись", Delete);
            del.Width = del.Height = 40;
            actions.Children.Add(del);
            Grid.SetColumn(actions, 2);
            head.Children.Add(actions);
            s.Children.Add(head);

            // 2FA-код — отдельной карточкой
            if (e["totp"].Length > 0) s.Children.Add(TotpCard(e["totp"]));

            // поля
            var fields = new StackPanel();
            foreach (var f in Kinds.Fields(e))
            {
                if (f.Key == "service") continue;
                string v = e[f.Key];
                if (v.Length == 0) continue;
                AddField(fields, f.Label, v, f.Secret, f.Multiline, f.Mono, f.Action == FieldAction.Url, f.Key);
            }
            for (int i = 0; i < e.Custom.Count; i++)
            {
                var c = e.Custom[i];
                AddField(fields, c.Name.Length > 0 ? c.Name : "Поле", c.Value, c.Secret, c.Value.Contains("\n"), false, false, "custom" + i);
            }
            if (fields.Children.Count > 0)
            {
                s.Children.Add(U.Card(fields, 6));
            }

            if (e.Files.Count > 0)
            {
                s.Children.Add(U.T(e.Kind == EntryKind.Media ? "ФАЙЛЫ · " + e.Files.Count : "ФАЙЛЫ", "Section"));
                s.Children.Add(Gallery(e));
            }

            if (e.Kind != EntryKind.Media)
            {
                s.Children.Add(U.T("СРОК ДЕЙСТВИЯ", "Section"));
                s.Children.Add(ValidityCard(e));
            }

            // прежние пароли — на случай, если новый не подошёл
            if (e["oldpasswords"].Length > 0)
            {
                s.Children.Add(U.T("ПРЕЖНИЕ ПАРОЛИ", "Section"));
                var old = new StackPanel();
                int k = 0;
                foreach (var line in e["oldpasswords"].Split('\n'))
                {
                    var p = line.Split('\t');
                    if (p.Length < 3) continue;
                    AddField(old, p[1] + " · до " + p[0], p[2], true, false, true, false, "old" + (k++));
                }
                s.Children.Add(U.Card(old, 6));
            }

            if (e.History.Count > 0)
            {
                s.Children.Add(U.T("ИСТОРИЯ", "Section"));
                var h = new StackPanel();
                foreach (var line in Enumerable.Reverse(e.History).Take(12))
                    h.Children.Add(U.M(U.Row(U.M(U.Glyph(G.History, 12, R.B("Faint")), 0, 0, 10, 0), U.T(line, "MutedText", 13)), 0, 3, 0, 3));
                s.Children.Add(U.Card(h, 16));
            }
            var stamp = U.T("Создано " + e.Created.ToString("dd.MM.yyyy HH:mm") + "   ·   изменено " + e.Modified.ToString("dd.MM.yyyy HH:mm"), "MutedText", 12);
            stamp.Foreground = R.B("Faint"); stamp.Margin = new Thickness(4, 18, 0, 0);
            s.Children.Add(stamp);
            detail.Content = s;
        }

        static UIElement Center(FrameworkElement e) { e.HorizontalAlignment = HorizontalAlignment.Center; e.VerticalAlignment = VerticalAlignment.Center; return e; }

        static string FmtSize(long n) { return n < 1024 ? n + " Б" : n < 1048576 ? (n / 1024) + " КБ" : (n / 1048576.0).ToString("0.0") + " МБ"; }

        void AddField(StackPanel host, string label, string value, bool secret, bool multiline, bool mono, bool url, string key)
        {
            if (host.Children.Count > 0) host.Children.Add(new Border { Height = 1, Background = R.B("LineSoft"), Margin = new Thickness(14, 0, 14, 0) });
            var g = new Grid { Margin = new Thickness(14, 10, 8, 10) };
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            bool shown = !secret || revealed.Contains(key);
            var left = new StackPanel();
            left.Children.Add(U.T(label, "Caption"));
            var val = new TextBox
            {
                Text = shown ? value : (multiline ? "•••••••••••• скрыто" : new string('•', Math.Min(16, Math.Max(8, value.Length)))),
                IsReadOnly = true, Background = Brushes.Transparent, BorderThickness = new Thickness(0), Foreground = url ? R.B("Link") : R.B("Text"),
                TextWrapping = TextWrapping.Wrap, FontSize = 15, Padding = new Thickness(0), CaretBrush = Brushes.Transparent, SelectionBrush = R.B("Accent")
            };
            if (mono || secret) val.FontFamily = (FontFamily)Application.Current.Resources["MonoFont"];
            if (multiline && shown) { val.MaxHeight = 240; val.VerticalScrollBarVisibility = ScrollBarVisibility.Auto; val.FontSize = 13.5; }
            left.Children.Add(val);
            g.Children.Add(left);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (secret)
                buttons.Children.Add(U.Icon(shown ? G.Hide : G.View, shown ? "Скрыть" : "Показать", () =>
                {
                    if (!revealed.Remove(key)) revealed.Add(key);
                    double off = detail.VerticalOffset;
                    ShowDetail();
                    detail.ScrollToVerticalOffset(off);
                }));
            buttons.Children.Add(U.Icon(G.Copy, "Копировать", () =>
            {
                SecureClip.Copy(value, secret);
                Toast(label + " — скопировано" + (secret ? ", очистится через " + SecureClip.Seconds + " с" : ""));
            }));
            if (url) buttons.Children.Add(U.Icon(G.Open, "Перейти на сайт", () => OpenUrl(value)));
            Grid.SetColumn(buttons, 1);
            g.Children.Add(buttons);
            host.Children.Add(g);
        }

        UIElement TotpCard(string secret)
        {
            var p = Totp.Parse(secret);
            if (p == null) return U.M(U.Card(U.T("Ключ 2FA записан с ошибкой — исправьте его в «Изменить».", "Body", 0, R.B("Bad"))), 0, 0, 0, 14);
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var ring = new Grid { Width = 46, Height = 46 };
            ring.Children.Add(new Ellipse { Stroke = R.B("Line"), StrokeThickness = 4 });
            var arc = new System.Windows.Shapes.Path { Stroke = R.B("Accent"), StrokeThickness = 4, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round };
            ring.Children.Add(arc);
            var secs = new TextBlock { FontSize = 13, FontWeight = FontWeights.SemiBold, Foreground = R.B("Text"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            ring.Children.Add(secs);
            g.Children.Add(ring);
            var mid = new StackPanel { Margin = new Thickness(18, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            mid.Children.Add(U.T("Код подтверждения 2FA", "Caption"));
            var code = new TextBlock { FontSize = 30, FontWeight = FontWeights.Bold, Foreground = R.B("Accent"), FontFamily = (FontFamily)Application.Current.Resources["MonoFont"] };
            mid.Children.Add(code);
            Grid.SetColumn(mid, 1);
            g.Children.Add(mid);
            string current = "";
            var copy = U.Btn("Копировать код", () => { SecureClip.Copy(current); Toast("Код 2FA скопирован"); }, G.Copy);
            copy.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(copy, 2);
            g.Children.Add(copy);
            Action upd = () =>
            {
                current = Totp.Code(p, DateTime.UtcNow);
                code.Text = Totp.Pretty(current);
                int left = Totp.SecondsLeft(p, DateTime.UtcNow);
                secs.Text = left.ToString();
                arc.Data = Arc(23, 23, 21, (double)left / p.Period);
                var col = R.B(left <= 5 ? "Bad" : "Accent");
                arc.Stroke = col; code.Foreground = col;
            };
            upd(); live.Add(upd);
            var card = U.Card(g, 16);
            card.Margin = new Thickness(0, 0, 0, 14);
            card.BorderBrush = new SolidColorBrush(Color.FromArgb(70, 240, 138, 60));
            return card;
        }

        static Geometry Arc(double cx, double cy, double r, double frac)
        {
            frac = Math.Max(0.001, Math.Min(0.999, frac));
            double a = frac * 2 * Math.PI;
            var start = new Point(cx, cy - r);
            var end = new Point(cx + r * Math.Sin(a), cy - r * Math.Cos(a));
            var fig = new PathFigure { StartPoint = start, IsClosed = false };
            fig.Segments.Add(new ArcSegment(end, new Size(r, r), 0, frac > 0.5, SweepDirection.Clockwise, true));
            var geo = new PathGeometry();
            geo.Figures.Add(fig);
            return geo;
        }

        UIElement ValidityCard(Entry e)
        {
            var s = new StackPanel();
            if (!e.Temporary)
            {
                s.Children.Add(U.Row(U.M(U.Glyph(G.Check, 14, R.B("Good")), 0, 0, 10, 0), U.T("Постоянный — без срока действия", "Body")));
                return U.Card(s, 16);
            }
            string color = e.IsExpired ? "Bad" : e.ExpiresSoon ? "Warn" : "Good";
            var status = new TextBlock { FontSize = 18, FontWeight = FontWeights.SemiBold, Foreground = R.B(color) };
            s.Children.Add(status);
            var track = new Grid { Height = 6, Margin = new Thickness(0, 12, 0, 10) };
            track.Children.Add(new Border { Background = R.B("Line"), CornerRadius = new CornerRadius(3) });
            var fill = new Border { Background = R.B(color), CornerRadius = new CornerRadius(3), HorizontalAlignment = HorizontalAlignment.Left };
            track.Children.Add(fill);
            s.Children.Add(track);
            Action upd = () =>
            {
                status.Text = (e.IsExpired ? "Срок истёк · " : "") + e.TimeLeft;
                if (e.ValidFrom.HasValue && e.ValidTo.HasValue && e.ValidTo > e.ValidFrom)
                {
                    double total = (e.ValidTo.Value - e.ValidFrom.Value).TotalSeconds, rest = (e.ValidTo.Value - DateTime.Now).TotalSeconds;
                    double frac = Math.Max(0, Math.Min(1, rest / total));
                    fill.Width = Math.Max(0, (track.ActualWidth > 0 ? track.ActualWidth : 600) * frac);
                }
            };
            upd(); live.Add(upd);
            track.SizeChanged += delegate { upd(); };
            var dates = U.T("Действует с " + Fmt(e.ValidFrom) + " до " + Fmt(e.ValidTo) + "   ·   напомнить за " + e.RemindDays + " дн", "MutedText", 13);
            s.Children.Add(dates);
            var renew = U.Btn("Продлить", () => Renew(e), G.Refresh, e.IsExpired || e.ExpiresSoon ? "Primary" : "BaseButton");
            renew.HorizontalAlignment = HorizontalAlignment.Left; renew.Margin = new Thickness(0, 14, 0, 0);
            s.Children.Add(renew);
            return U.Card(s, 18);
        }

        static string Fmt(DateTime? d) { return d.HasValue ? d.Value.ToString("dd.MM.yyyy HH:mm") : "—"; }

        UIElement Empty()
        {
            var s = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 140, 0, 0) };
            var halo = new Border { Width = 150, Height = 150, CornerRadius = new CornerRadius(75), HorizontalAlignment = HorizontalAlignment.Center,
                                    Background = new RadialGradientBrush(Color.FromArgb(60, 240, 138, 60), Color.FromArgb(0, 240, 138, 60)), Child = U.LogoImage(92) };
            s.Children.Add(halo);
            bool none = Data.Entries.Count == 0;
            var t = U.T(none ? "Сейф пока пуст" : "Выберите запись", "H2"); t.HorizontalAlignment = HorizontalAlignment.Center; t.Margin = new Thickness(0, 10, 0, 6);
            s.Children.Add(t);
            var m = U.T(none ? "Добавьте почту, аккаунт, ключ или заметку — всё зашифруется внутри этого файла." : "Слева — список. Здесь появятся логин, пароль, коды 2FA и файлы.", "MutedText");
            m.TextAlignment = TextAlignment.Center; m.MaxWidth = 380;
            s.Children.Add(m);
            if (none)
            {
                var b = U.Btn("Добавить первую запись", ShowAddMenu, G.Add, "Primary");
                b.HorizontalAlignment = HorizontalAlignment.Center; b.Margin = new Thickness(0, 22, 0, 0);
                s.Children.Add(b);
            }
            return s;
        }

        // ── меню «Добавить»
        void ShowAddMenu()
        {
            var popup = new Popup { PlacementTarget = addButton, Placement = PlacementMode.Bottom, StaysOpen = false, AllowsTransparency = true, VerticalOffset = 6 };
            var s = new StackPanel();
            Action<string, string, string, Action> item = (glyph, title, desc, act) =>
            {
                var g = new Grid();
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(42) });
                g.ColumnDefinitions.Add(new ColumnDefinition());
                g.Children.Add(new Border { Width = 32, Height = 32, CornerRadius = new CornerRadius(9), Background = R.B("AccentSoft"), HorizontalAlignment = HorizontalAlignment.Left,
                                            Child = Center(U.Glyph(glyph, 14, R.B("Accent"))) });
                var t = U.Stack(new TextBlock { Text = title, Foreground = R.B("Text"), FontWeight = FontWeights.SemiBold },
                                new TextBlock { Text = desc, Foreground = R.B("Muted"), FontSize = 12 });
                Grid.SetColumn(t, 1);
                g.Children.Add(t);
                var b = new Button { Style = R.S("Flat"), Content = g, Padding = new Thickness(10, 8, 14, 8) };
                b.Click += delegate { popup.IsOpen = false; act(); };
                s.Children.Add(b);
            };
            item("\uE898", "Загрузить файлы — определю сам", "Ключи, сертификаты, токены, QR, пароли из .txt, фото", PickFiles);
            item(G.Folder, "Импорт папки целиком", "Разберу все подпапки и файлы, покажу список", PickFolder);
            item("\uF012", "Импорт архива .7z / .zip", "Распакую с вашим паролем, разберу, временные файлы удалю", PickArchive);
            item(G.Copy, "Вставить из буфера (Ctrl+V)", "Скриншот QR-кода, файлы или текст с паролями", PasteClipboard);
            item(G.Mail, "Почта", "Gmail, Proton, Tuta, Outlook и другие", () => AddNew(EntryKind.Email));
            item(G.Person, "Аккаунт", "Сайт, игра, магазин, сервис", () => AddNew(EntryKind.Account));
            item(G.Key, "Ключ / сертификат", "Открытый и закрытый ключ, ЭЦП, API-ключ", () => AddNew(EntryKind.KeyCert));
            item(G.Cert, "Сертификат из файла", ".cer .crt .pem .pfx .p12 .jks", AddFromCert);
            item(G.Note, "Заметка", "Секретный текст", () => AddNew(EntryKind.Note));
            item("\uEB9F", "Медиафайлы", "Фото, видео, аудио, документы", () => AddNew(EntryKind.Media));
            popup.Child = new Border { Background = R.B("Card"), CornerRadius = new CornerRadius(14), Padding = new Thickness(6), Child = s, Width = 340,
                                       BorderBrush = R.B("Line"), BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, 14, 14),
                                       Effect = (System.Windows.Media.Effects.Effect)Application.Current.Resources["Shadow"] };
            popup.IsOpen = true;
        }

        static string Ago(DateTime d)
        {
            var s = DateTime.Now - d;
            if (s.TotalDays >= 1) return (int)s.TotalDays + " дн назад";
            if (s.TotalHours >= 1) return (int)s.TotalHours + " ч назад";
            return "только что";
        }

        void RememberOldPasswords(Entry old, Entry now) { Passwords.RememberOld(old, now); }

        void OpenHealth()
        {
            var h = new HealthWindow(this, Data);
            h.ShowDialog();
            if (h.OpenId == null) return;
            var e = Data.Entries.FirstOrDefault(x => x.Id == h.OpenId);
            if (e == null) return;
            category = "all"; service = null; search.Text = "";
            Fill(e);
        }

        // ── галерея файлов записи
        UIElement Gallery(Entry e)
        {
            var wrap = new WrapPanel();
            foreach (var file in e.Files)
            {
                var f0 = file;
                var type = FileKinds.Of(f0.Name);
                var tile = new Grid { Width = 196 };
                tile.RowDefinitions.Add(new RowDefinition { Height = new GridLength(124) });
                tile.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                UIElement preview;
                ImageSource th = type == MediaType.Image ? Thumb(f0) : null;
                if (th != null)
                    preview = new Border { CornerRadius = new CornerRadius(10, 10, 0, 0), ClipToBounds = true,
                                           Background = new ImageBrush(th) { Stretch = Stretch.UniformToFill } };
                else
                    preview = new Border { CornerRadius = new CornerRadius(10, 10, 0, 0), Background = R.B("CardHover"),
                                           Child = Center(U.Glyph(ViewerWindow.Glyph(type), 36, R.B("Accent"))) };
                tile.Children.Add(preview);
                var info = new Grid { Margin = new Thickness(10, 8, 6, 8) };
                info.ColumnDefinitions.Add(new ColumnDefinition());
                info.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                info.Children.Add(U.Stack(new TextBlock { Text = f0.Name, Foreground = R.B("Text"), FontSize = 12.5, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = f0.Name },
                                          new TextBlock { Text = FileKinds.Label(type) + " · " + FmtSize(f0.Data.Length), Foreground = R.B("Muted"), FontSize = 11.5 }));
                var save = U.Icon(G.Save, "Сохранить на диск", () => ExportFile(f0));
                save.Width = save.Height = 30;
                Grid.SetColumn(save, 1); info.Children.Add(save);
                Grid.SetRow(info, 1); tile.Children.Add(info);
                var card = new Button
                {
                    Style = R.S("Flat"), Padding = new Thickness(0), Margin = new Thickness(0, 0, 12, 12), ToolTip = "Открыть",
                    Content = new Border { Child = tile, Background = R.B("Card"), CornerRadius = new CornerRadius(10), BorderBrush = R.B("LineSoft"), BorderThickness = new Thickness(1) }
                };
                card.Click += delegate { new ViewerWindow(this, f0).Show(); };
                wrap.Children.Add(card);
            }
            return wrap;
        }

        ImageSource Thumb(Attachment a)
        {
            ImageSource s;
            if (thumbs.TryGetValue(a, out s)) return s;
            s = Imaging.TryLoad(a.Data, 400);
            thumbs[a] = s;
            return s;
        }

        // ── импорт: файлы, папки, архивы, буфер обмена, перетаскивание
        void PickFiles()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Multiselect = true, Title = Lang.T("Файлы для сейфа — я сам определю, что это") };
            if (d.ShowDialog(this) == true) ImportPaths(d.FileNames);
        }

        void PickFolder()
        {
            using (var d = new System.Windows.Forms.FolderBrowserDialog { Description = Lang.T("Папка для импорта: я разберу все подпапки и файлы"), ShowNewFolderButton = false })
                if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) ImportPaths(new[] { d.SelectedPath });
        }

        void PickArchive()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Filter = Lang.T("Архивы (*.7z;*.zip;*.rar)|*.7z;*.zip;*.rar"), Title = Lang.T("Архив для импорта") };
            if (d.ShowDialog(this) == true) ImportArchive(d.FileName);
        }

        string AskPasswordFromWorker(string what)
        {
            string r = null;
            Dispatcher.Invoke((Action)(() => r = PasswordPrompt.Ask(this, "Пароль", "Пароль для " + what + " (пусто — пропустить):")));
            return r;
        }

        void ImportPaths(string[] paths)
        {
            var archives = paths.Where(p => File.Exists(p) && Regex.IsMatch(Path.GetExtension(p), @"^\.(7z|zip|rar)$", RegexOptions.IgnoreCase)).ToList();
            if (archives.Count == 1 && paths.Length == 1) { ImportArchive(archives[0]); return; }
            // защита от случайного перетаскивания огромной папки (например, всего диска)
            long files = 0, bytes = 0;
            try
            {
                foreach (var p in paths)
                {
                    if (File.Exists(p)) { files++; bytes += new FileInfo(p).Length; continue; }
                    if (!Directory.Exists(p)) continue;
                    foreach (var f in Directory.EnumerateFiles(p, "*", SearchOption.AllDirectories))
                    {
                        files++; bytes += new FileInfo(f).Length;
                        if (files > 5000) break;
                    }
                }
            }
            catch (Exception ex) { Dlg.Error(this, "Не удалось прочитать папку: " + ex.Message); return; }
            if (files > 3000 || bytes > 1024L * 1024 * 1024)
            {
                if (!Dlg.Ask(this, "Здесь очень много данных: " + (files > 5000 ? "больше 5000" : files.ToString()) + " файлов, " + Smart.Size(bytes) +
                                   ".\n\nСейф станет огромным и медленным. Точно разбирать всё?", "Да, разбирать", "Отмена")) return;
            }
            RunImport(() =>
            {
                var list = new List<Found>();
                foreach (var p in paths)
                {
                    if (Directory.Exists(p)) list.AddRange(Smart.FromFolder(p, AskPasswordFromWorker, Busy, true));
                    else if (File.Exists(p))
                    {
                        Busy("Разбираю " + Path.GetFileName(p));
                        var info = new FileInfo(p);
                        if (info.Length > 50L * 1024 * 1024) continue;
                        list.AddRange(Smart.FromFile(p, File.ReadAllBytes(p), AskPasswordFromWorker, null));
                    }
                }
                return list;
            }, paths.Length == 1 ? "Импорт: " + Path.GetFileName(paths[0]) : "Импорт: " + paths.Length + " объектов");
        }

        static string SevenZip()
        {
            foreach (var p in new[] { @"C:\Program Files\7-Zip\7z.exe", @"C:\Program Files (x86)\7-Zip\7z.exe" }) if (File.Exists(p)) return p;
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\7-Zip"))
                    if (k != null) { var v = k.GetValue("Path") as string; if (v != null && File.Exists(Path.Combine(v, "7z.exe"))) return Path.Combine(v, "7z.exe"); }
            }
            catch { }
            return null;
        }

        void ImportArchive(string archive)
        {
            string seven = SevenZip();
            bool zip = archive.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
            if (seven == null && !zip) { Dlg.Warn(this, "Для .7z и .rar нужен установленный 7-Zip (7-zip.org). Либо распакуйте архив сами и перетащите папку в сейф."); return; }
            string pwd = seven != null ? PasswordPrompt.Ask(this, "Пароль архива", "Пароль от " + Path.GetFileName(archive) + " (если пароля нет — оставьте пустым):") : "";
            if (pwd == null) return;
            string tmp = Path.Combine(Path.GetTempPath(), "WDS-import-" + Guid.NewGuid().ToString("N").Substring(0, 10));
            RunImport(() =>
            {
                Busy("Распаковываю " + Path.GetFileName(archive) + " во временную папку…");
                Directory.CreateDirectory(tmp);
                if (seven != null)
                {
                    string args = "x \"" + archive + "\" -o\"" + tmp + "\" -y -bso0 -bsp0 " + (pwd.Length > 0 ? "\"-p" + pwd.Replace("\"", "") + "\"" : "-p-");
                    var psi = new ProcessStartInfo(seven, args) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardError = true };
                    using (var p = Process.Start(psi))
                    {
                        string err = p.StandardError.ReadToEnd();
                        p.WaitForExit();
                        if (p.ExitCode != 0) throw new Exception(err.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0 ? "Неверный пароль архива." : "7-Zip не смог распаковать архив: " + err.Trim());
                    }
                }
                else System.IO.Compression.ZipFile.ExtractToDirectory(archive, tmp);
                return Smart.FromFolder(tmp, AskPasswordFromWorker, Busy, true);
            }, "Импорт архива: " + Path.GetFileName(archive), () =>
            {
                // временную распаковку удаляем сразу после разбора
                try { Directory.Delete(tmp, true); } catch { }
            });
        }

        void PasteClipboard()
        {
            try
            {
                if (Clipboard.ContainsFileDropList()) { ImportPaths(Clipboard.GetFileDropList().Cast<string>().ToArray()); return; }
                if (Clipboard.ContainsImage())
                {
                    var img = Clipboard.GetImage();
                    string qr = Imaging.ScanQr(img);
                    var list = new List<Found>();
                    if (qr != null) list.Add(Smart.FromQrText(qr, "скриншот из буфера"));
                    else
                    {
                        var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                        enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(img));
                        var ms = new MemoryStream(); enc.Save(ms);
                        var m = new Entry { Kind = EntryKind.Media, Title = Lang.T("Скриншот ") + DateTime.Now.ToString("dd.MM.yyyy HH:mm") };
                        m.Files.Add(new Attachment { Name = "screenshot-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".png", Data = ms.ToArray() });
                        list.Add(new Found { Entry = m, What = "QR-кода нет — сохраню картинку в «Медиафайлы»", Source = "буфер обмена" });
                    }
                    ShowImport(list, qr != null ? "Найден QR-код" : "Картинка из буфера");
                    return;
                }
                if (Clipboard.ContainsText())
                {
                    var list = Smart.FromText(Clipboard.GetText(), "текст из буфера", null);
                    if (list.Count == 0) { Dlg.Info(this, "В буфере нет ничего, что можно сохранить."); return; }
                    ShowImport(list, "Текст из буфера");
                    return;
                }
                Dlg.Info(this, "Буфер обмена пуст. Сделайте скриншот QR-кода (Win+Shift+S) или скопируйте файлы и нажмите Ctrl+V.");
            }
            catch (Exception ex) { Dlg.Error(this, ex.Message); }
        }

        void Busy(string text)
        {
            Dispatcher.BeginInvoke((Action)(() => { busyText.Text = text; busy.Visibility = Visibility.Visible; }));
        }

        /// <summary>Разбор — в фоне (большие папки, QR на картинках), потом список для подтверждения.</summary>
        void RunImport(Func<List<Found>> work, string title, Action after = null)
        {
            busyText.Text = "Разбираю…"; busy.Visibility = Visibility.Visible;
            var t = new System.Threading.Thread(() =>
            {
                List<Found> list = null; Exception err = null;
                try { list = work(); } catch (Exception ex) { err = ex; }
                finally { if (after != null) after(); }
                Dispatcher.BeginInvoke((Action)(() =>
                {
                    busy.Visibility = Visibility.Collapsed;
                    // сейф заблокировали, пока шёл разбор: результат выбрасываем, ничего не показываем
                    if (Locked || Data == null) return;
                    if (err != null) { Dlg.Error(this, err.Message); return; }
                    if (list.Count == 0) { Dlg.Info(this, "Ничего подходящего не найдено."); return; }
                    ShowImport(list, title);
                }));
            });
            t.IsBackground = true;
            t.SetApartmentState(System.Threading.ApartmentState.STA);   // картинки WPF и QR — нужен STA-поток
            t.Start();
        }

        void ShowImport(List<Found> list, string title)
        {
            list = Smart.Merge(list);
            Smart.MarkDuplicates(list, Data);
            var w = new ImportWindow(this, Data, list, title);
            w.ShowDialog();
            if (w.Result == null || w.Result.Count == 0) return;
            Data.Entries.AddRange(w.Result);
            busyText.Text = "Сохраняю сейф…"; busy.Visibility = Visibility.Visible;
            Dispatcher.BeginInvoke((Action)(() =>
            {
                bool ok = TrySave();
                busy.Visibility = Visibility.Collapsed;
                if (!ok) { foreach (var e in w.Result) Data.Entries.Remove(e); return; }
                category = "all"; service = null; search.Text = "";
                Fill(w.Result[0]);
                Toast("Импортировано записей: " + w.Result.Count);
            }), DispatcherPriority.Background);
        }

        void AddNew(EntryKind kind)
        {
            var e = new Entry { Kind = kind };
            if (kind == EntryKind.Email && service != null) e["service"] = service;
            OpenEditor(e, true);
        }

        void AddFromCert()
        {
            var e = new Entry { Kind = EntryKind.KeyCert };
            if (EntryEditor.ImportCertificate(this, e)) OpenEditor(e, true);
        }

        void OpenEditor(Entry e, bool isNew)
        {
            var f = new EntryEditor(this, Data, e, isNew);
            f.ShowDialog();
            if (!f.Saved) return;
            var r = f.Result;
            r.Modified = DateTime.Now;
            // по Id, а не по isNew: черновик новой записи мог уже попасть в сейф при выключении Windows
            int i = Data.Entries.FindIndex(x => x.Id == r.Id);
            if (i >= 0) { RememberOldPasswords(Data.Entries[i], r); Data.Entries[i] = r; }
            else Data.Entries.Add(r);
            if (!TrySave()) return;
            search.Text = "";
            if (!InCategory(r)) { category = r.Kind == EntryKind.Email ? "mail" : "all"; service = r.Kind == EntryKind.Email ? Mail.ServiceOf(r) : null; if (service == "") service = null; }
            Fill(r);
            Toast(isNew ? "Запись добавлена" : "Изменения сохранены");
        }

        void Edit() { var e = Selected; if (e != null) OpenEditor(e.Clone(), false); }

        void Delete()
        {
            var e = Selected;
            if (e == null) return;
            if (!Dlg.Ask(this, "Удалить «" + e.Title + "»?\n\nЗапись полежит в корзине " + TrashBin.Days + " дней — вернуть: «Настройки» → «Корзина».", "Удалить", "Отмена")) return;
            Data.Entries.Remove(e);
            if (TrySave()) { Fill(); Toast("Запись удалена"); }
        }

        void Renew(Entry e)
        {
            var copy = e.Clone();
            var f = new RenewWindow(this, copy);
            f.ShowDialog();
            if (!f.Saved) return;
            copy.Modified = DateTime.Now;
            Data.Entries[Data.Entries.FindIndex(x => x.Id == e.Id)] = copy;
            if (TrySave()) { Fill(copy); Toast("Срок действия обновлён"); }
        }

        bool TrySave()
        {
            try { session.Save(); return true; }
            catch (Exception ex) { Dlg.Error(this, "Не удалось сохранить сейф:\n" + ex.Message + Hints.Write(ex)); return false; }
        }

        void OpenUrl(string v)
        {
            string u = v.Contains("://") ? v : "https://" + v;
            if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return;
            try { Process.Start(u); } catch { }
        }

        void ExportFile(Attachment f)
        {
            var d = new Microsoft.Win32.SaveFileDialog { FileName = f.Name, Title = Lang.T("Сохранить файл из сейфа") };
            if (d.ShowDialog(this) != true) return;
            File.WriteAllBytes(d.FileName, f.Data);
            Dlg.Info(this, "Файл сохранён в открытом виде:\n" + d.FileName + "\n\nУдалите его, когда он станет не нужен.");
        }

        void Backup()
        {
            var d = new Microsoft.Win32.SaveFileDialog { Filter = Lang.T("Сейф WhiteDawn (*.exe)|*.exe"), Title = Lang.T("Резервная копия сейфа"),
                                                         FileName = Lang.T("WhiteDawnSafe-копия-") + DateTime.Now.ToString("yyyy-MM-dd") + ".exe" };
            if (d.ShowDialog(this) != true) return;
            if (string.Equals(System.IO.Path.GetFullPath(d.FileName), System.IO.Path.GetFullPath(SelfStore.ExePath), StringComparison.OrdinalIgnoreCase))
            { Dlg.Warn(this, "Выберите другое имя или место — это сам сейф."); return; }
            try
            {
                Data.Settings["lastBackup"] = DateTime.Now.Ticks.ToString();
                string target = d.FileName;
                BusyWindow.Run(this, "Сохраняю резервную копию…\nБольшой сейф пишется не сразу, особенно на флешку. Не вынимайте её.",
                               () => { session.Save(); session.SaveCopy(target); });
                BuildBottom();
                Dlg.Info(this, "Резервная копия готова:\n" + d.FileName + "\n\nЭто полноценный сейф с тем же мастер-паролем — просто запустите его. Храните копию отдельно: на флешке или в облаке.");
            }
            catch (Exception ex) { Dlg.Error(this, "Не удалось сохранить копию:\n" + ex.Message); }
        }

        void OpenSettings()
        {
            var f = new SettingsWindow(this, session);
            f.ShowDialog();
            SecureClip.Seconds = Data.ClipboardSeconds;
            if (f.Changed) TrySave();
            BuildBottom();
            Fill();
        }

        void RemindExpiring()
        {
            if (Data == null) return;
            var soon = Data.Entries.Where(x => x.IsExpired || x.ExpiresSoon).OrderBy(x => x.ValidTo).ToList();
            if (soon.Count == 0) return;
            Dlg.Warn(this, "Срок действия:\n\n" + string.Join("\n", soon.Select(x => "•  " + x.Title + " — " + x.TimeLeft)) + "\n\nОткройте «Срок истекает», чтобы продлить.");
        }

        public void Lock()
        {
            if (Locked) return;
            SaveDraft();
            Placement.Remember(this);   // окно ПИН после блокировки — на этом же мониторе
            Locked = true;
            SecureClip.ClearNow();
            foreach (var w in Application.Current.Windows.OfType<Window>().Where(x => x != this).ToList()) w.Close();
            Close();
        }
    }
}
