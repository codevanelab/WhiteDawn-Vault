// WhiteDawn Vault — запуск: первый запуск или вход (определяется молча, по данным внутри .exe), проверка целостности, блокировка.
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

[assembly: AssemblyTitle("WhiteDawn Vault")]
[assembly: AssemblyDescription("Сейф для паролей, почты, 2FA, ключей и сертификатов")]
[assembly: AssemblyCompany("WhiteDawn")]
[assembly: AssemblyProduct("WhiteDawn Vault")]
[assembly: AssemblyCopyright("© WhiteDawn")]
[assembly: AssemblyVersion("3.0.0.0")]
[assembly: AssemblyFileVersion("3.0.0.0")]

namespace WhiteDawnSafe
{
    static class Program
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetDefaultDllDirectories(uint flags);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern bool SetDllDirectory(string path);

        [STAThread]
        static int Main(string[] args)
        {
            // защита от подброшенных DLL: системные библиотеки грузятся только из System32, не из папки программы (Загрузки, флешка)
            try { SetDefaultDllDirectories(0x800); SetDllDirectory(""); } catch { }

            string exe = Assembly.GetExecutingAssembly().Location;
            int pid;
            if (args.Length == 2 && args[0] == "--cleanup" && int.TryParse(args[1], out pid)) { SelfStore.CleanupWhenExited(exe, pid); return 0; }
            if (args.Length >= 2 && args[0] == "--selftest") return SelfTest.Run(exe, args);
            if (args.Length == 2 && args[0] == "--selftest-self") return SelfTest.SaveIntoRunningExe(exe, args[1]);
            if (args.Length == 2 && args[0] == "--render") return Preview.Render(exe, args[1]);
            if (args.Length == 2 && args[0] == "--qrtest") return QrTest(args[1]);
            if (args.Length == 3 && args[0] == "--importtest") return ImportTest(args[1], args[2]);
            // перезапуск после блокировки: ждём, пока прошлый процесс (с паролями в памяти) закроется
            if (args.Length >= 2 && args[0] == "--after" && int.TryParse(args[1], out pid))
            {
                try { using (var old = Process.GetProcessById(pid)) old.WaitForExit(15000); } catch { }
                if (args.Length == 4 && args[2] == "--at") Placement.Parse(args[3]);   // окно ПИН/входа — на мониторе, где был сейф
            }

            SelfStore.Init(exe);
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            R.Load(app);
            Lang.Init(app);
            if (SelfStore.IsDamaged)
            {
                // не предлагаем «первый запуск» поверх испорченных данных — так их можно было бы затереть
                Dlg.Error(null, "Данные сейфа внутри этого файла повреждены или изменены.\n\nФайл не тронут. Откройте резервную копию сейфа " +
                                "(другой WhiteDawnSafe.exe). Если копии нет — не удаляйте этот файл: данные ещё можно попытаться спасти.");
                return 2;
            }
            string mutexName = SelfStore.MutexName(exe);
            bool first;
            using (new Mutex(true, mutexName, out first))
            {
                if (!first) { Dlg.Info(null, "Этот сейф уже открыт — посмотрите на панели задач."); return 0; }
                try { Run(); }
                finally { SelfStore.CleanupAfterExit(); }
            }
            return 0;
        }

        /// <summary>Проверка сканера: папка с картинками и manifest.tsv (файл	ожидаемый текст) → qrresults.txt.</summary>
        static int QrTest(string dir)
        {
            var log = new StringBuilder();
            int ok = 0, bad = 0;
            log.AppendLine("таблицы версий: " + (Qr.SelfCheckTables() ? "OK" : "FAIL"));
            foreach (var line in File.ReadAllLines(Path.Combine(dir, "manifest.tsv"), Encoding.UTF8))
            {
                var p = line.Split('\t');
                if (p.Length < 2) continue;
                string got;
                try { got = Imaging.ScanQr(File.ReadAllBytes(Path.Combine(dir, p[0]))); } catch (Exception ex) { got = "EXC " + ex.Message; }
                bool good = got == p[1].Replace("\\n", "\n");
                if (good) ok++; else { bad++; log.AppendLine("FAIL " + p[0] + " → " + (got ?? "не найден")); }
            }
            log.AppendLine("распознано " + ok + " из " + (ok + bad));
            File.WriteAllText(Path.Combine(dir, "qrresults.txt"), log.ToString(), Encoding.UTF8);
            return bad;
        }

        /// <summary>Проверка умного импорта папки: отчёт без интерфейса.</summary>
        static int ImportTest(string dir, string report)
        {
            var sb = new StringBuilder();
            var list = Smart.FromFolder(dir, name => null, null, true);
            foreach (var f in list)
            {
                var e = f.Entry;
                sb.AppendLine(Kinds.Name(e.Kind).PadRight(18) + " | " + e.Title.PadRight(26) + " | " + f.What + " | " + f.Source);
                foreach (var kv in e.F) sb.AppendLine("      " + kv.Key + " = " + kv.Value.Replace("\n", " ⏎ "));
                foreach (var c in e.Custom) sb.AppendLine("      + " + c.Name + " = " + c.Value + (c.Secret ? " (скрыто)" : ""));
                if (e.Files.Count > 0) sb.AppendLine("      файлы: " + string.Join(", ", e.Files.Select(x => x.Name)));
            }
            sb.AppendLine("ВСЕГО: " + list.Count);
            File.WriteAllText(report, sb.ToString(), Encoding.UTF8);
            return 0;
        }

        static void Run()
        {
            Session s = null;
            if (SelfStore.IsFirstRun)
            {
                var f = new FirstRunWindow();
                if (f.ShowDialog() != true) return;
                s = f.Session;
            }
            while (true)
            {
                if (s == null)
                {
                    PinMark mark = null; string pin = null;
                    byte[] payload = SelfStore.ReadPayload(SelfStore.ExePath);
                    if (MarkCodec.HasMark(payload))
                    {
                        var pg = new PinWindow();
                        if (pg.ShowDialog() != true) return;
                        mark = pg.Mark; pin = pg.Pin;   // при «Забыл ПИН» метка не передаётся
                    }
                    var f = new LoginWindow(mark, pin);
                    if (f.ShowDialog() != true) return;
                    s = f.Session;
                    if (!s.IsDuress && !TrustProgram(s)) { s.Close(); return; }
                    if (s.PinLayerMissing)
                        Dlg.Warn(null, "ПИН на этом сейфе был включён, но из файла он пропал — первый слой кто-то вырезал.\n\n" +
                                       "Данные целы (их защищает мастер-пароль), но файл менялся без вас. Проверьте компьютер антивирусом " +
                                       "и задайте ПИН заново: «Настройки» → «Настроить ПИН и метку».");
                }
                var main = new MainWindow(s);
                main.ShowDialog();
                s.Close();
                s = null;
                if (!main.Locked) return;
                // Блокировка = новый процесс. В .NET строки (мастер-пароль, пароли записей) нельзя затереть, и после
                // блокировки они оставались в памяти (проверка 2026-10-19: мастер-пароль — 3 копии). Процесс закрывается
                // целиком, Windows освобождает его память, окно входа показывает свежий процесс.
                if (Relaunch()) return;
            }
        }

        static bool Relaunch()
        {
            try
            {
                Process.Start(new ProcessStartInfo(SelfStore.ExePath, "--after " + Process.GetCurrentProcess().Id + Placement.Arg)
                {
                    UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(SelfStore.ExePath)
                });
                return true;
            }
            catch { return false; }   // не вышло — окно входа в этом же процессе, как раньше
        }

        /// <summary>Отпечаток программы хранится в сейфе под защитой HMAC — без мастер-пароля его не подменить.</summary>
        static bool TrustProgram(Session s)
        {
            if (Crypto.Same(s.TrustedProgramHash, SelfStore.ProgramHash())) return true;
            bool yes = Dlg.Ask(null, "Файл программы изменился с последнего входа.\n\nЕсли вы сами перенесли данные в новую версию WhiteDawn Vault — нажмите «Да, я обновил».\n\n" +
                                     "Если ничего не обновляли — закройте сейф, проверьте компьютер антивирусом и откройте резервную копию.",
                               "Да, я обновил", "Закрыть сейф");
            if (!yes) return false;
            try { s.TrustCurrentProgram(); } catch (Exception ex) { Dlg.Error(null, ex.Message); }
            return true;
        }
    }

    static class SampleImg { }

    /// <summary>Картинки окон без показа на экране: WhiteDawnSafe.exe --render &lt;папка&gt; (для проверки внешнего вида).</summary>
    static class Preview
    {
        static byte[] SampleImage(int i)
        {
            var dv = new DrawingVisual();
            using (var dc = dv.RenderOpen())
            {
                var colors = new[] { Color.FromRgb(70, 110, 160), Color.FromRgb(160, 90, 60), Color.FromRgb(60, 140, 100), Color.FromRgb(120, 80, 150), Color.FromRgb(150, 130, 60) };
                dc.DrawRectangle(new LinearGradientBrush(colors[i], Color.FromRgb(20, 22, 30), 45), null, new Rect(0, 0, 800, 560));
                dc.DrawRoundedRectangle(Brushes.White, null, new Rect(80, 80, 640, 400), 18, 18);
                dc.DrawRectangle(new SolidColorBrush(colors[i]), null, new Rect(120, 130, 160, 200));
                for (int k = 0; k < 6; k++) dc.DrawRectangle(new SolidColorBrush(Color.FromRgb(200, 200, 210)), null, new Rect(320, 140 + k * 40, 340 - k * 30, 14));
            }
            var bmp = new RenderTargetBitmap(800, 560, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(dv);
            var enc = new JpegBitmapEncoder { QualityLevel = 85 };
            enc.Frames.Add(BitmapFrame.Create(bmp));
            var ms = new MemoryStream();
            enc.Save(ms);
            return ms.ToArray();
        }

        public static int Render(string exe, string dir)
        {
            Directory.CreateDirectory(dir);
            try { return RenderAll(exe, dir); }
            catch (Exception ex) { File.WriteAllText(Path.Combine(dir, "errors.txt"), ex.ToString()); return 99; }
        }

        static int RenderAll(string exe, string dir)
        {
            SelfStore.Init(exe);
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            R.Load(app);
            Lang.Init(app);
            var d = new VaultData();
            Func<string, string, string, Entry> mail = (title, svc, addr) =>
            {
                var e = new Entry { Kind = EntryKind.Email, Title = title };
                e["service"] = svc; e["email"] = addr; e["password"] = "Kq7#mZ2vR9xL"; e["url"] = Kinds.MailPresets.First(p => p[0] == svc)[1];
                return e;
            };
            var nova = mail("nova", "Gmail", "nova@gmail.com");
            nova.Favorite = true; nova["totp"] = "JBSWY3DPEHPK3PXP"; nova["phone"] = "+7 700 000 00 00"; nova["recovery"] = "1234-5678\n9876-5432";
            nova.Custom.Add(new CustomField { Name = "Кодовое слово", Value = "рассвет", Secret = true });
            d.Entries.Add(nova);
            d.Entries.Add(mail("kira", "Gmail", "kira@gmail.com"));
            d.Entries.Add(mail("shop", "Gmail", "shop.demo@gmail.com"));
            d.Entries.Add(mail("работа", "Proton Mail", "me@proton.me"));
            d.Entries.Add(mail("личная", "Tuta Mail", "me@tuta.io"));
            var steam = new Entry { Kind = EntryKind.Account, Title = "Steam" }; steam["login"] = "pixel_rover"; steam["password"] = "x"; d.Entries.Add(steam);
            var binance = new Entry { Kind = EntryKind.Account, Title = "Binance" }; binance["email"] = "me@mail.com";
            binance["totp"] = Totp.Build("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "SHA256", 8, 30, "Binance:me@mail.com"); d.Entries.Add(binance);
            var key = new Entry { Kind = EntryKind.KeyCert, Title = "Ключ Android WhiteDawn" };
            key["keytype"] = Kinds.KeyTypes[2]; key["alias"] = "whitedawn"; key["keypass"] = "secret"; key.Temporary = true;
            key.ValidFrom = DateTime.Now.AddYears(-1); key.ValidTo = DateTime.Now.AddDays(12);
            key.Files.Add(new Attachment { Name = "whitedawn-release.jks", Data = new byte[4238] });
            d.Entries.Add(key);
            var note = new Entry { Kind = EntryKind.Note, Title = "Wi-Fi дома" }; note["notes"] = "пароль"; d.Entries.Add(note);
            var media = new Entry { Kind = EntryKind.Media, Title = "Lich doc" };
            media["notes"] = "Папка: Log\\Lich doc";
            for (int i = 0; i < 5; i++) media.Files.Add(new Attachment { Name = "2025112" + i + "_0940" + i + ".jpg", Data = SampleImage(i) });
            media.Files.Add(new Attachment { Name = "договор.pdf", Data = new byte[120000] });
            media.Files.Add(new Attachment { Name = "голосовое.mp3", Data = new byte[300000] });
            d.Entries.Add(media);
            var s = new Session { Data = d, TrustedProgramHash = SelfStore.ProgramHash() };
            var jt = DateTime.Now;
            d.Journal.Add(new Change { When = jt.AddDays(-1).AddHours(-2), Device = Journal.Device, Action = ChangeAction.Added, EntryId = nova.Id, Title = nova.Title });
            d.Journal.Add(new Change { When = jt.AddDays(-1), Device = "Телефон Max", Action = ChangeAction.Changed, EntryId = key.Id, Title = key.Title });
            d.Journal.Add(new Change { When = jt.AddHours(-3), Device = "Телефон Max", Action = ChangeAction.Deleted, EntryId = "x", Title = "Старый Wi-Fi" });
            d.Journal.Add(new Change { When = jt.AddHours(-1), Device = Journal.Device, Action = ChangeAction.Synced, Title = "E:\\…\\WhiteDawnSafe.exe" });
            d.Journal.Add(new Change { When = jt.AddMinutes(-20), Device = Journal.Device, Action = ChangeAction.Changed, EntryId = nova.Id, Title = nova.Title });

            int failed = 0;
            Action<string, Func<Window>> shot = (name, make) =>
            {
                try
                {
                    var w = make();
                    var root = (FrameworkElement)w.Content;
                    w.Content = null;
                    var frame = new System.Windows.Controls.Border { Background = w.Background, Child = root, Width = w.Width, Height = w.Height };
                    frame.Measure(new Size(w.Width, w.Height));
                    frame.Arrange(new Rect(0, 0, w.Width, w.Height));
                    frame.UpdateLayout();
                    var bmp = new RenderTargetBitmap((int)w.Width, (int)w.Height, 96, 96, PixelFormats.Pbgra32);
                    bmp.Render(frame);
                    var enc = new PngBitmapEncoder();
                    enc.Frames.Add(BitmapFrame.Create(bmp));
                    using (var f = File.Create(Path.Combine(dir, name + ".png"))) enc.Save(f);
                }
                catch (Exception ex) { failed++; File.AppendAllText(Path.Combine(dir, "errors.txt"), name + ": " + ex + "\r\n\r\n"); }
            };
            shot("1-login", () => new LoginWindow());
            var demoMark = new PinMark { Phrase = "Белый рассвет над городом", Pattern = 1337, Name = "Рассвет", LoginCount = 126, LastLogin = DateTime.Now.AddHours(-20), LastDevice = "Мой ПК", TrustedHash = SelfStore.ProgramHash() };
            shot("1b-login-mark", () => new LoginWindow(demoMark, "246813"));
            shot("1c-pin", () => new PinWindow());
            shot("1d-pin-setup", () => new PinSetupWindow(null, s));
            demoMark.Attempts.Add(new PinAttempt { When = DateTime.Now.AddHours(-20), Device = "Мой ПК", Kind = PinAttempt.Ok });
            demoMark.Attempts.Add(new PinAttempt { When = DateTime.Now.AddDays(-1), Device = "ПК DESKTOP-X", Kind = PinAttempt.Fail });
            shot("1e-attempts", () => new AttemptsWindow(null, demoMark));
            shot("2-firstrun", () => new FirstRunWindow());
            shot("3-main", () => new MainWindow(s));
            shot("4-editor-mail", () => new EntryEditor(null, d, nova.Clone(), false));
            shot("5-editor-key", () => new EntryEditor(null, d, key.Clone(), false));
            shot("6-settings", () => new SettingsWindow(null, s));
            shot("7-generator", () => new GeneratorWindow(null, true));
            shot("8-renew", () => new RenewWindow(null, key.Clone()));
            shot("10-main-media", () => { var m = new MainWindow(s); m.ShowEntry(media); return m; });
            var sample = Smart.Merge(Smart.FromText("Steam\nлогин: pixel_rover\nпароль: Qwe12345!\n\nnova@gmail.com\nпароль - Kq7#mZ2vR9xL\n2FA: JBSWY3DPEHPK3PXP\n\nuser1@gmail.com:pass111\nuser2@proton.me:pass222\n\nKaspi\n+7 700 123 45 67\nпин: 1234\n\nтокен ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij12", "Log\\pass.txt", "Log"));
            sample.Add(new Found { Entry = media, What = "Медиафайлы: 7 шт · 2.1 МБ", Source = "Log\\Lich doc" });
            Smart.MarkDuplicates(sample, d);
            shot("11-import", () => new ImportWindow(null, d, sample, "Импорт архива: Log.7z"));
            shot("12-health", () => new HealthWindow(null, d));
            shot("13-viewer", () => new ViewerWindow(null, media.Files[1]));
            shot("14-journal", () => new JournalWindow(null, d));
            var old1 = new Entry { Kind = EntryKind.Account, Title = "Старый Wi-Fi" }; old1["login"] = "home-5G";
            var old2 = new Entry { Kind = EntryKind.Email, Title = "work" }; old2["email"] = "work@proton.me"; old2["service"] = "Proton Mail";
            d.Trash.Add(new Trashed { Entry = old1, When = DateTime.Now.AddHours(-3) });
            d.Trash.Add(new Trashed { Entry = old2, When = DateTime.Now.AddDays(-12) });
            shot("15-trash", () => new TrashWindow(null, d));
            shot("16-main-2fa", () => { var m = new MainWindow(s); m.ShowCategory("totp"); return m; });
            shot("17-totp-params", () => new TotpParamsWindow(null, Totp.Parse(binance["totp"]), "Binance"));
            shot("18-aegis", () =>
            {
                string db = "{\"version\":1,\"header\":{\"slots\":null,\"params\":null},\"db\":{\"version\":2,\"entries\":[" +
                    "{\"type\":\"totp\",\"name\":\"me@gmail.com\",\"issuer\":\"Binance\",\"info\":{\"secret\":\"JBSWY3DPEHPK3PXQ\",\"algo\":\"SHA1\",\"digits\":6,\"period\":30}}," +
                    "{\"type\":\"totp\",\"name\":\"rover\",\"issuer\":\"GitHub\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLU\",\"algo\":\"SHA1\",\"digits\":6,\"period\":30}}," +
                    "{\"type\":\"steam\",\"name\":\"s\",\"issuer\":\"Steam\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLV\",\"algo\":\"SHA1\",\"digits\":5,\"period\":30}}]}}";
                return new AegisWindow(null, Aegis.Plan(d, Aegis.Read(Encoding.UTF8.GetBytes(db), null)));
            });
            ScreenGuard.On = true;
            shot("9-main-protected", () => new MainWindow(s));
            return failed;
        }
    }

    /// <summary>Проверки без окон: WhiteDawnSafe.exe --selftest &lt;пустая папка&gt; [старый vault.wds] [его пароль] → selftest.txt</summary>
    static class SelfTest
    {
        public static int Run(string exe, string[] args)
        {
            string dir = args[1];
            var log = new StringBuilder();
            int failed = 0;
            Action<string, bool> check = (name, ok) => { log.AppendLine((ok ? "OK    " : "FAIL  ") + name); if (!ok) failed++; };
            try
            {
                Directory.CreateDirectory(dir);
                // чистая копия программы для опытов — сам запущенный файл не трогаем
                SelfStore.Init(exe);
                string copy = Path.Combine(dir, "safe.exe");
                File.WriteAllBytes(copy, SelfStore.ReadProgram(exe));
                SelfStore.Init(copy);
                check("чистая копия — первый запуск", SelfStore.IsFirstRun);

                var t0 = DateTime.Now;
                var s = Session.Create("correct horse battery");
                log.AppendLine("      создание сейфа (PBKDF2 600 000): " + (int)(DateTime.Now - t0).TotalMilliseconds + " мс");
                check("после создания — не первый запуск", !SelfStore.IsFirstRun);
                check("программная часть не изменилась", Crypto.Same(SelfStore.ProgramHash(), SHA(File.ReadAllBytes(exe), SelfStore.ReadProgram(exe).Length)));

                var e = new Entry { Kind = EntryKind.Email, Title = "Gmail" };
                e["url"] = "https://mail.google.com"; e["email"] = "me@gmail.com"; e["password"] = "Пароль-с-кириллицей-123!";
                e["totp"] = "JBSWY3DPEHPK3PXP";
                e.Temporary = true; e.ValidFrom = DateTime.Now.AddDays(-1); e.ValidTo = DateTime.Now.AddDays(10);
                e.Custom.Add(new CustomField { Name = "Кодовое слово", Value = "рассвет", Secret = true });
                e.Files.Add(new Attachment { Name = "release.jks", Data = Crypto.Random(4000) });
                e.History.Add("продлён");
                s.Data.Entries.Add(e);
                s.Save();
                s.Save();
                check("старые копии программы (*.old) оставлены для удаления", Directory.GetFiles(dir, "safe.exe.*.old").Length == 3);

                string raw = Encoding.UTF8.GetString(SelfStore.ReadPayload(copy));   // только данные сейфа: в коде программы есть слово «Gmail»
                check("в файле нет открытого текста", !raw.Contains("me@gmail.com") && !raw.Contains("Gmail") && !raw.Contains("рассвет"));

                var back = Session.Open("correct horse battery");
                var b = back.Data.Entries[0];
                check("верный пароль открывает сейф", back.Data.Entries.Count == 1);
                check("поля совпадают", b.Title == "Gmail" && b["email"] == e["email"] && b["password"] == e["password"] && b["totp"] == e["totp"]);
                check("свои поля, история, вложение", b.Custom[0].Value == "рассвет" && b.Custom[0].Secret && b.History.Count == 1 &&
                                                      Crypto.Same(b.Files[0].Data, e.Files[0].Data));
                check("срок: временный, истекает скоро", b.Temporary && b.ExpiresSoon && !b.IsExpired && b.ValidTo == e.ValidTo);
                back.Close();

                bool wrong = false;
                try { Session.Open("wrong password"); } catch (WrongPasswordException) { wrong = true; }
                check("неверный пароль отклонён", wrong);

                byte[] file = File.ReadAllBytes(copy);
                long payloadLen; long prog = SelfStore.Split(copy, out payloadLen);
                string bad = Path.Combine(dir, "bad.exe");
                file[prog + payloadLen - 40] ^= 1;
                File.WriteAllBytes(bad, file);
                bool corrupt = false;
                VaultKeys k; byte[] h;
                try { VaultCodec.Decode(SelfStore.ReadPayload(bad), "correct horse battery", out k, out h); } catch (CorruptVaultException) { corrupt = true; }
                check("подмена одного бита данных обнаружена", corrupt);

                file = File.ReadAllBytes(copy);
                file[prog + 6 + 1 + 4 + 32 + 32 + 5] ^= 1;
                File.WriteAllBytes(bad, file);
                corrupt = false;
                try { VaultCodec.Decode(SelfStore.ReadPayload(bad), "correct horse battery", out k, out h); } catch (CorruptVaultException) { corrupt = true; }
                check("подмена отпечатка программы обнаружена", corrupt);

                file = File.ReadAllBytes(copy);
                file[3000] ^= 1;   // байт внутри кода программы
                File.WriteAllBytes(bad, file);
                SelfStore.Init(bad);
                check("изменение программы видно до ввода пароля",
                      !Crypto.Same(VaultCodec.PeekProgramHash(SelfStore.ReadPayload(bad)), SelfStore.ProgramHash()));
                SelfStore.Init(copy);

                string backup = Path.Combine(dir, "backup.exe");
                s.SaveCopy(backup);
                check("резервная копия открывается", Session.ReadForeign(backup, "correct horse battery").Entries.Count == 1);

                s.ChangePassword("new master password 42");
                Session.Open("new master password 42").Close();
                bool oldRejected = false;
                try { Session.Open("correct horse battery"); } catch (WrongPasswordException) { oldRejected = true; }
                check("смена пароля: новый работает, старый нет", oldRejected);

                // первый слой: ПИН, метка, счётчик, журнал, подставной ПИН
                const string pin = "246813", mp0 = "new master password 42", secret = "белый рассвет";
                s.SetPin(pin, "Белый рассвет над городом", 7, "Рассвет", secret);
                byte[] pay = SelfStore.ReadPayload(copy);
                check("метка: блок метки записан в payload", MarkCodec.HasMark(pay));
                check("восстановление: секретное слово возвращает ПИН", RecCodec.TryOpen(pay, secret) == pin);
                check("восстановление: неверное слово не возвращает ПИН", RecCodec.TryOpen(pay, "не то слово") == null);
                check("метка: данные по-прежнему целы и видны отпечаток/версия", VaultCodec.LooksValid(pay) && VaultCodec.PeekProgramHash(pay) != null);
                string rawPin = Encoding.UTF8.GetString(SelfStore.ReadPayload(copy));
                check("метка: фразы нет открытым текстом", !rawPin.Contains("Белый рассвет") && !rawPin.Contains("Рассвет"));
                var mk = MarkCodec.TryOpen(pay, pin);
                check("метка: верный ПИН открывает метку", mk != null && mk.Phrase == "Белый рассвет над городом" && mk.Pattern == 7 && mk.Name == "Рассвет" && !mk.Duress);
                check("метка: неверный ПИН не открывает", MarkCodec.TryOpen(pay, "000000") == null);
                check("метка: с ПИНом данные открываются мастер-паролем", Session.Open(mp0, mk, pin).Data.Entries.Count >= 1);

                // счётчик входов и журнал попыток
                var sp = Session.Open(mp0, MarkCodec.TryOpen(pay, pin), pin);

                // .wdsync несёт ПИН-слой ПК: телефон без своего ПИНа берёт его и спрашивает тот же ПИН
                string pws = Path.Combine(dir, "pin.wdsync");
                sp.SyncWith(pws, null);
                byte[] pwsb = File.ReadAllBytes(pws);
                check(".wdsync: рядом с данными ПИН-слой ПК (метка и секретное слово)",
                      MarkCodec.TryOpen(pwsb, pin) != null && RecCodec.TryOpen(pwsb, secret) == pin && Session.ReadForeign(pws, mp0).Entries.Count == sp.Data.Entries.Count);
                File.WriteAllBytes(pws, pwsb.Take(VaultCodec.BlockLen(pwsb)).ToArray());   // старый файл без слоя
                var prr = sp.SyncWith(pws, null);
                check(".wdsync: в старый файл без ПИН-слоя слой дописан, хотя записи одинаковые", prr.NothingToDo && MarkCodec.TryOpen(File.ReadAllBytes(pws), pin) != null);
                long pwt = new FileInfo(pws).LastWriteTimeUtc.Ticks;
                sp.SyncWith(pws, null);
                check(".wdsync: слой на месте и записи те же — файл не переписан", new FileInfo(pws).LastWriteTimeUtc.Ticks == pwt);
                sp.RecordLogin(PinAttempt.Ok);
                sp.Close();
                var mk2 = MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin);
                check("метка: счётчик входов вырос, запись в журнале есть", mk2.LoginCount == 1 && mk2.Attempts.Count >= 1 && mk2.Attempts[mk2.Attempts.Count - 1].Kind == PinAttempt.Ok);

                // ПИН под принуждением → подставной сейф, реальные данные не тронуты
                var fakeVault = new VaultData();
                fakeVault.Entries.Add(new Entry { Kind = EntryKind.Account, Title = "Почта", F = { { "login", "ivan" }, { "password", "1111" } } });
                var sp2 = Session.Open(mp0, MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin), pin);
                sp2.SetDuressPin("999000", fakeVault);
                sp2.Close();
                byte[] pay2 = SelfStore.ReadPayload(copy);
                var dmk = MarkCodec.TryOpen(pay2, "999000");
                check("принуждение: подставной ПИН открывает свой блок", dmk != null && dmk.Duress && dmk.FakeData != null);
                check("принуждение: обычный ПИН по-прежнему работает", MarkCodec.TryOpen(pay2, pin) != null);
                var dur = Session.OpenDuress(dmk, "999000");
                check("принуждение: виден подставной сейф", dur.IsDuress && dur.Data.Entries.Count == 1 && dur.Data.Entries[0].Title == "Почта");
                dur.Data.Entries.Add(new Entry { Kind = EntryKind.Note, Title = "Заметка 2" });
                dur.Save();
                dur.Close();
                var real = Session.Open(mp0, MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin), pin);
                check("принуждение: реальные данные не изменились", real.Data.Entries.All(x => x.Title != "Заметка 2"));
                real.Close();
                var dur2 = Session.OpenDuress(MarkCodec.TryOpen(SelfStore.ReadPayload(copy), "999000"), "999000");
                check("принуждение: правка подставного сейфа сохранилась отдельно", dur2.Data.Entries.Any(x => x.Title == "Заметка 2"));
                dur2.Close();

                // подставной сейф: смена пароля, копия и синхронизация не падают и не выдают его
                var dur3 = Session.OpenDuress(MarkCodec.TryOpen(SelfStore.ReadPayload(copy), "999000"), "999000");
                string dcopy = Path.Combine(dir, "duress-copy.exe");
                bool dok = true;
                try { dur3.ChangePassword("whatever new pass 99"); dur3.SaveCopy(dcopy); } catch { dok = false; }
                check("принуждение: смена пароля и резервная копия не падают", dok && File.Exists(dcopy));
                check("принуждение: копия — тот же файл с ПИНом, настоящие данные не тронуты",
                      MarkCodec.HasMark(SelfStore.ReadPayload(dcopy)) && Session.ReadForeign(dcopy, mp0).Entries.All(x => x.Title != "Заметка 2"));
                string dsyncFile = Path.Combine(dir, "duress.wdsync");
                bool dsync = false;
                try { dur3.SyncWith(dsyncFile, null); } catch (IOException ex) { dsync = !ex.Message.Contains("подстав"); }
                check("принуждение: синхронизация отказывает без слова «подставной», файл не создан", dsync && !File.Exists(dsyncFile));
                check("принуждение: проверка целостности не пугает", Crypto.Same(dur3.TrustedProgramHash, SelfStore.ProgramHash()));
                dur3.Close();

                // резервная копия обычного сейфа — вместе с ПИНом (иначе копия открывалась бы в обход первого слоя)
                var spb = Session.Open(mp0, MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin), pin);
                string bcopy = Path.Combine(dir, "pin-backup.exe");
                spb.SaveCopy(bcopy);
                check("резервная копия: ПИН, метка и восстановление в ней есть",
                      MarkCodec.TryOpen(SelfStore.ReadPayload(bcopy), pin) != null && RecCodec.TryOpen(SelfStore.ReadPayload(bcopy), secret) == pin);
                check("отметка ПИНа: слой на месте — тревоги нет", !spb.PinLayerMissing);
                spb.Close();

                // кто-то вырезал первый слой из файла — после входа мастер-паролем это видно
                byte[] fullPay = SelfStore.ReadPayload(copy);
                SelfStore.Save(VaultCodec.Sub(fullPay, 0, VaultCodec.BlockLen(fullPay)));
                var cutSes = Session.Open(mp0);
                check("вырезанный ПИН-слой замечен после входа", cutSes.PinLayerMissing);
                cutSes.Close();
                SelfStore.Save(fullPay);   // вернуть как было

                // журнал подставного сейфа выглядит обычным — без «под принуждением»
                var dur4 = Session.OpenDuress(MarkCodec.TryOpen(SelfStore.ReadPayload(copy), "999000"), "999000");
                dur4.RecordLogin(PinAttempt.Duress);
                dur4.Close();
                var dm4 = MarkCodec.TryOpen(SelfStore.ReadPayload(copy), "999000");
                check("принуждение: в журнале подставного сейфа нет «под принуждением»", dm4.Attempts.Count > 0 && dm4.Attempts.All(a => a.Kind != PinAttempt.Duress));

                // новый ПИН не может совпасть с подставным; смена метки снимает подставной ПИН (иначе он показал бы старую метку)
                var sp5 = Session.Open(mp0, MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin), pin);
                check("ПИН: совпадение с подставным замечено", sp5.ClashesWithDuress("999000") && !sp5.ClashesWithDuress("135792"));
                bool keepDuress = !sp5.SetPin(pin, sp5.Mark.Phrase, sp5.Mark.Pattern, sp5.Mark.Name, secret);
                check("ПИН: метка та же — подставной ПИН остаётся", keepDuress && sp5.HasDuressPin);
                bool dropDuress = sp5.SetPin(pin, "Другая фраза", sp5.Mark.Pattern, sp5.Mark.Name, secret);
                check("ПИН: метка изменилась — подставной ПИН снят", dropDuress && !sp5.HasDuressPin && MarkCodec.TryOpen(SelfStore.ReadPayload(copy), "999000") == null);
                sp5.Close();

                // перенос записей в новый файл (первый запуск): ПИН не переносится, отметок «ПИН был включён» нет — ложной тревоги нет
                var fromData = Session.ReadForeign(copy, mp0);
                bool hadFlag = fromData.Settings.Keys.Any(key => key.StartsWith("pin:"));
                string trf2 = Path.Combine(dir, "transfer.exe");
                File.WriteAllBytes(trf2, SelfStore.ReadProgram(exe));
                SelfStore.Init(trf2);
                Session.CreateFrom(fromData, "transfer master pass 77").Close();
                var trs = Session.Open("transfer master pass 77");
                check("перенос: записи на месте, отметки ПИНа не переехали, ложной тревоги нет",
                      hadFlag && trs.Data.Entries.Count == fromData.Entries.Count && !trs.Data.Settings.Keys.Any(key => key.StartsWith("pin:")) &&
                      !trs.PinLayerMissing && !MarkCodec.HasMark(SelfStore.ReadPayload(trf2)));
                trs.Close();
                SelfStore.Init(copy);

                // убрать ПИН — блоки метки исчезают, данные целы
                var sp3 = Session.Open(mp0, MarkCodec.TryOpen(SelfStore.ReadPayload(copy), pin), pin);
                sp3.RemovePin();
                check("метка: после снятия ПИНа блоков метки нет, данные целы", !MarkCodec.HasMark(SelfStore.ReadPayload(copy)) && sp3.Data.Entries.Count >= 1);
                sp3.Close();

                s.Close();

                SelfStore.Init(copy);
                check("при запуске старые копии удаляются", Directory.GetFiles(dir, "safe.exe.*.old").Length == 0);

                // запись внутрь запущенного .exe — как в настоящей работе
                string live = Path.Combine(dir, "live.exe");
                File.WriteAllBytes(live, SelfStore.ReadProgram(exe));
                var p = Process.Start(new ProcessStartInfo(live, "--selftest-self \"" + dir + "\"") { UseShellExecute = false });
                p.WaitForExit(60000);
                check("запущенный .exe сохранил сейф внутрь себя", p.ExitCode == 0 && Session.ReadForeign(live, "live password 1").Entries.Count == 1);

                // аудит: служебный режим не должен трогать заполненный сейф
                p = Process.Start(new ProcessStartInfo(live, "--selftest-self \"" + dir + "\"") { UseShellExecute = false });
                p.WaitForExit(60000);
                check("аудит: служебный режим отказывается на заполненном сейфе", p.ExitCode == 3 &&
                      Session.ReadForeign(live, "live password 1").Entries[0].Title == "Проверка");

                // аудит: фоновая уборка старых копий без cmd
                string fake = live + ".123.old";
                File.WriteAllText(fake, "x");
                p = Process.Start(new ProcessStartInfo(live, "--cleanup 999999") { UseShellExecute = false });
                p.WaitForExit(30000);
                check("аудит: старые копии удаляются фоновым процессом без cmd", !File.Exists(fake));

                // аудит: испорченный хвост не превращается в «первый запуск»
                long pl; bool dmg;
                long clean = SelfStore.Split(exe, out pl, out dmg);
                byte[] program = SelfStore.ReadProgram(exe);
                check("аудит: граница программы берётся из заголовков .exe", program.Length == clean && !dmg && pl == 0 && clean == new FileInfo(exe).Length);
                byte[] full = File.ReadAllBytes(live);
                string cut = Path.Combine(dir, "cut.exe");
                File.WriteAllBytes(cut, full.Take(full.Length - 10).ToArray());
                SelfStore.Init(cut);
                check("аудит: обрезанный сейф распознан как повреждённый", SelfStore.IsDamaged && SelfStore.IsFirstRun);
                byte[] junk = full.Concat(new byte[] { 1, 2, 3 }).ToArray();
                File.WriteAllBytes(cut, junk);
                check("аудит: мусор после сейфа распознан как повреждение", SelfStore.IsDamaged);
                SelfStore.Init(copy);
                check("аудит: целый сейф не считается повреждённым", !SelfStore.IsDamaged);

                // аудит: настройки сохраняются, данные отпускаются при блокировке
                var st = Session.Open("new master password 42");
                st.Data.ScreenProtect = true;
                st.Save();
                st.Close();
                check("аудит: при блокировке данные отпущены из памяти", st.Data == null);
                var st2 = Session.Open("new master password 42");
                check("аудит: настройка защиты экрана сохраняется", st2.Data.ScreenProtect);
                st2.Close();

                // коды 2FA: эталон RFC 6238 (SHA1, T=59 → 94287082)
                var tp = Totp.Parse("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8");
                check("2FA: код по RFC 6238", tp != null && Totp.Code(tp, new DateTime(1970, 1, 1, 0, 0, 59, DateTimeKind.Utc)) == "94287082");
                check("2FA: неверный ключ отклоняется", Totp.Parse("не-ключ!") == null);
                // все эталоны RFC 6238 (приложение B): SHA1, SHA256, SHA512, 8 цифр, шаг 30 с
                string[] rfcKeys = { "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
                                     "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA" };
                long[] rfcTimes = { 59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000 };
                string[,] rfcCodes =
                {
                    { "94287082", "07081804", "14050471", "89005924", "69279037", "65353130" },
                    { "46119246", "68084774", "67062674", "91819424", "90698825", "77737706" },
                    { "90693936", "25091201", "99943326", "93441116", "38618901", "47863826" },
                };
                bool rfcOk = true;
                for (int a = 0; a < 3; a++)
                {
                    var rp = Totp.Parse("otpauth://totp/RFC?secret=" + rfcKeys[a] + "&algorithm=" + Totp.Algorithms[a] + "&digits=8&period=30");
                    for (int t = 0; t < rfcTimes.Length; t++)
                        if (rp == null || Totp.Code(rp, new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(rfcTimes[t])) != rfcCodes[a, t]) rfcOk = false;
                }
                check("2FA: все 18 эталонов RFC 6238 (SHA1/SHA256/SHA512)", rfcOk);
                var b6 = Totp.Parse("JBSWY3DPEHPK3PXP");
                check("2FA: ключ без ссылки — SHA1, 6 цифр, 30 с", b6 != null && b6.Algorithm == "SHA1" && b6.Digits == 6 && b6.Period == 30 && b6.Secret == "JBSWY3DPEHPK3PXP");
                check("2FA: HOTP и неизвестный алгоритм отклоняются", Totp.Parse("otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1") == null &&
                      Totp.Parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=MD5") == null && Totp.Parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=4") == null);
                string built = Totp.Build("jbsw y3dp ehpk 3pxp", "SHA256", 8, 60, "Binance:me@mail.com");
                var bp = Totp.Parse(built);
                check("2FA: ручные параметры → ссылка otpauth и обратно", built == "otpauth://totp/Binance:me%40mail.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60" && bp != null && bp.Algorithm == "SHA256" && bp.Digits == 8 && bp.Period == 60 &&
                      bp.Secret == "JBSWY3DPEHPK3PXP" && bp.Label == "Binance:me@mail.com" && Totp.Build("JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "x") == "JBSWY3DPEHPK3PXP" &&
                      Totp.Build("не ключ", "SHA1", 6, 30, "x") == null);

                // сертификат: самоподписанный, в .pfx с паролем
                using (var rsa = RSA.Create(2048))
                {
                    var req = new CertificateRequest("CN=Test WhiteDawn", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    var nb = DateTimeOffset.Now.AddDays(-1); var na = DateTimeOffset.Now.AddDays(90);
                    using (var cert = req.CreateSelfSigned(nb, na))
                    {
                        byte[] pfx = cert.Export(X509ContentType.Pfx, "pfx-pass");
                        var ce = new Entry { Kind = EntryKind.KeyCert };
                        CertImport.Fill(ce, CertImport.Load(pfx, "pfx-pass"));
                        check("сертификат .pfx: владелец и срок прочитаны", ce["subject"] == "Test WhiteDawn" && ce.Temporary &&
                              Math.Abs((ce.ValidTo.Value - na.LocalDateTime).TotalSeconds) < 2);
                        var pem = new Entry { Kind = EntryKind.KeyCert };
                        CertImport.Fill(pem, CertImport.Load(Encoding.ASCII.GetBytes(ce["publickey"]), null));
                        check("сертификат PEM прочитан", pem["fingerprint"] == ce["fingerprint"]);
                    }
                }

                // слабые мастер-пароли не принимаются (длина не спасает от повторов и последовательностей)
                check("пароль: слабые отвергаются", new[] { "123456789012", "qwertyuiop12", "aaaaaaaaaaaa", "password2024!", "Пароль12345678", "abcdefgh1234", "йцукенгшщзхъ" }
                      .All(x => Crypto.MasterProblem(x) != null));
                check("пароль: надёжные принимаются", new[] { "облако ручка трамвай синий", "correct horse battery staple", "Zq7#mK2vR9xL!b", "Uniq-Master-7781-kz" }
                      .All(x => Crypto.MasterProblem(x) == null));

                // сервис почты узнаётся по адресу, даже если поле «Сервис» пустое
                Func<string, string> svcOf = addr => { var me = new Entry { Kind = EntryKind.Email }; me["email"] = addr; return Mail.ServiceOf(me); };
                check("почта: сервис по адресу (gmail, tutamail, proton, неизвестный)",
                      svcOf("river.stone82@gmail.com") == "Gmail" && svcOf("blue.kettle@tutamail.com") == "Tuta Mail" &&
                      svcOf("Me@Proton.Me") == "Proton Mail" && svcOf("x@example.org") == "");

                // 2FA из файла: ссылка otpauth (в том числе в JSON), ключ после «secret», группами по 4, без ключа — null
                check("2FA: ключ из текстового файла",
                      Totp.FindInText("Secret key: jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp\r\nи ещё текст") == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" &&
                      Totp.FindInText("{\"uri\":\"otpauth:\\/\\/totp\\/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site\"}") == "otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site" &&
                      Totp.FindInText("ключ: JBSWY3DPEHPK3PXP") == "JBSWY3DPEHPK3PXP" &&
                      Totp.FindInText("login: rover\npassword: Qwerty12345 hello world") == null);
                check("2FA: резервные коды из файла",
                      Totp.FindBackupCodes("BACKUP VERIFICATION CODES\r\n1. 1234 5678\r\n2. 2345 6789\r\n3. 3456 7890\r\n4. 4567 8901\r\nrover@gmail.com\r\n") == "1234 5678\n2345 6789\n3456 7890\n4567 8901" &&
                      Totp.FindBackupCodes("a1b2c-3d4e5\nf6a7b-8c9d0\n11aa2-bb33c\n44dd5-ee66f\n") != null &&
                      Totp.FindBackupCodes("hello\nworld\npassword\n12\n") == null &&
                      // как прочитал OCR скриншот Google: две колонки вперемешку, «з.» вместо «3.»
                      Totp.FindBackupCodes("Резервные коды Google\n1. 4821 9930\nз. 3390 1847\n5. 7713 0485\nсохраните их\n2. 1175 6602\n4. 8456 2219\n") ==
                          "4821 9930\n1175 6602\n3390 1847\n8456 2219\n7713 0485" &&
                      Totp.FindBackupCodes("1. 4821 9930   2. 1175 6602\n3. 3390 1847   4. 8456 2219\n") == "4821 9930\n1175 6602\n3390 1847\n8456 2219");

                // OCR Windows: картинка с кодами в две колонки (как страница Google) → те же 10 кодов по порядку
                {
                    string[] ocrCodes = { "4821 9930", "1175 6602", "3390 1847", "8456 2219", "7713 0485", "6024 7731", "2958 6640", "5187 3392", "9046 1158", "3672 8814" };
                    var dv = new System.Windows.Media.DrawingVisual();
                    using (var dc = dv.RenderOpen())
                    {
                        dc.DrawRectangle(System.Windows.Media.Brushes.White, null, new System.Windows.Rect(0, 0, 700, 330));
                        var face = new System.Windows.Media.Typeface("Segoe UI");
                        Action<string, double, double> txt = (t, x, y) => dc.DrawText(new System.Windows.Media.FormattedText(t, System.Globalization.CultureInfo.InvariantCulture,
                            System.Windows.FlowDirection.LeftToRight, face, 20, System.Windows.Media.Brushes.Black, 1.0), new System.Windows.Point(x, y));
                        txt("Резервные коды — сохраните их", 20, 10);
                        for (int i = 0; i < ocrCodes.Length; i++) txt((i + 1) + ". " + ocrCodes[i], 20 + (i % 2) * 340, 60 + (i / 2) * 50);
                    }
                    var rtb = new System.Windows.Media.Imaging.RenderTargetBitmap(700, 330, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
                    rtb.Render(dv);
                    string ocrText = Ocr.Read(Ocr.Prepare(rtb));
                    check("2FA: резервные коды со скриншота (OCR Windows)" + (ocrText == null ? " — OCR недоступен" : ""),
                          ocrText != null && Totp.FindBackupCodes(ocrText) == string.Join("\n", ocrCodes));
                }

                // перенос из Aegis: эталоны scrypt (RFC 7914) и AES-256-GCM (NIST, тесты 13–14), открытый и зашифрованный экспорт
                {
                    Func<byte[], string> hx = bytes => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
                    check("Aegis: scrypt по эталону RFC 7914",
                          hx(Scrypt.Derive(Encoding.ASCII.GetBytes("password"), Encoding.ASCII.GetBytes("NaCl"), 1024, 8, 16, 64)) ==
                          "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
                    byte[] gt;
                    byte[] gc = Gcm.Seal(new byte[32], new byte[12], new byte[16], out gt);
                    byte[] gt0; Gcm.Seal(new byte[32], new byte[12], new byte[0], out gt0);
                    check("Aegis: AES-256-GCM по эталону NIST",
                          hx(gt0) == "530f8afbc74536b9a963b4f1c4cb738b" && hx(gc) == "cea7403d4d606b6e074ec5d3baf39d18" && hx(gt) == "d0d1c8a799996bf0265b98b5d48ab919" &&
                          Gcm.Open(new byte[32], new byte[12], gc, gt) != null && Gcm.Open(new byte[32], new byte[12], gc, new byte[16]) == null);

                    string dbJson = "{\"version\":2,\"entries\":[" +
                        "{\"type\":\"totp\",\"name\":\"orbit.fox@proton.me\",\"issuer\":\"nimbushost\",\"note\":\"\",\"info\":{\"secret\":\"JBSWY3DPEHPK3PXP\",\"algo\":\"SHA1\",\"digits\":6,\"period\":30}}," +
                        "{\"type\":\"totp\",\"name\":\"me\",\"issuer\":\"GitHub\",\"note\":\"рабочий\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLU\",\"algo\":\"SHA256\",\"digits\":8,\"period\":30}}," +
                        "{\"type\":\"steam\",\"name\":\"s\",\"issuer\":\"Steam\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLV\",\"algo\":\"SHA1\",\"digits\":5,\"period\":30}}]}";
                    var av = new VaultData();
                    var host = new Entry { Kind = EntryKind.Account, Title = "Сервер nimbushost" }; host["login"] = "orbit.fox@proton.me"; host["url"] = "https://nimbushost.com/";
                    av.Entries.Add(host);
                    byte[] plainExport = Encoding.UTF8.GetBytes("{\"version\":1,\"header\":{\"slots\":null,\"params\":null},\"db\":" + dbJson + "}");
                    var ai = Aegis.Read(plainExport, null);
                    var ap = Aegis.Plan(av, ai);
                    check("Aegis: открытый экспорт — 3 записи, Steam пропущен, nimbushost — в свою запись, GitHub — новая (SHA256, 8 цифр)",
                          Aegis.Looks(plainExport) && !Aegis.Encrypted(plainExport) && ai.Count == 3 && ap[0].Target == host && !ap[0].IsNew &&
                          ap[1].IsNew && ap[1].Target.Title == "GitHub" && ap[1].Target["login"] == "me" && Totp.Parse(ap[1].Item.Value).Digits == 8 &&
                          ap[2].Skip != null && Aegis.Apply(av, ap) == 2 && host["totp"] == "JBSWY3DPEHPK3PXP" && av.Entries.Count == 2 &&
                          Aegis.Plan(av, ai).All(x => x.Skip != null));

                    // зашифрованный: ключ базы под scrypt(пароль) в слоте-пароле, база — AES-GCM
                    var rnd = RandomNumberGenerator.Create();
                    byte[] master = new byte[32], salt = new byte[32], kn = new byte[12], dn = new byte[12];
                    rnd.GetBytes(master); rnd.GetBytes(salt); rnd.GetBytes(kn); rnd.GetBytes(dn);
                    byte[] slotKey = Scrypt.Derive(Encoding.UTF8.GetBytes("пароль aegis"), salt, 1024, 8, 1, 32);
                    byte[] ktag, dtag;
                    byte[] kct = Gcm.Seal(slotKey, kn, master, out ktag);
                    byte[] dct = Gcm.Seal(master, dn, Encoding.UTF8.GetBytes(dbJson), out dtag);
                    byte[] encExport = Encoding.UTF8.GetBytes("{\"version\":1,\"header\":{\"slots\":[" +
                        "{\"type\":2,\"uuid\":\"b\",\"key\":\"00\",\"key_params\":{\"nonce\":\"00\",\"tag\":\"00\"}}," +
                        "{\"type\":1,\"uuid\":\"a\",\"key\":\"" + hx(kct) + "\",\"key_params\":{\"nonce\":\"" + hx(kn) + "\",\"tag\":\"" + hx(ktag) + "\"},\"n\":1024,\"r\":8,\"p\":1,\"salt\":\"" + hx(salt) + "\",\"repaired\":true}]," +
                        "\"params\":{\"nonce\":\"" + hx(dn) + "\",\"tag\":\"" + hx(dtag) + "\"}},\"db\":\"" + Convert.ToBase64String(dct) + "\"}");
                    bool wrongPwd = false;
                    try { Aegis.Read(encExport, "не тот"); } catch (AegisException ex) { wrongPwd = ex.Message.Contains("Неверный"); }
                    var ae = Aegis.Read(encExport, "пароль aegis");
                    check("Aegis: зашифрованный экспорт открывается паролем Aegis, неверный пароль — отказ",
                          Aegis.Encrypted(encExport) && wrongPwd && ae.Count == 3 && ae[1].Note == "рабочий" && ae[0].Value == "JBSWY3DPEHPK3PXP");
                }

                string g = Crypto.Generate(24, true, true, true, true, true);
                check("генератор: длина и нет похожих символов", g.Length == 24 && g.IndexOfAny("Il1O0".ToCharArray()) < 0);

                // синхронизация: журнал, метки удаления, объединение в обе стороны
                SelfStore.Init(copy);
                const string mp = "new master password 42";
                var sa = Session.Open(mp);
                var e1 = new Entry { Kind = EntryKind.Account, Title = "Steam" }; e1["password"] = "one-old";
                var e2 = new Entry { Kind = EntryKind.Note, Title = "Заметка" };
                sa.Data.Entries.Add(e1); sa.Data.Entries.Add(e2);
                sa.Save();
                check("журнал: добавления записаны с именем устройства", sa.Data.Journal.Count(c => c.Action == ChangeAction.Added && c.Device == Journal.Device) >= 2);
                string flash = Path.Combine(dir, "flash.exe");
                sa.SaveCopy(flash);
                check("копия на флешке открывается без пароля (тот же ключ)", VaultCodec.SameKeys(SelfStore.ReadPayload(flash), sa.Keys));
                // «другое устройство» правит флешку: пароль e1, новая запись, удаление e2
                VaultKeys fk; byte[] fh;
                var fd = VaultCodec.Decode(SelfStore.ReadPayload(flash), mp, out fk, out fh);
                var f1 = fd.Entries.First(x => x.Id == e1.Id); f1["password"] = "two-from-flash"; f1.Modified = DateTime.Now.AddMinutes(1);
                var f3 = new Entry { Kind = EntryKind.Account, Title = "С флешки" }; fd.Entries.Add(f3);
                fd.Entries.RemoveAll(x => x.Id == e2.Id); fd.Deleted[e2.Id] = DateTime.Now.AddMinutes(1);
                fd.Journal.Add(new Change { When = DateTime.Now, Device = "Телефон", Action = ChangeAction.Added, EntryId = f3.Id, Title = f3.Title });
                SelfStore.WriteInto(flash, VaultCodec.Encode(fd, fk, fh));
                fk.Wipe();
                var e4 = new Entry { Kind = EntryKind.Account, Title = "Только на ПК" };
                sa.Data.Entries.Add(e4); sa.Save();
                var rep = sa.SyncWith(flash, null);
                var m1 = sa.Data.Entries.FirstOrDefault(x => x.Id == e1.Id);
                check("синхронизация: сюда пришли новая запись, правка и удаление",
                      rep.AddedHere == 1 && rep.ChangedHere == 1 && rep.DeletedHere == 1 && sa.Data.Entries.Any(x => x.Id == f3.Id) &&
                      !sa.Data.Entries.Any(x => x.Id == e2.Id) && m1 != null && m1["password"] == "two-from-flash");
                check("синхронизация: проигравший пароль сохранён в старых паролях", m1 != null && m1["oldpasswords"].Contains("one-old"));
                var fd2 = Session.ReadForeign(flash, mp);
                check("синхронизация: туда ушла запись с ПК, журналы объединены",
                      fd2.Entries.Any(x => x.Id == e4.Id) && fd2.Entries.Count == sa.Data.Entries.Count &&
                      fd2.Journal.Any(c => c.Device == "Телефон") && sa.Data.Journal.Any(c => c.Device == "Телефон"));
                check("синхронизация: повторно менять нечего", sa.SyncWith(flash, null).NothingToDo);
                sa.Close();
                var sb2 = Session.Open(mp);
                check("синхронизация: результат сохранён внутри сейфа", sb2.Data.Entries.Any(x => x.Id == f3.Id) && sb2.Data.Deleted.ContainsKey(e2.Id));
                sb2.Data.Entries.RemoveAll(x => x.Id == e4.Id); sb2.Save();
                check("журнал: удаление записано, метка удаления есть", sb2.Data.Deleted.ContainsKey(e4.Id) && sb2.Data.Journal.Last().Action == ChangeAction.Deleted);
                var rep2 = sb2.SyncWith(flash, null);
                check("синхронизация: удаление ушло на флешку", rep2.DeletedThere == 1 && !Session.ReadForeign(flash, mp).Entries.Any(x => x.Id == e4.Id));
                // файл синхронизации .wdsync — данные без программы
                string ws = Path.Combine(dir, Session.SyncFileName);
                var rc = sb2.SyncWith(ws, null);
                check(".wdsync: создан, в нём все записи", File.Exists(ws) && rc.AddedThere == sb2.Data.Entries.Count &&
                      Session.ReadForeign(ws, mp).Entries.Count == sb2.Data.Entries.Count && VaultCodec.LooksValid(File.ReadAllBytes(ws)));
                VaultKeys wk; byte[] wh;
                var wd = VaultCodec.Decode(File.ReadAllBytes(ws), mp, out wk, out wh);
                var w1 = new Entry { Kind = EntryKind.Account, Title = "С телефона" };
                wd.Entries.Add(w1);
                File.WriteAllBytes(ws, VaultCodec.Encode(wd, wk, wh));
                wk.Wipe();
                var rc2 = sb2.SyncWith(ws, null);
                check(".wdsync: запись с телефона пришла, файл остался без программы",
                      rc2.AddedHere == 1 && sb2.Data.Entries.Any(x => x.Id == w1.Id) && VaultCodec.LooksValid(File.ReadAllBytes(ws)) && sb2.SyncWith(ws, null).NothingToDo);
                // часовые пояса: телефон на 5 ч «позади» правит запись через минуту после ПК — его правка новее и должна победить
                string tzf = Path.Combine(dir, "tz.wdsync");
                var t1 = new Entry { Kind = EntryKind.Account, Title = "Пояс" }; t1["password"] = "pc";
                sb2.Data.Entries.Add(t1); sb2.Save();
                sb2.SyncWith(tzf, null);
                VaultKeys tk; byte[] th;
                var td = VaultCodec.Decode(File.ReadAllBytes(tzf), mp, out tk, out th);
                int phoneOff = Zone.NowMinutes - 300;
                td.Settings["utcOffset"] = phoneOff.ToString();
                Zone.Shift(td, -300 * TimeSpan.TicksPerMinute);   // весь сейф — в пояс «телефона»
                var pt = td.Entries.First(x => x.Id == t1.Id); pt["password"] = "phone"; pt.Modified = DateTime.Now.AddMinutes(-300 + 1);
                var phoneTime = pt.Modified;
                File.WriteAllBytes(tzf, VaultCodec.Encode(td, tk, th)); tk.Wipe();
                var rt = sb2.SyncWith(tzf, null);
                var back2 = Session.ReadForeign(tzf, mp).Entries.First(x => x.Id == t1.Id);
                check("пояса: правка с телефона в другом поясе побеждает", sb2.Data.Entries.First(x => x.Id == t1.Id)["password"] == "phone" && rt.ChangedHere == 1);
                check("пояса: в файле телефона время осталось в его поясе", Math.Abs((back2.Modified - phoneTime).TotalSeconds) < 1 && sb2.SyncWith(tzf, null).NothingToDo);
                var other = Session.ReadForeign(tzf, mp);
                var before = other.Entries.First(x => x.Id == t1.Id).Modified;
                Zone.ToLocal(other);
                check("пояса: сейф из другого пояса при открытии переводится в местное время",
                      Math.Abs((other.Entries.First(x => x.Id == t1.Id).Modified - before).TotalMinutes - 300) < 0.01 && Zone.Of(other) == Zone.NowMinutes);

                // корзина
                var tr = new Entry { Kind = EntryKind.Account, Title = "В корзину" }; tr["password"] = "trash-pass";
                sb2.Data.Entries.Add(tr); sb2.Save();
                sb2.Data.Entries.RemoveAll(x => x.Id == tr.Id); sb2.Save();
                check("корзина: удалённая запись лежит в корзине целиком", sb2.Data.Trash.Any(t => t.Entry.Id == tr.Id && t.Entry["password"] == "trash-pass"));
                sb2.Close();
                var sc2 = Session.Open(mp);
                check("корзина: сохраняется в сейфе", sc2.Data.Trash.Any(t => t.Entry.Id == tr.Id));
                TrashBin.Restore(sc2.Data, sc2.Data.Trash.First(t => t.Entry.Id == tr.Id)); sc2.Save();
                check("корзина: запись вернулась, метка удаления снята, в журнале «добавлено»",
                      sc2.Data.Entries.Any(x => x.Id == tr.Id) && !sc2.Data.Deleted.ContainsKey(tr.Id) && !sc2.Data.Trash.Any(t => t.Entry.Id == tr.Id) &&
                      sc2.Data.Journal.Last().Action == ChangeAction.Added);
                string trf = Path.Combine(dir, "trash.wdsync");
                sc2.SyncWith(trf, null);
                VaultKeys rk; byte[] rh;
                var rd = VaultCodec.Decode(File.ReadAllBytes(trf), mp, out rk, out rh);
                rd.Entries.RemoveAll(x => x.Id == tr.Id); rd.Deleted[tr.Id] = DateTime.Now;   // «телефон» удалил
                File.WriteAllBytes(trf, VaultCodec.Encode(rd, rk, rh));
                var rr = sc2.SyncWith(trf, null);
                check("корзина: удалённое на другом устройстве — в корзине здесь и в файле",
                      rr.DeletedHere == 1 && sc2.Data.Trash.Any(t => t.Entry.Id == tr.Id) && Session.ReadForeign(trf, mp).Trash.Any(t => t.Entry.Id == tr.Id));

                // часы: на другом устройстве правка «из будущего» (часы спешат на 3 ч)
                var cd = VaultCodec.Decode(File.ReadAllBytes(trf), mp, out rk, out rh);
                cd.Entries[0]["password"] = "future"; cd.Entries[0].Modified = DateTime.Now.AddHours(3);
                File.WriteAllBytes(trf, VaultCodec.Encode(cd, rk, rh)); rk.Wipe();
                byte[] beforeSkew = File.ReadAllBytes(trf);
                bool skewed = false;
                try { sc2.SyncWith(trf, null); } catch (ClockSkewException ex) { skewed = ex.Skew.TotalMinutes > 170; }
                check("часы: правка «из будущего» останавливает синхронизацию, ничего не записано", skewed && Crypto.Same(beforeSkew, File.ReadAllBytes(trf)));
                check("часы: с подтверждением синхронизация проходит", sc2.SyncWith(trf, null, true).ChangedHere == 1);
                foreach (var x in sc2.Data.Entries) if (x.Modified > DateTime.Now) x.Modified = DateTime.Now;   // тестовый сейф — без «будущего»
                sc2.Save();
                sc2.Close();
                sb2.Close();

                if (args.Length >= 4)
                {
                    var old = Session.ReadForeign(args[2], args[3]);
                    check("перенос из старого сейфа v1: записей " + old.Entries.Count, old.Entries.Count > 0);
                }
            }
            catch (Exception ex) { log.AppendLine("FAIL  исключение: " + ex); failed++; }
            log.AppendLine(failed == 0 ? "ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" : "ОШИБОК: " + failed);
            File.WriteAllText(Path.Combine(dir, "selftest.txt"), log.ToString(), Encoding.UTF8);
            return failed == 0 ? 0 : 1;
        }

        static byte[] SHA(byte[] all, int len) { using (var s = SHA256.Create()) return s.ComputeHash(all, 0, len); }

        public static int SaveIntoRunningExe(string exe, string dir)
        {
            try
            {
                SelfStore.Init(exe);
                // только для пустой программы: на настоящем сейфе этот режим затёр бы данные
                if (!SelfStore.IsFirstRun || SelfStore.IsDamaged) return 3;
                var s = Session.Create("live password 1");
                s.Data.Entries.Add(new Entry { Title = "Проверка" });
                s.Save();
                s.Close();
                return 0;
            }
            catch (Exception ex) { File.WriteAllText(Path.Combine(dir, "selftest-self.txt"), ex.ToString()); return 1; }
        }
    }
}
