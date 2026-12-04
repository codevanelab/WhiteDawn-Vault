// WhiteDawn Vault — хранение внутри самого .exe: [программа][зашифрованный сейф][длина сейфа 8 байт]["WDVAULT!"].
// Скопировали один файл — скопировали сейф. Никаких папок и файлов рядом.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WhiteDawnSafe
{
    public static class SelfStore
    {
        static readonly byte[] Tail = Encoding.ASCII.GetBytes("WDVAULT!");
        public static string ExePath;            // запоминается при старте: после сохранения на этом месте лежит обновлённый файл
        static long programLength;

        public static void Init(string exePath)
        {
            ExePath = exePath;
            long payloadLen;
            programLength = Split(ExePath, out payloadLen);
            CleanupLeftovers();
        }

        /// <summary>
        /// Длина программной части файла; payloadLen — длина сейфа (0 — сейфа нет).
        /// Граница программы берётся из заголовков самого .exe (конец последней секции PE), а не только из хвоста:
        /// так повреждённый хвост не превращается в «первый запуск» с риском затереть данные.
        /// </summary>
        public static long Split(string path, out long payloadLen)
        {
            bool damaged;
            return Split(path, out payloadLen, out damaged);
        }

        public static long Split(string path, out long payloadLen, out bool damaged)
        {
            payloadLen = 0; damaged = false;
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long pe = PeEnd(f);
                if (pe <= 0 || pe > f.Length) { damaged = f.Length > 0; return f.Length; }
                if (f.Length == pe) return pe;                         // чистая программа — сейфа ещё нет
                if (f.Length >= pe + 16)
                {
                    f.Seek(-16, SeekOrigin.End);
                    var t = new byte[16];
                    f.Read(t, 0, 16);
                    long len = BitConverter.ToInt64(t, 0);
                    if (Crypto.Same(VaultCodec.Sub(t, 8, 8), Tail) && len > 0 && pe + len + 16 == f.Length) { payloadLen = len; return pe; }
                }
                damaged = true;                                        // после программы что-то есть, но это не целый сейф
                return pe;
            }
        }

        /// <summary>Конец данных PE-файла: максимум (PointerToRawData + SizeOfRawData) по секциям.</summary>
        static long PeEnd(FileStream f)
        {
            try
            {
                var h = new byte[4096];
                f.Seek(0, SeekOrigin.Begin);
                int n = f.Read(h, 0, h.Length);
                if (n < 512 || h[0] != 'M' || h[1] != 'Z') return -1;
                int pe = BitConverter.ToInt32(h, 0x3C);
                if (pe < 0 || pe + 24 > n || h[pe] != 'P' || h[pe + 1] != 'E' || h[pe + 2] != 0 || h[pe + 3] != 0) return -1;
                int sections = BitConverter.ToUInt16(h, pe + 6), optSize = BitConverter.ToUInt16(h, pe + 20);
                int table = pe + 24 + optSize;
                if (sections == 0 || table + sections * 40 > n) return -1;
                long end = 0;
                for (int i = 0; i < sections; i++)
                {
                    long size = BitConverter.ToUInt32(h, table + i * 40 + 16), ptr = BitConverter.ToUInt32(h, table + i * 40 + 20);
                    end = Math.Max(end, ptr + size);
                }
                // подпись Windows (Authenticode) лежит после секций — это тоже программа, а не данные сейфа.
                // Её место — в каталоге «Security» (№ 4) заголовка; там смещение в файле, а не в памяти.
                int opt = pe + 24, magic = BitConverter.ToUInt16(h, opt);
                int dirs = opt + (magic == 0x20b ? 112 : 96);
                if ((magic == 0x10b || magic == 0x20b) && dirs + 5 * 8 <= n && BitConverter.ToUInt32(h, opt + (magic == 0x20b ? 108 : 92)) > 4)
                {
                    long certOff = BitConverter.ToUInt32(h, dirs + 4 * 8), certSize = BitConverter.ToUInt32(h, dirs + 4 * 8 + 4);
                    if (certOff > 0 && certSize > 0 && certOff >= end && certOff + certSize <= f.Length) end = certOff + certSize;
                }
                return end;
            }
            catch { return -1; }
        }

        /// <summary>После программы лежат данные, но это не целый сейф: обрезан, испорчен или подменён.</summary>
        public static bool IsDamaged
        {
            get { long len; bool damaged; Split(ExePath, out len, out damaged); return damaged; }
        }

        public static byte[] ReadPayload(string path)
        {
            long payloadLen;
            long prog = Split(path, out payloadLen);
            if (payloadLen == 0) return null;
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                f.Seek(prog, SeekOrigin.Begin);
                var b = new byte[payloadLen];
                int read = 0;
                while (read < b.Length) { int n = f.Read(b, read, b.Length - read); if (n <= 0) break; read += n; }
                return b;
            }
        }

        /// <summary>Начало сейфа в файле (.wdsync или .exe) — для заголовка и сверки ключей, без чтения всего файла. null — сейфа нет.</summary>
        public static byte[] ReadHead(string path, int n = 256)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var b = new byte[Math.Min(n, f.Length)];
                f.Read(b, 0, b.Length);
                if (VaultCodec.LooksValid(b)) return b;   // файл данных (.wdsync)
            }
            long len;
            long prog = Split(path, out len);
            if (len == 0) return null;
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                f.Seek(prog, SeekOrigin.Begin);
                var b = new byte[Math.Min(n, len)];
                f.Read(b, 0, b.Length);
                return VaultCodec.LooksValid(b) ? b : null;
            }
        }

        /// <summary>Первый запуск — внутри файла ещё нет сейфа.</summary>
        public static bool IsFirstRun { get { return ReadPayload(ExePath) == null; } }

        public static byte[] ReadProgram(string path)
        {
            long payloadLen;
            long prog = Split(path, out payloadLen);
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var b = new byte[prog];
                int read = 0;
                while (read < b.Length) { int n = f.Read(b, read, b.Length - read); if (n <= 0) break; read += n; }
                return b;
            }
        }

        /// <summary>SHA-256 программной части — сам сейф в отпечаток не входит, поэтому он не меняется при сохранении.</summary>
        public static byte[] ProgramHash()
        {
            using (var sha = SHA256.Create()) return sha.ComputeHash(ReadProgram(ExePath));
        }

        static byte[] Compose(byte[] program, byte[] payload)
        {
            var ms = new MemoryStream(program.Length + payload.Length + 16);
            ms.Write(program, 0, program.Length);
            ms.Write(payload, 0, payload.Length);
            ms.Write(BitConverter.GetBytes((long)payload.Length), 0, 8);
            ms.Write(Tail, 0, 8);
            return ms.ToArray();
        }

        /// <summary>
        /// Сохранение в самого себя. Запущенный .exe нельзя перезаписать, но можно переименовать:
        /// новый файл пишется рядом (скрытый), проверяется, затем текущий → *.old (скрытый), новый → на место текущего.
        /// *.old удаляется скрытым cmd после выхода или при следующем запуске.
        /// </summary>
        public static void Save(byte[] payload)
        {
            byte[] program = ReadProgram(ExePath);
            string tmp = ExePath + ".new";
            WriteVerified(tmp, program, payload);
            // уникальное имя: два сохранения подряд в одну миллисекунду не должны столкнуться
            string old = ExePath + "." + Guid.NewGuid().ToString("N").Substring(0, 12) + ".old";
            File.Move(ExePath, old);
            try { File.Move(tmp, ExePath); }
            catch { File.Move(old, ExePath); throw; }
            File.SetAttributes(ExePath, FileAttributes.Normal);
            try { File.SetAttributes(old, FileAttributes.Hidden); } catch { }
            programLength = program.Length;
        }

        /// <summary>Копия: та же программа с теми же данными — запускается как обычный сейф.</summary>
        public static void SaveCopy(string target, byte[] payload)
        {
            string tmp = target + ".new";
            WriteVerified(tmp, ReadProgram(ExePath), payload);
            if (File.Exists(target)) File.Delete(target);
            File.Move(tmp, target);
            File.SetAttributes(target, FileAttributes.Normal);
        }

        /// <summary>
        /// Новые данные внутрь другого сейфа (флешка, другой ПК): его программа остаётся его.
        /// Пишется рядом, проверяется, потом подменяет файл. Если тот сейф сейчас открыт — ошибка, файл не тронут.
        /// </summary>
        public static void WriteInto(string target, byte[] payload)
        {
            byte[] program = ReadProgram(target);
            // метка того устройства (его блоки WDMRK1) — его дело; сохраняем их за блоком данных
            byte[] oldPayload = ReadPayload(target);
            if (oldPayload != null)
            {
                var ms = new MemoryStream();
                ms.Write(payload, 0, payload.Length);
                foreach (var b in MarkCodec.RawBlocks(oldPayload)) ms.Write(b, 0, b.Length);
                payload = ms.ToArray();
            }
            string tmp = target + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".new";
            WriteVerified(tmp, program, payload);
            try { File.Replace(tmp, target, null); }
            catch { try { File.Delete(tmp); } catch { } throw; }
            File.SetAttributes(target, FileAttributes.Normal);
        }

        /// <summary>Файл синхронизации (.wdsync): только данные. Пишется рядом, проверяется, потом подменяет старый.</summary>
        public static void WriteRaw(string target, byte[] payload)
        {
            string tmp = target + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".new";
            using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                f.Write(payload, 0, payload.Length);
                f.Flush(true);
            }
            if (!Crypto.Same(File.ReadAllBytes(tmp), payload))
            {
                try { File.Delete(tmp); } catch { }
                throw new IOException("Проверка записанного файла не прошла — флешка повреждена или вынута?");
            }
            try { if (File.Exists(target)) File.Replace(tmp, target, null); else File.Move(tmp, target); }
            catch { try { File.Delete(tmp); } catch { } throw; }
        }

        /// <summary>Флешки и съёмные диски, на которых может лежать сейф для синхронизации.</summary>
        public static List<DriveInfo> SyncDrives()
        {
            return DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).ToList();
        }

        /// <summary>Сейфы на флешках: сначала WhiteDawn.wdsync в корне, иначе WhiteDawnSafe*.exe с данными (не этот же файл).</summary>
        public static List<string> FindSyncTargets()
        {
            var list = new List<string>();
            foreach (var d in SyncDrives())
            {
                try
                {
                    string root = d.RootDirectory.FullName;
                    string sync = Path.Combine(root, Session.SyncFileName);
                    if (File.Exists(sync)) { list.Add(sync); continue; }
                    foreach (var exe in Directory.GetFiles(root, "*.exe"))
                    {
                        if (string.Equals(Path.GetFullPath(exe), Path.GetFullPath(ExePath), StringComparison.OrdinalIgnoreCase)) continue;
                        long len; bool dmg;   // размер не ограничиваем: сейф с медиа весит сотни МБ (читается только хвост)
                        Split(exe, out len, out dmg);
                        if (len > 0 && !dmg) { list.Add(exe); break; }
                    }
                }
                catch { }
            }
            return list;
        }

        /// <summary>
        /// Все сейфы на всех подключённых дисках (флешки, внешние и другие диски, кроме системного): в корне — WhiteDawn.wdsync
        /// и каждый .exe с целым сейфом (не этот же файл). Читаются только хвосты файлов.
        /// </summary>
        public static List<string> FindAllSyncTargets()
        {
            var list = new List<string>();
            string sys = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || (d.DriveType != DriveType.Removable && d.DriveType != DriveType.Fixed)) continue;
                    string root = d.RootDirectory.FullName;
                    if (string.Equals(root, sys, StringComparison.OrdinalIgnoreCase)) continue;
                    string sync = Path.Combine(root, Session.SyncFileName);
                    if (File.Exists(sync)) list.Add(sync);
                    foreach (var exe in Directory.GetFiles(root, "*.exe"))
                    {
                        if (string.Equals(Path.GetFullPath(exe), Path.GetFullPath(ExePath), StringComparison.OrdinalIgnoreCase)) continue;
                        try
                        {
                            long len; bool dmg;
                            Split(exe, out len, out dmg);
                            if (len > 0 && !dmg) list.Add(exe);
                        }
                        catch { }
                    }
                }
                catch { }
            }
            return list;
        }

        /// <summary>Чистая программа без данных — для нового сейфа (себе или другому человеку).</summary>
        public static void SaveClean(string target)
        {
            File.WriteAllBytes(target, ReadProgram(ExePath));
        }

        static void WriteVerified(string path, byte[] program, byte[] payload)
        {
            byte[] all = Compose(program, payload);
            using (var f = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                f.Write(all, 0, all.Length);
                f.Flush(true);
            }
            File.SetAttributes(path, FileAttributes.Hidden);
            byte[] back = ReadPayload(path);
            if (!Crypto.Same(back, payload))
            {
                try { File.Delete(path); } catch { }
                throw new IOException("Проверка записанного файла не прошла — диск или флешка повреждены?");
            }
        }

        static string[] Leftovers()
        {
            string dir = Path.GetDirectoryName(ExePath), name = Path.GetFileName(ExePath);
            try
            {
                return Directory.GetFiles(dir, name + ".*")
                    .Where(p => p.EndsWith(".old", StringComparison.OrdinalIgnoreCase) || p.EndsWith(".new", StringComparison.OrdinalIgnoreCase)).ToArray();
            }
            catch { return new string[0]; }
        }

        static void CleanupLeftovers()
        {
            foreach (string p in Leftovers())
                try { File.SetAttributes(p, FileAttributes.Normal); File.Delete(p); } catch { }
        }

        /// <summary>
        /// После выхода старые копии удаляет сама программа в фоне, без окна: она ждёт завершения этого процесса.
        /// Без cmd — путь к файлу не проходит через командную строку, и символы вроде % или &amp; в имени папки ничего не ломают.
        /// </summary>
        public static void CleanupAfterExit()
        {
            if (Leftovers().Length == 0) return;
            try
            {
                Process.Start(new ProcessStartInfo(ExePath, "--cleanup " + Process.GetCurrentProcess().Id)
                {
                    CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(ExePath)
                });
            }
            catch { }
        }

        public static void CleanupWhenExited(string exePath, int pid)
        {
            try { using (var p = Process.GetProcessById(pid)) p.WaitForExit(30000); } catch { }
            System.Threading.Thread.Sleep(300);
            ExePath = exePath;
            CleanupLeftovers();
        }

        /// <summary>Имя «замка»: один и тот же файл сейфа нельзя открыть дважды.</summary>
        public static string MutexName(string exe)
        {
            using (var sha = SHA256.Create())
                return "WhiteDawnSafe-" + BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(exe).ToLowerInvariant())), 0, 8).Replace("-", "");
        }

        /// <summary>Этот сейф сейчас открыт в другом окне программы.</summary>
        public static bool IsOpen(string exe)
        {
            System.Threading.Mutex m;
            if (!System.Threading.Mutex.TryOpenExisting(MutexName(exe), out m)) return false;
            m.Dispose();
            return true;
        }

        public static string Short(byte[] hash) { return hash == null ? "—" : BitConverter.ToString(hash, 0, 8).Replace("-", ""); }

        /// <summary>Ярлык на рабочем столе — по желанию, программе он не нужен.</summary>
        public static void DesktopShortcut()
        {
            string lnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "WhiteDawn Vault.lnk");
            Type t = Type.GetTypeFromProgID("WScript.Shell");
            dynamic shell = Activator.CreateInstance(t);
            try
            {
                dynamic s = shell.CreateShortcut(lnk);
                s.TargetPath = ExePath;
                s.WorkingDirectory = Path.GetDirectoryName(ExePath);
                s.IconLocation = ExePath + ",0";
                s.Description = "WhiteDawn Vault";
                s.Save();
                System.Runtime.InteropServices.Marshal.FinalReleaseComObject(s);
            }
            finally { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); }
        }
    }

    /// <summary>Открытый сейф: ключи в памяти, данные, сохранение в .exe.</summary>
    public class Session
    {
        public VaultData Data;
        public VaultKeys Keys;
        public byte[] TrustedProgramHash;
        /// <summary>Мастер-пароль слабый (сейф создан до проверки паролей) — после входа предложить сменить. null — пароль надёжный.</summary>
        public string WeakMaster;
        Dictionary<string, string[]> saved;   // снимок последнего сохранения — по нему журнал видит, что изменилось
        Dictionary<string, Entry> savedRefs;  // записи на момент снимка — удалённая уходит в корзину целиком

        /// <summary>Метка первого слоя (если ПИН настроен): фраза, узор, имя, счётчик, журнал попыток.</summary>
        public PinMark Mark;
        /// <summary>ПИН этого сеанса — чтобы заново зашифровать блок метки при сохранении.</summary>
        public string Pin;
        /// <summary>Сеанс под принуждением: реальные данные не открыты и не трогаются, виден только подставной сейф.</summary>
        public bool IsDuress;
        /// <summary>ПИН настроен, но вошли через «Забыл ПИН» — метку этого сеанса менять нельзя, только убрать всю.</summary>
        public bool EnteredWithoutPin;
        readonly List<byte[]> otherBlocks = new List<byte[]>();   // чужие блоки метки (например, под принуждением) — сохраняем как есть
        byte[] rawVaultBlock;                                     // исходный блок данных — для сеанса под принуждением (его не трогаем)

        public static Session Create(string password)
        {
            var s = new Session { Data = new VaultData(), Keys = VaultKeys.New(password), TrustedProgramHash = SelfStore.ProgramHash() };
            s.saved = new Dictionary<string, string[]>(); s.savedRefs = new Dictionary<string, Entry>();
            s.Save();
            return s;
        }

        /// <summary>
        /// Новый сейф из записей другого (перенос при первом запуске). ПИН не переносится — он принадлежит файлу,
        /// поэтому отметки «ПИН был включён» убираются: иначе новый файл ложно предупредил бы «ПИН вырезан».
        /// </summary>
        public static Session CreateFrom(VaultData data, string password)
        {
            foreach (var k in data.Settings.Keys.Where(x => x.StartsWith("pin:")).ToList()) data.Settings.Remove(k);
            var s = new Session { Data = data, Keys = VaultKeys.New(password), TrustedProgramHash = SelfStore.ProgramHash() };
            s.Save();
            return s;
        }

        public static Session Open(string password) { return Open(password, null, null); }

        /// <summary>Вход после проверки ПИНа: mark и pin — что открыл первый слой (null, если ПИН не настроен).</summary>
        public static Session Open(string password, PinMark mark, string pin)
        {
            byte[] payload = SelfStore.ReadPayload(SelfStore.ExePath);
            var s = new Session();
            s.Data = VaultCodec.Decode(payload, password, out s.Keys, out s.TrustedProgramHash);
            Zone.ToLocal(s.Data);   // до снимка: перевод времени — не правка записей
            s.saved = Journal.Snapshot(s.Data); s.savedRefs = Journal.Refs(s.Data);
            s.Mark = mark; s.Pin = pin;
            s.EnteredWithoutPin = pin == null && MarkCodec.HasMark(payload);
            s.CollectOtherBlocks(payload);
            return s;
        }

        /// <summary>Вход под принуждением: показывается подставной сейф из метки, реальные данные не открываются.</summary>
        public static Session OpenDuress(PinMark mark, string pin)
        {
            byte[] payload = SelfStore.ReadPayload(SelfStore.ExePath);
            // TrustedProgramHash — из метки: иначе «Проверка целостности» в подставном сейфе выдала бы его
            var s = new Session { IsDuress = true, Mark = mark, Pin = pin, TrustedProgramHash = mark.TrustedHash };
            s.rawVaultBlock = payload != null ? VaultCodec.Sub(payload, 0, VaultCodec.BlockLen(payload)) : new byte[0];
            s.Data = mark.FakeData != null && mark.FakeData.Length > 0 ? Serializer.Read(mark.FakeData) : new VaultData();
            Zone.ToLocal(s.Data);
            s.saved = Journal.Snapshot(s.Data); s.savedRefs = Journal.Refs(s.Data);
            s.CollectOtherBlocks(payload);
            return s;
        }

        /// <summary>Запомнить чужие блоки (восстановление WDREC1 и принуждение WDMRK1) — наш блок метки открывается нашим ПИНом.</summary>
        void CollectOtherBlocks(byte[] payload)
        {
            otherBlocks.Clear();
            if (payload == null) return;
            foreach (var block in MarkCodec.AppendedBlocks(payload))
            {
                if (Pin != null && MarkCodec.Opens(block, Pin)) continue;   // наш блок метки — перепишем заново
                otherBlocks.Add(block);
            }
        }

        public byte[] Encode() { return VaultCodec.Encode(Data, Keys, TrustedProgramHash); }

        /// <summary>Payload = блок данных + наш блок метки + чужие блоки метки (под принуждением).</summary>
        /// <summary>Только ПИН-слой этого сейфа (блоки после данных); пусто — ПИН не настроен.</summary>
        byte[] PinLayer() { return ComposePayload(new byte[0]); }

        static byte[] Concat(byte[] a, byte[] b)
        {
            var r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        byte[] ComposePayload(byte[] vaultBlock)
        {
            var ms = new System.IO.MemoryStream();
            ms.Write(vaultBlock, 0, vaultBlock.Length);
            if (Mark != null && Pin != null) { byte[] mb = MarkCodec.Encode(Mark, Pin); ms.Write(mb, 0, mb.Length); }
            foreach (var b in otherBlocks) ms.Write(b, 0, b.Length);
            return ms.ToArray();
        }

        public void Save()
        {
            if (IsDuress) { SaveDuress(); return; }
            if (saved == null) { saved = Journal.Snapshot(Data); savedRefs = Journal.Refs(Data); }   // сейф перенесён из другого — записи уже в его журнале
            Journal.Track(saved, Data, savedRefs);
            saved = Journal.Snapshot(Data); savedRefs = Journal.Refs(Data);
            Zone.Stamp(Data);   // пояс этого ПК — чтобы телефон в другом поясе правильно сравнивал время
            SelfStore.Save(ComposePayload(Encode()));
        }

        /// <summary>Сохранение подставного сейфа: реальный блок данных и чужие блоки метки не трогаются.</summary>
        void SaveDuress()
        {
            Zone.Stamp(Data);
            Mark.FakeData = Serializer.Write(Data);
            var ms = new System.IO.MemoryStream();
            ms.Write(rawVaultBlock, 0, rawVaultBlock.Length);
            byte[] mb = MarkCodec.Encode(Mark, Pin); ms.Write(mb, 0, mb.Length);
            foreach (var b in otherBlocks) ms.Write(b, 0, b.Length);
            SelfStore.Save(ms.ToArray());
        }

        /// <summary>Отметить вход: счётчик, время, устройство, путь, запись в журнал попыток — и сохранить метку.</summary>
        public void RecordLogin(byte kind)
        {
            if (Mark == null || Pin == null) return;
            if (IsDuress) kind = PinAttempt.Ok;   // журнал подставного сейфа выглядит обычным — без «вход под принуждением»
            Mark.LoginCount++;
            Mark.LastLogin = DateTime.Now;
            Mark.LastDevice = Journal.Device;
            Mark.LastPath = SelfStore.ExePath;
            if (!IsDuress && TrustedProgramHash != null) Mark.TrustedHash = TrustedProgramHash;
            Mark.AddAttempt(kind);
            Save();
        }

        /// <summary>Новый ПИН совпадает с ПИНом под принуждением — тогда неясно, какой сейф открывать.</summary>
        public bool ClashesWithDuress(string pin) { return otherBlocks.Exists(b => MarkCodec.IsMark(b) && MarkCodec.Opens(b, pin)); }

        /// <summary>
        /// Задать или сменить ПИН, метку и секретное слово (для «Забыл ПИН»).
        /// Возвращает true, если метка изменилась и ПИН под принуждением снят: его метка осталась бы старой и выдала бы подмену.
        /// </summary>
        public bool SetPin(string pin, string phrase, int pattern, string name, string secret)
        {
            if (IsDuress) throw new InvalidOperationException("Нельзя менять ПИН в подставном сейфе.");
            bool markChanged = Mark != null && (Mark.Phrase != phrase || Mark.Pattern != pattern || Mark.Name != name);
            bool duressDropped = markChanged && HasDuressPin;
            if (duressDropped) otherBlocks.RemoveAll(b => MarkCodec.IsMark(b));
            if (Mark == null) Mark = new PinMark();
            Mark.Phrase = phrase; Mark.Pattern = pattern; Mark.Name = name;
            Mark.TrustedHash = SelfStore.ProgramHash();
            Pin = pin;
            otherBlocks.RemoveAll(b => MarkCodec.IsRec(b));            // заменить блок восстановления
            otherBlocks.Add(RecCodec.Encode(pin, secret));
            Data.Settings[PinFlagKey] = "1";   // внутри зашифрованных данных: «на этом файле ПИН включён»
            Save();
            return duressDropped;
        }

        /// <summary>Убрать ПИН первого слоя (метку, восстановление и подставной ПИН).</summary>
        public void RemovePin()
        {
            if (IsDuress) throw new InvalidOperationException("Нельзя менять ПИН в подставном сейфе.");
            Mark = null; Pin = null; otherBlocks.Clear();
            Data.Settings.Remove(PinFlagKey);
            SelfStore.Save(Encode());   // payload без блоков метки
        }

        /// <summary>
        /// Отметка «ПИН включён» для этого файла на этом ПК (в данных, под мастер-паролем). Ключ привязан к устройству и пути,
        /// поэтому копия на флешке или данные с телефона ложной тревоги не дают.
        /// </summary>
        string PinFlagKey
        {
            get
            {
                using (var sha = SHA256.Create())
                    return "pin:" + Journal.Device + ":" + BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(SelfStore.ExePath).ToLowerInvariant())), 0, 6).Replace("-", "");
            }
        }

        /// <summary>ПИН на этом файле был включён, а блока метки в файле нет — кто-то вырезал первый слой.</summary>
        public bool PinLayerMissing
        {
            get { string v; return !IsDuress && Mark == null && Data != null && Data.Settings.TryGetValue(PinFlagKey, out v) && v == "1"; }
        }

        /// <summary>Задать ПИН под принуждением и подставной сейф (его записи владелец наполняет сам).</summary>
        public void SetDuressPin(string pin, VaultData fake)
        {
            if (IsDuress) throw new InvalidOperationException("Недоступно в подставном сейфе.");
            var dm = new PinMark
            {
                Duress = true,
                Phrase = Mark != null ? Mark.Phrase : "",
                Pattern = Mark != null ? Mark.Pattern : 0,
                Name = Mark != null ? Mark.Name : "",
                TrustedHash = SelfStore.ProgramHash(),
                FakeData = Serializer.Write(fake ?? new VaultData())
            };
            otherBlocks.RemoveAll(b => MarkCodec.IsMark(b));   // заменить подставной блок, восстановление не трогаем
            otherBlocks.Add(MarkCodec.Encode(dm, pin));
            Save();
        }

        public void RemoveDuressPin()
        {
            if (IsDuress) throw new InvalidOperationException("Недоступно в подставном сейфе.");
            otherBlocks.RemoveAll(b => MarkCodec.IsMark(b));
            Save();
        }

        public bool HasDuressPin { get { return otherBlocks.Exists(b => MarkCodec.IsMark(b)); } }
        public bool HasSecret { get { return otherBlocks.Exists(b => MarkCodec.IsRec(b)); } }
        public bool HasPin { get { return Mark != null && Pin != null; } }

        /// <summary>Файл синхронизации на флешке: только зашифрованные данные (без программы), подписаны HMAC ключом мастер-пароля.</summary>
        public const string SyncFileName = "WhiteDawn.wdsync";

        /// <summary>
        /// Синхронизация с другим сейфом: файл WhiteDawn.wdsync или WhiteDawnSafe.exe (флешка, другой ПК). Объединение в обе стороны.
        /// Файла нет — он создаётся с записями этого сейфа. password нужен, только если тот сейф не копия этого (другая соль).
        /// Сначала сохраняется этот сейф, потом тот.
        /// </summary>
        public SyncReport SyncWith(string path, string password, bool allowClockSkew = false)
        {
            if (IsDuress) throw new IOException("Устройство недоступно. Подключите флешку и повторите.");   // текст как при обычной ошибке — подставной сейф себя не выдаёт
            if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(SelfStore.ExePath), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Это тот же самый файл сейфа.");
            string name = Path.GetPathRoot(Path.GetFullPath(path)) + "…\\" + Path.GetFileName(path);
            if (!File.Exists(path))
            {
                Journal.Add(Data, DateTime.Now, ChangeAction.Synced, "", name + " (создан)");
                Save();
                SelfStore.WriteRaw(path, Concat(Encode(), EnteredWithoutPin ? new byte[0] : PinLayer()));
                return new SyncReport { AddedThere = Data.Entries.Count };
            }
            byte[] file = File.ReadAllBytes(path);
            bool raw = VaultCodec.LooksValid(file);
            if (!raw && SelfStore.IsOpen(path)) throw new IOException("Тот сейф сейчас открыт. Закройте его окно и повторите.");
            byte[] payload = raw ? file : SelfStore.ReadPayload(path);
            if (payload == null) throw new CorruptVaultException("В этом файле нет сейфа WhiteDawn.");
            VaultKeys k; byte[] trusted;
            var other = VaultCodec.Decode(payload, password, Keys, out k, out trusted);
            try
            {
                // правки «из будущего» — часы где-то неверные: сначала спросить (ничего ещё не записано)
                var skew = Zone.Skew(Data, other);
                if (!allowClockSkew && skew > Zone.Tolerance) throw new ClockSkewException(skew);
                Save();   // свои несохранённые правки — сначала в журнал
                var r = Sync.Merge(Data, other, name);
                saved = Journal.Snapshot(Data); savedRefs = Journal.Refs(Data);   // пришедшее из другого сейфа — не наши правки
                SelfStore.Save(ComposePayload(Encode()));
                // .wdsync — копия этого сейфа: рядом с данными лежит ПИН-слой этого ПК (метка, подставной ПИН, секретное слово),
                // чтобы телефон без своего ПИНа взял его и спрашивал тот же ПИН. Данные он не открывает — их защищает мастер-пароль.
                var thereBlocks = MarkCodec.AppendedBlocks(payload);
                byte[] layer = null;   // null — ПИН-слой того файла оставить как есть
                if (raw && ReferenceEquals(k, Keys) && !EnteredWithoutPin)
                {
                    bool same = Mark != null && Pin != null
                        ? thereBlocks.Count == 1 + otherBlocks.Count && thereBlocks.Exists(b => MarkCodec.Opens(b, Pin))
                        : thereBlocks.Count == 0;
                    if (!same) layer = PinLayer();
                }
                // записи там те же и слой на месте — флешку не переписываем (сейф с медиа пишется на неё долго, а синхронизация бывает автоматической)
                if (r.NothingToDo && layer == null) return r;
                byte[] back = VaultCodec.Encode(other, k, trusted);
                if (raw) SelfStore.WriteRaw(path, Concat(back, layer ?? thereBlocks.SelectMany(b => b).ToArray()));
                else SelfStore.WriteInto(path, back);
                return r;
            }
            finally { if (!ReferenceEquals(k, Keys)) k.Wipe(); }
        }
        /// <summary>Резервная копия — полноценный сейф вместе с ПИНом и меткой (иначе копия открывалась бы в обход первого слоя).</summary>
        public void SaveCopy(string target)
        {
            if (IsDuress) { SelfStore.SaveCopy(target, SelfStore.ReadPayload(SelfStore.ExePath)); return; }   // копия файла как есть
            SelfStore.SaveCopy(target, ComposePayload(Encode()));
        }

        public void ChangePassword(string newPassword)
        {
            if (IsDuress) return;   // в подставном сейфе «смена пароля» ничего не меняет и не выдаёт его
            var old = Keys;
            Keys = VaultKeys.New(newPassword);
            try { Save(); old.Wipe(); }
            catch { Keys = old; throw; }
        }

        public void TrustCurrentProgram()
        {
            TrustedProgramHash = SelfStore.ProgramHash();
            if (Mark != null) Mark.TrustedHash = TrustedProgramHash;
            Save();
        }

        /// <summary>При блокировке: ключи затираются, данные отпускаются из памяти.</summary>
        public void Close()
        {
            if (Keys != null) Keys.Wipe();
            Data = null;
            GC.Collect();
        }

        /// <summary>Записи из другого сейфа: .exe этой программы или файл .wds первой версии.</summary>
        public static VaultData ReadForeign(string path, string password)
        {
            byte[] file = File.ReadAllBytes(path);
            if (LegacyV1.IsV1(file)) return LegacyV1.Read(file, password);
            byte[] payload = VaultCodec.LooksValid(file) ? file : SelfStore.ReadPayload(path);   // .wdsync — данные без программы
            if (payload == null) throw new CorruptVaultException("В этом файле нет сейфа WhiteDawn.");
            VaultKeys k; byte[] h;
            var d = VaultCodec.Decode(payload, password, out k, out h);
            k.Wipe();
            return d;
        }
    }
}
