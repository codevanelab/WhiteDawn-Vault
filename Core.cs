// WhiteDawn Vault — ядро: записи, шифрование, коды 2FA, генератор паролей, импорт сертификатов.
// C# 5 / .NET Framework 4.8 — всё встроено в Windows 10/11, внешних библиотек нет.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace WhiteDawnSafe
{
    public enum EntryKind { Account = 0, Email = 1, KeyCert = 2, Note = 3, Media = 4 }
    public enum FieldAction { None, Url, Totp, Generate, Choice, KeyFile }

    public class FieldDef
    {
        public string Key, Label, Hint;
        public bool Secret, Multiline, Mono;
        public FieldAction Action;
        public string[] Choices;

        public FieldDef(string key, string label, bool secret = false, bool multiline = false, bool mono = false,
                        FieldAction action = FieldAction.None, string hint = null, string[] choices = null)
        {
            Key = key; Label = label; Secret = secret; Multiline = multiline; Mono = mono; Action = action; Hint = hint; Choices = choices;
        }
    }

    public static class Kinds
    {
        public static readonly string[] KeyTypes =
        {
            "TLS/SSL сертификат", "ЭЦП (электронная подпись)", "Android-ключ (.jks / keystore)", "SSH-ключ",
            "PGP/GPG-ключ", "API-ключ / токен", "Лицензионный ключ", "Другое"
        };

        /// <summary>Почтовые сервисы: название, ссылка, фирменный цвет.</summary>
        public static readonly string[][] MailPresets =
        {
            new[] { "Gmail", "https://mail.google.com", "#EA4335" },
            new[] { "Proton Mail", "https://mail.proton.me", "#6D4AFF" },
            new[] { "Tuta Mail", "https://app.tuta.com", "#A01E2C" },
            new[] { "Outlook", "https://outlook.live.com", "#0078D4" },
            new[] { "Яндекс Почта", "https://mail.yandex.ru", "#FC3F1D" },
            new[] { "Mail.ru", "https://e.mail.ru", "#005FF9" },
            new[] { "iCloud Mail", "https://www.icloud.com/mail", "#3693F3" },
        };

        static readonly FieldDef[] account =
        {
            new FieldDef("url", "Сайт / ссылка", action: FieldAction.Url, hint: "https://…"),
            new FieldDef("login", "Логин"),
            new FieldDef("email", "E-mail"),
            new FieldDef("password", "Пароль", secret: true, mono: true, action: FieldAction.Generate),
            new FieldDef("phone", "Телефон"),
            new FieldDef("totp", "2FA — секретный ключ", secret: true, mono: true, action: FieldAction.Totp,
                         hint: "Ключ из приложения-аутентификатора или ссылка otpauth://"),
            new FieldDef("recovery", "Резервные коды 2FA", secret: true, multiline: true, mono: true),
            new FieldDef("notes", "Заметки", multiline: true),
        };

        static readonly FieldDef[] email =
        {
            new FieldDef("service", "Почтовый сервис", action: FieldAction.Choice),
            new FieldDef("url", "Ссылка на почту", action: FieldAction.Url),
            new FieldDef("email", "Адрес почты"),
            new FieldDef("password", "Пароль", secret: true, mono: true, action: FieldAction.Generate),
            new FieldDef("totp", "2FA — секретный ключ", secret: true, mono: true, action: FieldAction.Totp,
                         hint: "Ключ из приложения-аутентификатора или ссылка otpauth://"),
            new FieldDef("recovery", "Резервные коды 2FA", secret: true, multiline: true, mono: true),
            new FieldDef("phone", "Телефон для восстановления"),
            new FieldDef("recoveryEmail", "Резервная почта"),
            new FieldDef("notes", "Заметки", multiline: true),
        };

        static readonly FieldDef[] keyCert =
        {
            new FieldDef("keytype", "Тип", action: FieldAction.Choice, choices: KeyTypes),
            new FieldDef("url", "Где используется / ссылка", action: FieldAction.Url),
            new FieldDef("alias", "Имя ключа (alias)", mono: true),
            new FieldDef("keypass", "Пароль ключа / хранилища", secret: true, mono: true, action: FieldAction.Generate),
            new FieldDef("publickey", "Открытый ключ / сертификат", multiline: true, mono: true, action: FieldAction.KeyFile),
            new FieldDef("privatekey", "Закрытый ключ", secret: true, multiline: true, mono: true, action: FieldAction.KeyFile),
            new FieldDef("fingerprint", "Отпечаток (SHA-256)", mono: true),
            new FieldDef("subject", "Владелец"),
            new FieldDef("issuer", "Издатель"),
            new FieldDef("notes", "Заметки", multiline: true),
        };

        static readonly FieldDef[] note =
        {
            new FieldDef("notes", "Текст заметки", secret: true, multiline: true),
        };

        static readonly FieldDef[] media =
        {
            new FieldDef("notes", "Описание", multiline: true),
        };

        static FieldDef Type() { return new FieldDef("keytype", "Тип", action: FieldAction.Choice, choices: KeyTypes); }
        static FieldDef Notes() { return new FieldDef("notes", "Заметки", multiline: true); }
        static FieldDef Fp(string label = "Отпечаток (SHA-256)") { return new FieldDef("fingerprint", label, mono: true); }

        /// <summary>Свой набор полей для каждого типа ключа.</summary>
        static readonly Dictionary<string, FieldDef[]> keyFields = new Dictionary<string, FieldDef[]>
        {
            { KeyTypes[0], new[] { Type(), new FieldDef("url", "Домен / где используется", action: FieldAction.Url),
                new FieldDef("publickey", "Сертификат (PEM)", multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("privatekey", "Закрытый ключ", secret: true, multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("keypass", "Пароль PFX / ключа", secret: true, mono: true, action: FieldAction.Generate),
                new FieldDef("subject", "Владелец (CN)"), new FieldDef("issuer", "Издатель"), Fp(), Notes() } },
            { KeyTypes[1], new[] { Type(), new FieldDef("subject", "Владелец (ФИО, ИИН / БИН)"), new FieldDef("issuer", "Удостоверяющий центр"),
                new FieldDef("keypass", "Пароль ЭЦП", secret: true, mono: true),
                new FieldDef("url", "Где используется (eGov, банк, налоговая)", action: FieldAction.Url), Fp(), Notes() } },
            { KeyTypes[2], new[] { Type(), new FieldDef("alias", "Имя ключа (alias)", mono: true),
                new FieldDef("keypass", "Пароль хранилища", secret: true, mono: true, action: FieldAction.Generate),
                new FieldDef("keypass2", "Пароль ключа (если другой)", secret: true, mono: true),
                new FieldDef("subject", "Владелец"), Fp("Отпечаток сертификата (SHA-256)"), Notes() } },
            { KeyTypes[3], new[] { Type(), new FieldDef("url", "Сервер (user@host)", mono: true),
                new FieldDef("publickey", "Открытый ключ (ssh-…)", multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("privatekey", "Закрытый ключ", secret: true, multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("keypass", "Парольная фраза", secret: true, mono: true, action: FieldAction.Generate),
                new FieldDef("alias", "Комментарий"), Fp("Отпечаток"), Notes() } },
            { KeyTypes[4], new[] { Type(), new FieldDef("email", "E-mail / UID"), new FieldDef("keyid", "ID ключа", mono: true),
                new FieldDef("publickey", "Открытый ключ", multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("privatekey", "Закрытый ключ", secret: true, multiline: true, mono: true, action: FieldAction.KeyFile),
                new FieldDef("keypass", "Парольная фраза", secret: true, mono: true, action: FieldAction.Generate), Fp("Отпечаток"), Notes() } },
            { KeyTypes[5], new[] { Type(), new FieldDef("url", "Сервис / ссылка", action: FieldAction.Url),
                new FieldDef("token", "Токен / ключ API", secret: true, mono: true),
                new FieldDef("clientid", "ID / Client ID / логин", mono: true),
                new FieldDef("secret2", "Secret (если есть)", secret: true, mono: true),
                new FieldDef("scope", "Права / доступ"), Notes() } },
            { KeyTypes[6], new[] { Type(), new FieldDef("product", "Программа / продукт"),
                new FieldDef("license", "Лицензионный ключ", secret: true, mono: true),
                new FieldDef("email", "Зарегистрирован на"), new FieldDef("url", "Где купить / скачать", action: FieldAction.Url), Notes() } },
        };

        public static FieldDef[] Fields(EntryKind k)
        {
            switch (k)
            {
                case EntryKind.Email: return email;
                case EntryKind.KeyCert: return keyCert;
                case EntryKind.Note: return note;
                case EntryKind.Media: return media;
                default: return account;
            }
        }

        /// <summary>Поля записи с учётом типа ключа.</summary>
        public static FieldDef[] Fields(Entry e)
        {
            FieldDef[] f;
            if (e.Kind == EntryKind.KeyCert && keyFields.TryGetValue(e["keytype"], out f)) return f;
            return Fields(e.Kind);
        }

        public static string Name(EntryKind k)
        {
            switch (k)
            {
                case EntryKind.Email: return "Почта";
                case EntryKind.KeyCert: return "Ключ / сертификат";
                case EntryKind.Note: return "Заметка";
                case EntryKind.Media: return "Медиафайлы";
                default: return "Аккаунт";
            }
        }
    }

    /// <summary>Почтовые сервисы: готовые + свои (хранятся в настройках сейфа строками «название\tссылка»).</summary>
    public static class Mail
    {
        public static List<string[]> Custom(VaultData d)
        {
            string v;
            var list = new List<string[]>();
            if (!d.Settings.TryGetValue("mailServices", out v)) return list;
            foreach (string line in v.Split('\n'))
            {
                var p = line.Split('\t');
                if (p.Length >= 2 && p[0].Length > 0) list.Add(new[] { p[0], p[1], "" });
            }
            return list;
        }

        public static List<string[]> All(VaultData d)
        {
            var all = Kinds.MailPresets.ToList();
            foreach (var c in Custom(d)) if (!all.Any(x => x[0].Equals(c[0], StringComparison.CurrentCultureIgnoreCase))) all.Add(c);
            return all;
        }

        public static void AddCustom(VaultData d, string name, string url)
        {
            var list = Custom(d).Where(x => !x[0].Equals(name, StringComparison.CurrentCultureIgnoreCase)).ToList();
            list.Add(new[] { name.Replace('\t', ' ').Replace('\n', ' '), url.Replace('\t', ' ').Replace('\n', ' '), "" });
            d.Settings["mailServices"] = string.Join("\n", list.Select(x => x[0] + "\t" + x[1]));
        }

        public static void RemoveCustom(VaultData d, string name)
        {
            var list = Custom(d).Where(x => x[0] != name).ToList();
            d.Settings["mailServices"] = string.Join("\n", list.Select(x => x[0] + "\t" + x[1]));
        }

        /// <summary>Сервис записи; для старых записей без сервиса — по ссылке или названию.</summary>
        /// <summary>Домены почты → сервис: ящик с пустым полем «Сервис» всё равно попадает в свой подраздел.</summary>
        static readonly string[][] Domains =
        {
            new[] { "Gmail", "gmail.com", "googlemail.com" },
            new[] { "Proton Mail", "proton.me", "protonmail.com", "protonmail.ch", "pm.me" },
            new[] { "Tuta Mail", "tuta.com", "tuta.io", "tutamail.com", "tutanota.com", "tutanota.de", "keemail.me" },
            new[] { "Outlook", "outlook.com", "hotmail.com", "live.com", "msn.com" },
            new[] { "Яндекс Почта", "yandex.ru", "ya.ru", "yandex.com", "yandex.kz", "yandex.by", "yandex.ua" },
            new[] { "Mail.ru", "mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru" },
            new[] { "iCloud Mail", "icloud.com", "me.com", "mac.com" },
        };

        public static string ServiceOf(Entry e)
        {
            if (e["service"].Length > 0) return e["service"];
            foreach (var p in Kinds.MailPresets)
                if (e["url"].Length > 0 && e["url"].TrimEnd('/').Equals(p[1], StringComparison.OrdinalIgnoreCase)) return p[0];
            string mail = e["email"].Trim();
            int at = mail.LastIndexOf('@');
            if (at >= 0)
            {
                string domain = mail.Substring(at + 1).ToLowerInvariant();
                foreach (var d in Domains)
                    for (int i = 1; i < d.Length; i++) if (domain == d[i]) return d[0];
            }
            return "";
        }

        public static string ColorOf(string service)
        {
            foreach (var p in Kinds.MailPresets) if (p[0] == service) return p[2];
            return null;
        }
    }

    public class Attachment { public string Name; public byte[] Data; }

    public class CustomField { public string Name = "", Value = ""; public bool Secret; }

    public class Entry
    {
        public string Id = Guid.NewGuid().ToString("N");
        public EntryKind Kind;
        public DateTime Created = DateTime.Now, Modified = DateTime.Now;
        public bool Favorite;
        public Dictionary<string, string> F = new Dictionary<string, string>();
        public List<CustomField> Custom = new List<CustomField>();
        public List<Attachment> Files = new List<Attachment>();
        public List<string> History = new List<string>();

        public string this[string key]
        {
            get { string v; return F.TryGetValue(key, out v) ? v : ""; }
            set { if (string.IsNullOrEmpty(value)) F.Remove(key); else F[key] = value; }
        }

        public string Title { get { return this["title"]; } set { this["title"] = value; } }

        public DateTime? Date(string key)
        {
            long t;
            return long.TryParse(this[key], out t) ? new DateTime(t) : (DateTime?)null;
        }

        public void SetDate(string key, DateTime? d) { this[key] = d.HasValue ? d.Value.Ticks.ToString(CultureInfo.InvariantCulture) : ""; }

        /// <summary>Временный — со сроком действия; постоянный — бессрочный.</summary>
        public bool Temporary { get { return this["temporary"] == "1"; } set { this["temporary"] = value ? "1" : ""; } }
        public DateTime? ValidFrom { get { return Date("validFrom"); } set { SetDate("validFrom", value); } }
        public DateTime? ValidTo { get { return Date("validTo"); } set { SetDate("validTo", value); } }
        public int RemindDays
        {
            get { int d; return int.TryParse(this["remind"], out d) ? d : 30; }
            set { this["remind"] = value.ToString(CultureInfo.InvariantCulture); }
        }

        public bool IsExpired { get { return Temporary && ValidTo.HasValue && ValidTo.Value <= DateTime.Now; } }
        public bool ExpiresSoon
        {
            get { return Temporary && ValidTo.HasValue && !IsExpired && (ValidTo.Value - DateTime.Now).TotalDays <= RemindDays; }
        }

        /// <summary>Кратко, что осталось: «осталось 12 дн 5 ч», «истёк 3 дн назад».</summary>
        public string TimeLeft
        {
            get
            {
                if (!Temporary) return "постоянный";
                if (!ValidTo.HasValue) return "срок не указан";
                TimeSpan d = ValidTo.Value - DateTime.Now;
                if (d.TotalSeconds <= 0) return "истёк " + Span(-d) + " назад";
                return "осталось " + Span(d);
            }
        }

        static string Span(TimeSpan d)
        {
            if (d.TotalDays >= 365) return (int)(d.TotalDays / 365) + " г " + (int)(d.TotalDays % 365) + " дн";
            if (d.TotalDays >= 1) return (int)d.TotalDays + " дн " + d.Hours + " ч";
            if (d.TotalHours >= 1) return (int)d.TotalHours + " ч " + d.Minutes + " мин";
            return Math.Max(1, (int)d.TotalMinutes) + " мин";
        }

        /// <summary>Вторая строка в списке: логин, почта или тип ключа.</summary>
        public string Subtitle
        {
            get
            {
                if (Kind == EntryKind.Email)
                {
                    string s = Mail.ServiceOf(this);
                    return s.Length > 0 && this["email"].Length > 0 ? s + " · " + this["email"] : s.Length > 0 ? s : this["email"];
                }
                foreach (var k in new[] { "email", "login", "keytype", "url" })
                    if (this[k].Length > 0) return this[k];
                return Kinds.Name(Kind);
            }
        }

        public Entry Clone()
        {
            var e = (Entry)MemberwiseClone();
            e.F = new Dictionary<string, string>(F);
            e.Custom = Custom.Select(c => new CustomField { Name = c.Name, Value = c.Value, Secret = c.Secret }).ToList();
            e.Files = Files.Select(f => new Attachment { Name = f.Name, Data = (byte[])f.Data.Clone() }).ToList();
            e.History = new List<string>(History);
            return e;
        }

        public bool Matches(string q)
        {
            if (q.Length == 0) return true;
            foreach (var k in new[] { "title", "login", "email", "url", "keytype", "alias", "subject", "issuer", "phone" })
                if (this[k].IndexOf(q, StringComparison.CurrentCultureIgnoreCase) >= 0) return true;
            return Custom.Any(c => !c.Secret && (c.Name + " " + c.Value).IndexOf(q, StringComparison.CurrentCultureIgnoreCase) >= 0);
        }
    }

    public class VaultData
    {
        public List<Entry> Entries = new List<Entry>();
        public int AutoLockMinutes = 5;
        public int ClipboardSeconds = 20;
        public Dictionary<string, string> Settings = new Dictionary<string, string>();
        /// <summary>Журнал: кто, когда и что добавил, изменил, удалил (для синхронизации ПК ↔ флешка ↔ телефон).</summary>
        public List<Change> Journal = new List<Change>();
        /// <summary>Метки удаления: id записи → когда удалена. Без них удалённое вернулось бы из другого сейфа.</summary>
        public Dictionary<string, DateTime> Deleted = new Dictionary<string, DateTime>();
        /// <summary>Корзина: удалённые записи целиком, 30 дней (TrashBin).</summary>
        public List<Trashed> Trash = new List<Trashed>();

        /// <summary>Скрывать окна сейфа от скриншотов, записи экрана и демонстрации экрана.</summary>
        public bool ScreenProtect
        {
            get { string v; return !Settings.TryGetValue("screenProtect", out v) || v != "0"; }
            set { Settings["screenProtect"] = value ? "1" : "0"; }
        }
    }

    public class WrongPasswordException : Exception { }
    public class CorruptVaultException : Exception { public CorruptVaultException(string m) : base(m) { } }

    /// <summary>Ключи сейфа из мастер-пароля: PBKDF2-HMAC-SHA256, 600 000 итераций, соль 32 байта → 32 байта шифрования + 32 байта HMAC.</summary>
    public class VaultKeys
    {
        public const int DefaultIterations = 600000;
        public byte[] Salt, Enc, Mac;
        public int Iterations;

        public static VaultKeys Derive(string password, byte[] salt, int iterations)
        {
            byte[] pwd = Encoding.UTF8.GetBytes(password);
            try
            {
                using (var kdf = new Rfc2898DeriveBytes(pwd, salt, iterations, HashAlgorithmName.SHA256))
                {
                    byte[] all = kdf.GetBytes(64);
                    var k = new VaultKeys { Salt = salt, Iterations = iterations, Enc = new byte[32], Mac = new byte[32] };
                    Buffer.BlockCopy(all, 0, k.Enc, 0, 32);
                    Buffer.BlockCopy(all, 32, k.Mac, 0, 32);
                    Array.Clear(all, 0, all.Length);
                    return k;
                }
            }
            finally { Array.Clear(pwd, 0, pwd.Length); }
        }

        public static VaultKeys New(string password) { return Derive(password, Crypto.Random(32), DefaultIterations); }

        public byte[] Verifier()
        {
            using (var h = new HMACSHA256(Mac)) return h.ComputeHash(Encoding.ASCII.GetBytes("WhiteDawn-verify"));
        }

        public void Wipe() { Array.Clear(Enc, 0, Enc.Length); Array.Clear(Mac, 0, Mac.Length); }
    }

    /// <summary>
    /// Зашифрованный блок сейфа (дописывается в конец .exe):
    /// "WDVLT2" | версия | итерации | соль | проверка пароля | отпечаток программы | IV | длина | AES-256-CBC | HMAC-SHA256 всего блока
    /// </summary>
    public static class VaultCodec
    {
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("WDVLT2");
        const byte Version = 2;
        const int HeaderLen = 6 + 1 + 4 + 32 + 32 + 32 + 16 + 4;

        public static byte[] Encode(VaultData data, VaultKeys k, byte[] programHash)
        {
            byte[] plain = Serializer.Write(data);
            byte[] iv = Crypto.Random(16), ct;
            try { ct = Crypto.Encrypt(k.Enc, iv, plain); }
            finally { Array.Clear(plain, 0, plain.Length); }
            var ms = new MemoryStream();
            var w = new BinaryWriter(ms);
            w.Write(Magic); w.Write(Version); w.Write(k.Iterations); w.Write(k.Salt); w.Write(k.Verifier());
            w.Write(programHash); w.Write(iv); w.Write(ct.Length); w.Write(ct);
            w.Flush();
            using (var h = new HMACSHA256(k.Mac)) w.Write(h.ComputeHash(ms.ToArray()));
            w.Flush();
            return ms.ToArray();
        }

        public static bool LooksValid(byte[] b) { return b != null && b.Length > HeaderLen + 32 && Crypto.Same(Sub(b, 0, 6), Magic); }

        /// <summary>Отпечаток программы до ввода пароля (подлинность заголовка подтверждается HMAC при входе).</summary>
        public static byte[] PeekProgramHash(byte[] b) { return LooksValid(b) ? Sub(b, 6 + 1 + 4 + 32 + 32, 32) : null; }

        /// <summary>Длина блока данных (WDVLT2) с его HMAC. Дальше в payload может лежать блок метки.</summary>
        public static int BlockLen(byte[] b)
        {
            if (!LooksValid(b)) return 0;
            int ctLen = BitConverter.ToInt32(b, 6 + 1 + 4 + 32 + 32 + 32 + 16);
            return (6 + 1 + 4 + 32 + 32 + 32 + 16 + 4) + ctLen + 32;
        }

        public static VaultData Decode(byte[] b, string password, out VaultKeys keys, out byte[] programHash)
        {
            return Decode(b, password, null, out keys, out programHash);
        }

        /// <summary>Совпадает соль с уже открытым сейфом (его копия) — открываем теми же ключами, пароль не нужен.</summary>
        public static bool SameKeys(byte[] b, VaultKeys known)
        {
            return known != null && LooksValid(b) && BitConverter.ToInt32(b, 7) == known.Iterations && Crypto.Same(Sub(b, 11, 32), known.Salt);
        }

        public static VaultData Decode(byte[] b, string password, VaultKeys known, out VaultKeys keys, out byte[] programHash)
        {
            if (!LooksValid(b)) throw new CorruptVaultException("Данные сейфа не найдены или повреждены.");
            if (b[6] != Version) throw new CorruptVaultException("Сейф создан другой версией программы.");
            int pos = 7;
            int iterations = BitConverter.ToInt32(b, pos); pos += 4;
            if (iterations < 100000 || iterations > 10000000) throw new CorruptVaultException("Заголовок сейфа повреждён.");
            byte[] salt = Sub(b, pos, 32); pos += 32;
            byte[] verifier = Sub(b, pos, 32); pos += 32;
            programHash = Sub(b, pos, 32); pos += 32;
            byte[] iv = Sub(b, pos, 16); pos += 16;
            int ctLen = BitConverter.ToInt32(b, pos); pos += 4;
            // «>» а не «!=»: после блока данных может идти блок метки (WDMRK1). Он со своим HMAC и к данным не относится.
            if (ctLen < 16 || (long)pos + ctLen + 32 > b.Length) throw new CorruptVaultException("Данные сейфа обрезаны или повреждены.");

            bool reuse = known != null && known.Iterations == iterations && Crypto.Same(known.Salt, salt);
            if (!reuse && password == null) throw new WrongPasswordException();
            keys = reuse ? known : VaultKeys.Derive(password, salt, iterations);
            if (!Crypto.Same(keys.Verifier(), verifier)) { if (!reuse) keys.Wipe(); throw new WrongPasswordException(); }
            byte[] mac;
            using (var h = new HMACSHA256(keys.Mac)) mac = h.ComputeHash(b, 0, pos + ctLen);
            if (!Crypto.Same(mac, Sub(b, pos + ctLen, 32)))
                throw new CorruptVaultException("Пароль верный, но данные сейфа изменены или повреждены. Откройте резервную копию.");
            byte[] plain = Crypto.Decrypt(keys.Enc, iv, Sub(b, pos, ctLen));
            try { return Serializer.Read(plain); }
            finally { Array.Clear(plain, 0, plain.Length); }
        }

        internal static byte[] Sub(byte[] a, int start, int len)
        {
            var r = new byte[len];
            Buffer.BlockCopy(a, start, r, 0, len);
            return r;
        }
    }

    /// <summary>Одна попытка входа для журнала: когда, устройство, вид (вход, вход под принуждением, неверный ПИН).</summary>
    public class PinAttempt
    {
        public DateTime When;
        public string Device = "";
        public byte Kind;   // 0 — вход, 1 — вход под принуждением, 2 — неверный ПИН
        public const byte Ok = 0, Duress = 1, Fail = 2;
    }

    /// <summary>
    /// Первый слой: то, что показывается до мастер-пароля и подтверждает подлинность Сейфа.
    /// Личная метка (фраза и узор), имя сейфа, счётчик входов, последний вход, журнал попыток,
    /// отпечаток программы для отчёта. Для ПИНа под принуждением здесь же лежат подставные данные.
    /// </summary>
    public class PinMark
    {
        public string Phrase = "";      // фраза-метка владельца
        public int Pattern;             // зерно узора и цвета метки
        public string Name = "";        // личное имя сейфа
        public int LoginCount;          // сколько раз входили
        public DateTime LastLogin;
        public string LastDevice = "";
        public string LastPath = "";    // откуда был запущен сейф в прошлый раз
        public byte[] TrustedHash;      // отпечаток программы, которой доверяют (для отчёта)
        public List<PinAttempt> Attempts = new List<PinAttempt>();
        public bool Duress;             // этот блок — для ПИНа под принуждением
        public byte[] FakeData;         // подставной сейф (сериализованный VaultData), только для Duress

        public const int MaxAttempts = 30;

        public void AddAttempt(byte kind)
        {
            Attempts.Add(new PinAttempt { When = DateTime.Now, Device = Journal.Device, Kind = kind });
            if (Attempts.Count > MaxAttempts) Attempts.RemoveRange(0, Attempts.Count - MaxAttempts);
        }

        public byte[] Serialize()
        {
            var ms = new MemoryStream();
            var w = new BinaryWriter(ms, Encoding.UTF8);
            w.Write(1);                         // версия содержимого метки
            w.Write(Phrase ?? ""); w.Write(Pattern); w.Write(Name ?? "");
            w.Write(LoginCount); w.Write(LastLogin.Ticks); w.Write(LastDevice ?? ""); w.Write(LastPath ?? "");
            w.Write(TrustedHash != null ? TrustedHash.Length : 0);
            if (TrustedHash != null) w.Write(TrustedHash);
            w.Write(Attempts.Count);
            foreach (var a in Attempts) { w.Write(a.When.Ticks); w.Write(a.Device ?? ""); w.Write(a.Kind); }
            w.Write(Duress);
            w.Write(FakeData != null ? FakeData.Length : 0);
            if (FakeData != null) w.Write(FakeData);
            w.Flush();
            return ms.ToArray();
        }

        public static PinMark Deserialize(byte[] b)
        {
            var r = new BinaryReader(new MemoryStream(b), Encoding.UTF8);
            if (r.ReadInt32() != 1) throw new CorruptVaultException("Неизвестная версия метки.");
            var m = new PinMark
            {
                Phrase = r.ReadString(), Pattern = r.ReadInt32(), Name = r.ReadString(),
                LoginCount = r.ReadInt32(), LastLogin = new DateTime(r.ReadInt64()), LastDevice = r.ReadString(), LastPath = r.ReadString()
            };
            int hl = r.ReadInt32(); if (hl > 0) m.TrustedHash = r.ReadBytes(hl);
            int ac = r.ReadInt32();
            for (int i = 0; i < ac; i++) m.Attempts.Add(new PinAttempt { When = new DateTime(r.ReadInt64()), Device = r.ReadString(), Kind = r.ReadByte() });
            m.Duress = r.ReadBoolean();
            int fl = r.ReadInt32(); if (fl > 0) m.FakeData = r.ReadBytes(fl);
            return m;
        }
    }

    /// <summary>
    /// Блок метки (первый слой), дописывается в payload после блока данных:
    /// "WDMRK1" | версия | итерации | соль(16) | проверка ПИНа | IV | длина | AES-256-CBC | HMAC всего блока.
    /// Ключ — из ПИНа (PBKDF2). Таких блоков может быть несколько: обычный и под принуждением.
    /// </summary>
    public static class MarkCodec
    {
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("WDMRK1");
        const byte Version = 1;
        public const int PinIterations = 200000;   // ~0,7 с на попытку — заметно при переборе, не мешает входу
        const int Head = 6 + 1 + 4 + 16 + 32 + 16 + 4;

        static byte[] Verifier(VaultKeys k)
        {
            using (var h = new HMACSHA256(k.Mac)) return h.ComputeHash(Encoding.ASCII.GetBytes("WhiteDawn-mark"));
        }

        /// <summary>Зашифровать метку под ПИН. Возвращает готовый блок.</summary>
        public static byte[] Encode(PinMark mark, string pin)
        {
            var k = VaultKeys.Derive(pin, Crypto.Random(16), PinIterations);
            try
            {
                byte[] plain = mark.Serialize();
                byte[] iv = Crypto.Random(16), ct;
                try { ct = Crypto.Encrypt(k.Enc, iv, plain); } finally { Array.Clear(plain, 0, plain.Length); }
                var ms = new MemoryStream();
                var w = new BinaryWriter(ms);
                w.Write(Magic); w.Write(Version); w.Write(k.Iterations); w.Write(k.Salt); w.Write(Verifier(k));
                w.Write(iv); w.Write(ct.Length); w.Write(ct);
                w.Flush();
                using (var h = new HMACSHA256(k.Mac)) w.Write(h.ComputeHash(ms.ToArray()));
                return ms.ToArray();
            }
            finally { k.Wipe(); }
        }

        internal static readonly byte[] RecMagic = Encoding.ASCII.GetBytes("WDREC1");

        /// <summary>Все дописанные блоки (метки WDMRK1 и восстановления WDREC1) как есть — после блока данных.</summary>
        public static List<byte[]> AppendedBlocks(byte[] payload)
        {
            var list = new List<byte[]>();
            if (payload == null) return list;
            int pos = VaultCodec.BlockLen(payload);
            while (pos + Head + 32 <= payload.Length)
            {
                byte[] magic = VaultCodec.Sub(payload, pos, 6);
                if (!Crypto.Same(magic, Magic) && !Crypto.Same(magic, RecMagic)) break;
                int ctLen = BitConverter.ToInt32(payload, pos + 6 + 1 + 4 + 16 + 32 + 16);
                int total = Head + ctLen + 32;
                if (ctLen < 16 || pos + total > payload.Length) break;
                list.Add(VaultCodec.Sub(payload, pos, total));
                pos += total;
            }
            return list;
        }

        public static bool IsMark(byte[] block) { return block.Length >= 6 && Crypto.Same(VaultCodec.Sub(block, 0, 6), Magic); }
        public static bool IsRec(byte[] block) { return block.Length >= 6 && Crypto.Same(VaultCodec.Sub(block, 0, 6), RecMagic); }

        public static bool HasMark(byte[] payload) { return AppendedBlocks(payload).Exists(IsMark); }

        /// <summary>Этот отдельный блок метки открывается этим ПИНом.</summary>
        public static bool Opens(byte[] block, string pin) { return IsMark(block) && TryOpenBlock(block, pin) != null; }

        /// <summary>Все дописанные блоки (как есть) — чтобы перенести их в другой .exe без изменения.</summary>
        public static List<byte[]> RawBlocks(byte[] payload) { return AppendedBlocks(payload); }

        /// <summary>Перебрать блоки метки и вернуть ту, что открывается этим ПИНом (или null).</summary>
        public static PinMark TryOpen(byte[] payload, string pin)
        {
            // проверяются все блоки, без раннего выхода: обычный, подставной и неверный ПИН занимают одно и то же время
            PinMark found = null;
            foreach (var b in AppendedBlocks(payload))
                if (IsMark(b)) { var m = TryOpenBlock(b, pin); if (found == null) found = m; }
            return found;
        }

        static PinMark TryOpenBlock(byte[] b, string pin)
        {
            int pos = 6;
            if (b[6] != Version) return null;
            pos = 7;
            int iterations = BitConverter.ToInt32(b, pos); pos += 4;
            if (iterations < 50000 || iterations > 10000000) return null;
            byte[] salt = VaultCodec.Sub(b, pos, 16); pos += 16;
            byte[] verifier = VaultCodec.Sub(b, pos, 32); pos += 32;
            byte[] iv = VaultCodec.Sub(b, pos, 16); pos += 16;
            int ctLen = BitConverter.ToInt32(b, pos); pos += 4;
            if (ctLen < 16 || pos + ctLen + 32 != b.Length) return null;
            var k = VaultKeys.Derive(pin, salt, iterations);
            try
            {
                if (!Crypto.Same(Verifier(k), verifier)) return null;
                byte[] mac;
                using (var h = new HMACSHA256(k.Mac)) mac = h.ComputeHash(b, 0, pos + ctLen);
                if (!Crypto.Same(mac, VaultCodec.Sub(b, pos + ctLen, 32))) return null;
                byte[] plain = Crypto.Decrypt(k.Enc, iv, VaultCodec.Sub(b, pos, ctLen));
                try { return PinMark.Deserialize(plain); }
                finally { Array.Clear(plain, 0, plain.Length); }
            }
            finally { k.Wipe(); }
        }
    }

    /// <summary>
    /// Блок восстановления (WDREC1): хранит ПИН, зашифрованный секретным словом.
    /// «Забыл ПИН» → ввод секретного слова → отсюда достаётся ПИН → обычный вход с меткой. Без слова входа нет.
    /// Формат тот же, что у блока метки.
    /// </summary>
    public static class RecCodec
    {
        const byte Version = 1;
        public const int Iterations = 200000;
        const int Head = 6 + 1 + 4 + 16 + 32 + 16 + 4;

        static byte[] Verifier(VaultKeys k)
        {
            using (var h = new HMACSHA256(k.Mac)) return h.ComputeHash(Encoding.ASCII.GetBytes("WhiteDawn-rec"));
        }

        /// <summary>Зашифровать ПИН под секретным словом.</summary>
        public static byte[] Encode(string pin, string secret)
        {
            var k = VaultKeys.Derive(secret, Crypto.Random(16), Iterations);
            try
            {
                byte[] plain = Encoding.UTF8.GetBytes(pin);
                byte[] iv = Crypto.Random(16), ct = Crypto.Encrypt(k.Enc, iv, plain);
                Array.Clear(plain, 0, plain.Length);
                var ms = new MemoryStream();
                var w = new BinaryWriter(ms);
                w.Write(MarkCodec.RecMagic); w.Write(Version); w.Write(k.Iterations); w.Write(k.Salt); w.Write(Verifier(k));
                w.Write(iv); w.Write(ct.Length); w.Write(ct);
                w.Flush();
                using (var h = new HMACSHA256(k.Mac)) w.Write(h.ComputeHash(ms.ToArray()));
                return ms.ToArray();
            }
            finally { k.Wipe(); }
        }

        /// <summary>Секретное слово верное — вернуть спрятанный ПИН (иначе null).</summary>
        public static string TryOpen(byte[] payload, string secret)
        {
            foreach (var b in MarkCodec.AppendedBlocks(payload))
            {
                if (!MarkCodec.IsRec(b)) continue;
                string pin = TryOpenBlock(b, secret);
                if (pin != null) return pin;
            }
            return null;
        }

        static string TryOpenBlock(byte[] b, string secret)
        {
            if (b[6] != Version) return null;
            int pos = 7;
            int iterations = BitConverter.ToInt32(b, pos); pos += 4;
            if (iterations < 50000 || iterations > 10000000) return null;
            byte[] salt = VaultCodec.Sub(b, pos, 16); pos += 16;
            byte[] verifier = VaultCodec.Sub(b, pos, 32); pos += 32;
            byte[] iv = VaultCodec.Sub(b, pos, 16); pos += 16;
            int ctLen = BitConverter.ToInt32(b, pos); pos += 4;
            if (ctLen < 16 || pos + ctLen + 32 != b.Length) return null;
            var k = VaultKeys.Derive(secret, salt, iterations);
            try
            {
                if (!Crypto.Same(Verifier(k), verifier)) return null;
                byte[] mac;
                using (var h = new HMACSHA256(k.Mac)) mac = h.ComputeHash(b, 0, pos + ctLen);
                if (!Crypto.Same(mac, VaultCodec.Sub(b, pos + ctLen, 32))) return null;
                byte[] plain = Crypto.Decrypt(k.Enc, iv, VaultCodec.Sub(b, pos, ctLen));
                try { return Encoding.UTF8.GetString(plain); }
                finally { Array.Clear(plain, 0, plain.Length); }
            }
            finally { k.Wipe(); }
        }
    }

    /// <summary>Чтение сейфа первой версии (файл vault.wds) — для переноса записей.</summary>
    public static class LegacyV1
    {
        public static bool IsV1(byte[] b) { return b.Length > 200 && Encoding.ASCII.GetString(b, 0, 6) == "WDSAFE" && b[6] == 1; }

        public static VaultData Read(byte[] file, string password)
        {
            int pos = 7;
            int iterations = BitConverter.ToInt32(file, pos); pos += 4;
            // поддельный файл с огромным числом итераций повесил бы программу навсегда
            if (iterations < 100000 || iterations > 10000000) throw new CorruptVaultException("Заголовок старого сейфа повреждён.");
            byte[] salt = VaultCodec.Sub(file, pos, 32); pos += 32;
            byte[] verifier = VaultCodec.Sub(file, pos, 32); pos += 32 + 32;
            byte[] iv = VaultCodec.Sub(file, pos, 16); pos += 16;
            int ctLen = BitConverter.ToInt32(file, pos); pos += 4;
            if (pos + ctLen + 32 != file.Length) throw new CorruptVaultException("Файл старого сейфа повреждён.");
            var k = VaultKeys.Derive(password, salt, iterations);
            try
            {
                if (!Crypto.Same(k.Verifier(), verifier)) throw new WrongPasswordException();
                byte[] mac;
                using (var h = new HMACSHA256(k.Mac)) mac = h.ComputeHash(file, 0, pos + ctLen);
                if (!Crypto.Same(mac, VaultCodec.Sub(file, pos + ctLen, 32))) throw new CorruptVaultException("Файл старого сейфа изменён или повреждён.");
                var r = new BinaryReader(new MemoryStream(Crypto.Decrypt(k.Enc, iv, VaultCodec.Sub(file, pos, ctLen))), Encoding.UTF8);
                r.ReadInt32();
                var d = new VaultData { AutoLockMinutes = r.ReadInt32() };
                int n = r.ReadInt32();
                for (int i = 0; i < n; i++)
                {
                    var e = new Entry();
                    e.Id = r.ReadString();
                    int kind = r.ReadInt32();
                    e.Kind = kind == 1 ? EntryKind.KeyCert : kind == 2 ? EntryKind.Note : EntryKind.Account;
                    e.Title = r.ReadString(); e["login"] = r.ReadString(); e["password"] = r.ReadString();
                    e["url"] = r.ReadString(); e["notes"] = r.ReadString();
                    e.Created = new DateTime(r.ReadInt64()); e.Modified = new DateTime(r.ReadInt64());
                    long exp = r.ReadInt64();
                    if (exp != 0) { e.Temporary = true; e.ValidTo = new DateTime(exp); }
                    if (e.Kind == EntryKind.KeyCert && e["password"].Length > 0) { e["keypass"] = e["password"]; e["password"] = ""; }
                    int fc = r.ReadInt32();
                    for (int j = 0; j < fc; j++) { string name = r.ReadString(); e.Files.Add(new Attachment { Name = name, Data = r.ReadBytes(r.ReadInt32()) }); }
                    d.Entries.Add(e);
                }
                return d;
            }
            finally { k.Wipe(); }
        }
    }

    static class Serializer
    {
        const int PayloadVersion = 2;

        public static byte[] Write(VaultData d)
        {
            var ms = new MemoryStream();
            var w = new BinaryWriter(ms, Encoding.UTF8);
            w.Write(PayloadVersion); w.Write(d.AutoLockMinutes); w.Write(d.ClipboardSeconds);
            w.Write(d.Entries.Count);
            foreach (var e in d.Entries) WriteEntry(w, e, true);
            // настройки — в конце: старые данные без этого блока читаются как раньше
            w.Write(d.Settings.Count);
            foreach (var kv in d.Settings) { w.Write(kv.Key); w.Write(kv.Value); }
            // журнал и метки удаления — ещё дальше, по тому же правилу
            w.Write(d.Journal.Count);
            foreach (var c in d.Journal) { w.Write(c.When.Ticks); w.Write(c.Device); w.Write((byte)c.Action); w.Write(c.EntryId); w.Write(c.Title); }
            w.Write(d.Deleted.Count);
            foreach (var kv in d.Deleted) { w.Write(kv.Key); w.Write(kv.Value.Ticks); }
            // корзина — ещё дальше
            w.Write(d.Trash.Count);
            foreach (var t in d.Trash) { WriteEntry(w, t.Entry, true); w.Write(t.When.Ticks); }
            w.Flush();
            return ms.ToArray();
        }

        static void WriteEntry(BinaryWriter w, Entry e, bool withModified)
        {
            w.Write(e.Id); w.Write((int)e.Kind); w.Write(e.Created.Ticks); w.Write(withModified ? e.Modified.Ticks : 0L); w.Write(e.Favorite);
            w.Write(e.F.Count);
            foreach (var kv in e.F.OrderBy(x => x.Key, StringComparer.Ordinal)) { w.Write(kv.Key); w.Write(kv.Value); }
            w.Write(e.Custom.Count);
            foreach (var c in e.Custom) { w.Write(c.Name); w.Write(c.Value); w.Write(c.Secret); }
            w.Write(e.Files.Count);
            foreach (var f in e.Files) { w.Write(f.Name); w.Write(f.Data.Length); w.Write(f.Data); }
            w.Write(e.History.Count);
            foreach (var h in e.History) w.Write(h);
        }

        /// <summary>Отпечаток содержимого записи без даты изменения: одинаковый — значит запись не менялась.</summary>
        public static string Hash(Entry e)
        {
            using (var ms = new MemoryStream())
            using (var sha = System.Security.Cryptography.SHA256.Create())
            {
                var w = new BinaryWriter(ms, Encoding.UTF8);
                WriteEntry(w, e, false);
                w.Flush();
                return Convert.ToBase64String(sha.ComputeHash(ms.ToArray()));
            }
        }

        public static VaultData Read(byte[] b)
        {
            var r = new BinaryReader(new MemoryStream(b), Encoding.UTF8);
            if (r.ReadInt32() != PayloadVersion) throw new CorruptVaultException("Неизвестная версия данных сейфа.");
            var d = new VaultData { AutoLockMinutes = r.ReadInt32(), ClipboardSeconds = r.ReadInt32() };
            int n = r.ReadInt32();
            for (int i = 0; i < n; i++) d.Entries.Add(ReadEntry(r));
            if (r.BaseStream.Position < r.BaseStream.Length)
            {
                int sc = r.ReadInt32();
                for (int k = 0; k < sc; k++) { string key = r.ReadString(); d.Settings[key] = r.ReadString(); }
            }
            if (r.BaseStream.Position < r.BaseStream.Length)
            {
                int jc = r.ReadInt32();
                for (int k = 0; k < jc; k++)
                    d.Journal.Add(new Change { When = new DateTime(r.ReadInt64()), Device = r.ReadString(), Action = (ChangeAction)r.ReadByte(), EntryId = r.ReadString(), Title = r.ReadString() });
                int dc = r.ReadInt32();
                for (int k = 0; k < dc; k++) { string id = r.ReadString(); d.Deleted[id] = new DateTime(r.ReadInt64()); }
            }
            if (r.BaseStream.Position < r.BaseStream.Length)
            {
                int tc = r.ReadInt32();
                for (int k = 0; k < tc; k++) { var e = ReadEntry(r); d.Trash.Add(new Trashed { Entry = e, When = new DateTime(r.ReadInt64()) }); }
            }
            return d;
        }

        static Entry ReadEntry(BinaryReader r)
        {
            var e = new Entry { Id = r.ReadString(), Kind = (EntryKind)r.ReadInt32(), Created = new DateTime(r.ReadInt64()),
                                Modified = new DateTime(r.ReadInt64()), Favorite = r.ReadBoolean() };
            int fc = r.ReadInt32();
            for (int k = 0; k < fc; k++) { string key = r.ReadString(); e.F[key] = r.ReadString(); }
            int cc = r.ReadInt32();
            for (int k = 0; k < cc; k++) e.Custom.Add(new CustomField { Name = r.ReadString(), Value = r.ReadString(), Secret = r.ReadBoolean() });
            int ac = r.ReadInt32();
            for (int k = 0; k < ac; k++) { string name = r.ReadString(); e.Files.Add(new Attachment { Name = name, Data = r.ReadBytes(r.ReadInt32()) }); }
            int hc = r.ReadInt32();
            for (int k = 0; k < hc; k++) e.History.Add(r.ReadString());
            return e;
        }
    }

    public static class Crypto
    {
        public static byte[] Random(int n)
        {
            var b = new byte[n];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }

        public static int RandomInt(int maxExclusive)
        {
            uint limit = uint.MaxValue - (uint.MaxValue % (uint)maxExclusive);
            while (true)
            {
                uint v = BitConverter.ToUInt32(Random(4), 0);
                if (v < limit) return (int)(v % (uint)maxExclusive);
            }
        }

        public static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        static Aes NewAes(byte[] key, byte[] iv)
        {
            var aes = Aes.Create();
            aes.KeySize = 256; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7; aes.Key = key; aes.IV = iv;
            return aes;
        }

        public static byte[] Encrypt(byte[] key, byte[] iv, byte[] plain)
        {
            using (var a = NewAes(key, iv)) using (var t = a.CreateEncryptor()) return t.TransformFinalBlock(plain, 0, plain.Length);
        }

        public static byte[] Decrypt(byte[] key, byte[] iv, byte[] ct)
        {
            using (var a = NewAes(key, iv)) using (var t = a.CreateDecryptor()) return t.TransformFinalBlock(ct, 0, ct.Length);
        }

        public static string Sha256Hex(byte[] data)
        {
            using (var s = SHA256.Create()) return BitConverter.ToString(s.ComputeHash(data)).Replace("-", ":");
        }

        public const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ", UpperAll = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        public const string Lower = "abcdefghijkmnopqrstuvwxyz", LowerAll = "abcdefghijklmnopqrstuvwxyz";
        public const string Digits = "23456789", DigitsAll = "0123456789";
        public const string Symbols = "!@#$%^&*()-_=+[]{};:,.?";

        public static string Generate(int length, bool upper, bool lower, bool digits, bool symbols, bool noLookAlike)
        {
            var groups = new List<string>();
            if (upper) groups.Add(noLookAlike ? Upper : UpperAll);
            if (lower) groups.Add(noLookAlike ? Lower : LowerAll);
            if (digits) groups.Add(noLookAlike ? Digits : DigitsAll);
            if (symbols) groups.Add(Symbols);
            if (groups.Count == 0) groups.Add(noLookAlike ? Lower : LowerAll);
            string all = string.Concat(groups);
            var chars = new char[Math.Max(length, groups.Count)];
            for (int i = 0; i < chars.Length; i++)
                chars[i] = i < groups.Count ? groups[i][RandomInt(groups[i].Length)] : all[RandomInt(all.Length)];
            for (int i = chars.Length - 1; i > 0; i--) { int j = RandomInt(i + 1); char t = chars[i]; chars[i] = chars[j]; chars[j] = t; }
            return new string(chars);
        }

        public static int Strength(string p)
        {
            if (string.IsNullOrEmpty(p)) return 0;
            double bits = EffectiveBits(p);
            return bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
        }

        /// <summary>Мастер-пароль слабее этого не принимается: ≈ годы подбора на ферме видеокарт при PBKDF2 600 000.</summary>
        public const double MasterMinBits = 60;

        static readonly string[] Common =
        {
            "password", "passw", "pass", "qwerty", "admin", "welcome", "iloveyou", "letmein", "monkey", "dragon", "master", "login",
            "love", "abc", "football", "baseball", "sunshine", "princess", "secret", "whitedawn", "safe", "test", "user", "hello",
            "пароль", "сейф", "привет", "любовь", "секрет", "админ", "qazwsx", "zaq1", "1q2w3e", "asdf", "zxcv", "ytrewq",
        };
        static readonly string[] Rows = { "1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю", "abcdefghijklmnopqrstuvwxyz", "абвгдеёжзийклмнопрстуфхцчшщъыьэюя" };

        /// <summary>
        /// Оценка силы пароля в битах, которую не обмануть длиной: повтор (aaaa), последовательность (1234, abcd, qwerty, йцукен),
        /// год (1990) и распространённое слово (password, пароль, admin…) считаются почти одним символом.
        /// </summary>
        public static double EffectiveBits(string p)
        {
            if (string.IsNullOrEmpty(p)) return 0;
            bool lo = false, up = false, di = false, sy = false, clo = false, cup = false;
            foreach (char c in p)
            {
                bool cyr = c >= 'А' && c <= 'я' || c == 'ё' || c == 'Ё';
                if (cyr) { if (char.IsUpper(c)) cup = true; else clo = true; }
                else if (c >= 'a' && c <= 'z') lo = true; else if (c >= 'A' && c <= 'Z') up = true; else if (char.IsDigit(c)) di = true; else sy = true;
            }
            int pool = (lo ? 26 : 0) + (up ? 26 : 0) + (di ? 10 : 0) + (sy ? 33 : 0) + (clo ? 33 : 0) + (cup ? 33 : 0);
            string s = p.ToLowerInvariant();
            double units = 0;
            int i = 0;
            while (i < s.Length)
            {
                int take = 1; double cost = 1;
                foreach (var w in Common)                                   // распространённое слово
                    if (w.Length >= 3 && string.CompareOrdinal(s, i, w, 0, w.Length) == 0 && w.Length > take) { take = w.Length; cost = 1.5; }
                if (i + 4 <= s.Length && (s.Substring(i, 2) == "19" || s.Substring(i, 2) == "20") && char.IsDigit(s[i + 2]) && char.IsDigit(s[i + 3]) && take < 4)
                { take = 4; cost = 1; }                                      // год
                int run = 1; while (i + run < s.Length && s[i + run] == s[i]) run++;
                if (run >= 3 && run > take) { take = run; cost = 1; }        // повтор
                int seq = SequenceLength(s, i);
                if (seq >= 3 && seq > take) { take = seq; cost = 1; }        // последовательность / ряд клавиатуры
                units += cost;
                i += take;
            }
            return units * Math.Log(Math.Max(pool, 2), 2);
        }

        static int SequenceLength(string s, int i)
        {
            int best = 1;
            for (int dir = -1; dir <= 1; dir += 2)                          // 1234 / 4321, abcd / dcba
            {
                int n = 1; while (i + n < s.Length && s[i + n] - s[i + n - 1] == dir) n++;
                best = Math.Max(best, n);
            }
            foreach (var row in Rows)                                       // qwerty, йцукен — и задом наперёд
                foreach (var r in new[] { row, new string(row.Reverse().ToArray()) })
                {
                    int at = r.IndexOf(s[i]);
                    if (at < 0) continue;
                    int n = 1; while (i + n < s.Length && at + n < r.Length && s[i + n] == r[at + n]) n++;
                    best = Math.Max(best, n);
                }
            return best;
        }

        /// <summary>Годится ли мастер-пароль. null — годится; иначе — что не так и как сделать надёжнее.</summary>
        public static string MasterProblem(string p)
        {
            const string how = "\n\nНадёжно и запоминается: 4–5 случайных слов через пробел (например, «облако ручка трамвай синий лимон») " +
                               "или 14+ символов из букв разного регистра, цифр и знаков.";
            if (string.IsNullOrEmpty(p) || p.Length < 12) return "Мастер-пароль должен быть не короче 12 символов." + how;
            if (p.Distinct().Count() < 6) return "В пароле слишком мало разных символов." + how;
            if (EffectiveBits(p) < MasterMinBits)
                return "Пароль слишком простой: повторы, последовательности (1234, qwerty, йцукен), годы и популярные слова " +
                       "подбираются первыми — при краже файла такой пароль найдут быстро." + how;
            return null;
        }
    }

    /// <summary>Одноразовые коды 2FA (TOTP, RFC 6238) — как в Google Authenticator.</summary>
    public static class Totp
    {
        public static readonly string[] Algorithms = { "SHA1", "SHA256", "SHA512" };

        /// <summary>Secret — ключ Base32 без пробелов; Label — имя из ссылки otpauth (сервис:аккаунт), Issuer — сервис.</summary>
        public class Params { public byte[] Key; public int Digits = 6, Period = 30; public string Algorithm = "SHA1", Secret = "", Label = "", Issuer = ""; }

        /// <summary>
        /// Ключ 2FA в тексте файла: ссылка otpauth://totp/…, ключ после слов «secret», «ключ», «key», ключ группами по 4 (как показывает Google)
        /// или длинная строка из A–Z и 2–7. Каждый кандидат проверяется Parse; null — не найден.
        /// </summary>
        public static string FindInText(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            text = text.Replace("\\/", "/");   // JSON пишет / как \/
            var ic = System.Text.RegularExpressions.RegexOptions.IgnoreCase;
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"otpauth://totp/[^\s""'<>]+", ic))
            {
                string u = System.Net.WebUtility.HtmlDecode(m.Value);
                if (Parse(u) != null) return u;
            }
            string[] patterns =
            {
                @"(?:secret|ключ|key|seed)[^A-Za-z0-9\r\n]{1,6}([A-Za-z2-7]{4}(?:[ -][A-Za-z2-7]{4}){3,}|[A-Za-z2-7]{16,}=*)",
                @"(?<![A-Za-z0-9])([A-Za-z2-7]{4}(?: [A-Za-z2-7]{4}){3,})(?![A-Za-z0-9])",
                @"(?<![A-Za-z0-9])([A-Z2-7]{16,}=*)(?![A-Za-z0-9])",
            };
            for (int i = 0; i < patterns.Length; i++)
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, patterns[i], i == 0 ? ic : System.Text.RegularExpressions.RegexOptions.None))
                {
                    string k = m.Groups[1].Value.Replace(" ", "").Replace("-", "").ToUpperInvariant();
                    var p = Parse(k);
                    if (p != null && p.Key.Length >= 10) return k;
                }
            return null;
        }

        /// <summary>
        /// Резервные коды 2FA из файла (Google «1234 5678», GitHub «a1b2c-3d4e5», просто цифры): строки, где один код, можно с номером «1.».
        /// Нужно не меньше 4 таких строк и цифры в каждом коде. Коды — по одному в строке; null — не найдены.
        /// </summary>
        public static string FindBackupCodes(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            // 1) построчно: «код» или «3. код»; номер помогает вернуть порядок, если OCR прочитал колонки вперемешку
            var lines = new List<KeyValuePair<int, string>>();
            foreach (string line in text.Replace("\r", "").Split('\n'))
            {
                var m = System.Text.RegularExpressions.Regex.Match(line, @"^\s*(?:(\S{1,3})\s?[.)]\s*)?([A-Za-z0-9]{4,6}[- ][A-Za-z0-9]{4,6}|[A-Za-z0-9]{6,12})\s*$");
                if (!m.Success) continue;
                string c = m.Groups[2].Value;
                if (!c.Any(char.IsDigit) || lines.Any(x => x.Value == c)) continue;
                int n;
                // OCR путает цифры номера с похожими буквами: «з.» вместо «3.»
                string num = m.Groups[1].Value.Replace('з', '3').Replace('З', '3').Replace('О', '0').Replace('о', '0').Replace('O', '0').Replace('б', '6');
                lines.Add(new KeyValuePair<int, string>(int.TryParse(num, out n) ? n : -1, c));
            }
            if (lines.Count > 0 && lines.All(x => x.Key > 0) && lines.Select(x => x.Key).Distinct().Count() == lines.Count)
                lines = lines.OrderBy(x => x.Key).ToList();
            var byLine = lines.Select(x => x.Value).ToList();
            // 2) по всему тексту: коды в несколько колонок одной строкой («1. 1234 5678   2. 2345 6789»)
            var spread = new List<string>();
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text,
                         @"(?<![A-Za-z0-9])(\d{4}[ -]\d{4}|[a-z0-9]{5}-[a-z0-9]{5}|\d{8})(?![A-Za-z0-9])"))
                if (m.Value.Any(char.IsDigit) && !spread.Contains(m.Value)) spread.Add(m.Value);
            var codes = spread.Count > byLine.Count ? spread : byLine;
            return codes.Count >= 4 ? string.Join("\n", codes) : null;
        }

        /// <summary>Ключ Base32 или ссылка otpauth://totp/… → параметры; null — не ключ (или HOTP, неизвестный алгоритм).</summary>
        public static Params Parse(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            s = s.Trim();
            var p = new Params();
            string secret = s;
            if (s.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
            {
                // otpauth://hotp/ — коды по счётчику, не по времени: такие не поддерживаем, чтобы не показывать неверные коды
                if (!s.StartsWith("otpauth://totp/", StringComparison.OrdinalIgnoreCase)) return null;
                int q = s.IndexOf('?');
                if (q < 0) return null;
                try { p.Label = Uri.UnescapeDataString(s.Substring(15, q - 15)); } catch { p.Label = ""; }
                secret = null;
                foreach (string part in s.Substring(q + 1).Split('&'))
                {
                    int eq = part.IndexOf('=');
                    if (eq < 0) continue;
                    string k = part.Substring(0, eq).ToLowerInvariant(), v;
                    try { v = Uri.UnescapeDataString(part.Substring(eq + 1)); } catch { return null; }
                    int n;
                    if (k == "secret") secret = v;
                    else if (k == "issuer") p.Issuer = v;
                    else if (k == "digits") { if (int.TryParse(v, out n) && n >= 6 && n <= 8) p.Digits = n; else return null; }
                    else if (k == "period") { if (int.TryParse(v, out n) && n >= 10 && n <= 300) p.Period = n; else return null; }
                    else if (k == "algorithm")
                    {
                        p.Algorithm = v.ToUpperInvariant().Replace("-", "");
                        if (Array.IndexOf(Algorithms, p.Algorithm) < 0) return null;
                    }
                }
                if (secret == null) return null;
            }
            p.Key = Base32(secret);
            if (p.Key == null || p.Key.Length < 5) return null;
            p.Secret = secret.ToUpperInvariant().Replace(" ", "").Replace("-", "").TrimEnd('=');
            return p;
        }

        /// <summary>
        /// Значение поля «2FA» из параметров, введённых вручную: при обычных настройках (SHA1, 6 цифр, 30 с) — просто ключ,
        /// иначе — ссылка otpauth://totp/, как в QR-коде. null — ключ или параметры неверны.
        /// </summary>
        public static string Build(string secret, string algorithm, int digits, int period, string label)
        {
            if (secret == null) return null;
            secret = secret.ToUpperInvariant().Replace(" ", "").Replace("-", "").TrimEnd('=');
            algorithm = (algorithm ?? "SHA1").ToUpperInvariant().Replace("-", "");
            if (Array.IndexOf(Algorithms, algorithm) < 0 || digits < 6 || digits > 8 || period < 10 || period > 300) return null;
            var key = Base32(secret);
            if (key == null || key.Length < 5) return null;
            if (algorithm == "SHA1" && digits == 6 && period == 30) return secret;
            string name = Uri.EscapeDataString(string.IsNullOrWhiteSpace(label) ? "2FA" : label.Trim()).Replace("%3A", ":");
            return "otpauth://totp/" + name + "?secret=" + secret + "&algorithm=" + algorithm +
                   "&digits=" + digits.ToString(CultureInfo.InvariantCulture) + "&period=" + period.ToString(CultureInfo.InvariantCulture);
        }

        public static byte[] Base32(string s)
        {
            const string abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var bytes = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (char ch in s.ToUpperInvariant())
            {
                if (ch == ' ' || ch == '-' || ch == '=') continue;
                int v = abc.IndexOf(ch);
                if (v < 0) return null;
                buffer = (buffer << 5) | v; bits += 5;
                if (bits >= 8) { bytes.Add((byte)(buffer >> (bits - 8))); bits -= 8; }
            }
            return bytes.ToArray();
        }

        public static string Code(Params p, DateTime utc)
        {
            long counter = (long)Math.Floor((utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds) / p.Period;
            byte[] msg = BitConverter.GetBytes(counter);
            if (BitConverter.IsLittleEndian) Array.Reverse(msg);
            HMAC h = p.Algorithm == "SHA256" ? (HMAC)new HMACSHA256(p.Key) : p.Algorithm == "SHA512" ? (HMAC)new HMACSHA512(p.Key) : new HMACSHA1(p.Key);
            byte[] hash;
            using (h) hash = h.ComputeHash(msg);
            int o = hash[hash.Length - 1] & 0x0F;
            int bin = ((hash[o] & 0x7F) << 24) | (hash[o + 1] << 16) | (hash[o + 2] << 8) | hash[o + 3];
            int mod = (int)Math.Pow(10, p.Digits);
            return (bin % mod).ToString(CultureInfo.InvariantCulture).PadLeft(p.Digits, '0');
        }

        public static int SecondsLeft(Params p, DateTime utc)
        {
            long s = (long)Math.Floor((utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);
            return p.Period - (int)(s % p.Period);
        }

        public static string Pretty(string code)
        {
            return code.Length == 6 ? code.Substring(0, 3) + " " + code.Substring(3) : code.Length == 8 ? code.Substring(0, 4) + " " + code.Substring(4) : code;
        }
    }

    /// <summary>Заполнение записи из файла сертификата: .cer/.crt/.pem/.der или .pfx/.p12/.jks (PKCS#12) с паролем.</summary>
    public static class CertImport
    {
        public static bool NeedsPassword(string path)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            return ext == ".pfx" || ext == ".p12" || ext == ".jks" || ext == ".keystore";
        }

        public static X509Certificate2 Load(byte[] bytes, string password)
        {
            string text = Encoding.ASCII.GetString(bytes);
            int b = text.IndexOf("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal);
            if (b >= 0)
            {
                int e = text.IndexOf("-----END CERTIFICATE-----", b, StringComparison.Ordinal);
                string body = text.Substring(b + 27, e - b - 27);
                return new X509Certificate2(Convert.FromBase64String(body));
            }
            if (password == null) return new X509Certificate2(bytes);
            var col = new X509Certificate2Collection();
            col.Import(bytes, password, X509KeyStorageFlags.EphemeralKeySet);
            X509Certificate2 pick = null;
            foreach (X509Certificate2 c in col) if (c.HasPrivateKey) pick = c;
            return pick ?? (col.Count > 0 ? col[0] : null);
        }

        public static void Fill(Entry e, X509Certificate2 c)
        {
            e["subject"] = c.GetNameInfo(X509NameType.SimpleName, false);
            if (e["subject"].Length == 0) e["subject"] = c.Subject;
            e["issuer"] = c.GetNameInfo(X509NameType.SimpleName, true);
            e["fingerprint"] = Crypto.Sha256Hex(c.RawData);
            var sb = new StringBuilder("-----BEGIN CERTIFICATE-----\r\n");
            string b64 = Convert.ToBase64String(c.RawData);
            for (int i = 0; i < b64.Length; i += 64) sb.Append(b64.Substring(i, Math.Min(64, b64.Length - i))).Append("\r\n");
            e["publickey"] = sb.Append("-----END CERTIFICATE-----").ToString();
            e.Temporary = true;
            e.ValidFrom = c.NotBefore;
            e.ValidTo = c.NotAfter;
            if (e.Title.Length == 0) e.Title = e["subject"];
        }
    }
}
