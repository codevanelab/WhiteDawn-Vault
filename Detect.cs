// WhiteDawn Vault — умное распознавание: что за файл, что за текст. Ключи, сертификаты, токены, 2FA, Wi-Fi,
// логины и пароли из текстовых заметок (pass.txt и т.п.), медиафайлы. Ничего не теряется: что не разобрано — в заметку.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace WhiteDawnSafe
{
    public enum MediaType { Image, Video, Audio, Pdf, Office, Text, Json, Archive, Other }

    public static class FileKinds
    {
        static readonly Dictionary<string, MediaType> ext = new Dictionary<string, MediaType>();

        static FileKinds()
        {
            Add(MediaType.Image, ".png .jpg .jpeg .jfif .gif .bmp .webp .tif .tiff .ico .heic .svg");
            Add(MediaType.Video, ".mp4 .mov .avi .mkv .wmv .webm .m4v .3gp .mpg .mpeg");
            Add(MediaType.Audio, ".mp3 .wav .flac .m4a .aac .ogg .wma .opus .amr");
            Add(MediaType.Pdf, ".pdf");
            Add(MediaType.Office, ".doc .docx .xls .xlsx .ppt .pptx .odt .ods .rtf");
            Add(MediaType.Json, ".json");
            Add(MediaType.Text, ".txt .md .log .csv .ini .cfg .conf .xml .yml .yaml .env .sql .ps1 .py .cs .js .ts .html .htm .css .sh .bat .cmd .pem .pub .key .asc .crt .cer");
            Add(MediaType.Archive, ".zip .7z .rar .tar .gz");
        }

        static void Add(MediaType t, string list) { foreach (var e in list.Split(' ')) ext[e] = t; }

        public static MediaType Of(string name)
        {
            MediaType t;
            return ext.TryGetValue(Path.GetExtension(name).ToLowerInvariant(), out t) ? t : MediaType.Other;
        }

        public static string Label(MediaType t)
        {
            switch (t)
            {
                case MediaType.Image: return "Картинка";
                case MediaType.Video: return "Видео";
                case MediaType.Audio: return "Аудио";
                case MediaType.Pdf: return "PDF-документ";
                case MediaType.Office: return "Документ";
                case MediaType.Text: return "Текст";
                case MediaType.Json: return "JSON";
                case MediaType.Archive: return "Архив";
                default: return "Файл";
            }
        }

        /// <summary>Подраздел «Медиафайлов»: Фото, Видео, Аудио, Документы, Другое.</summary>
        public static string Group(MediaType t)
        {
            switch (t)
            {
                case MediaType.Image: return "Фото";
                case MediaType.Video: return "Видео";
                case MediaType.Audio: return "Аудио";
                case MediaType.Pdf: case MediaType.Office: case MediaType.Text: case MediaType.Json: return "Документы";
                default: return "Другое";
            }
        }

        public static bool LooksText(byte[] b)
        {
            if (b.Length == 0 || b.Length > 2000000) return false;
            int n = Math.Min(b.Length, 8000), bad = 0;
            for (int i = 0; i < n; i++) { byte c = b[i]; if (c == 0) return false; if (c < 9 || (c > 13 && c < 32)) bad++; }
            return bad * 50 < n;
        }

        public static string ReadText(byte[] b)
        {
            if (b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) return Encoding.UTF8.GetString(b, 3, b.Length - 3);
            if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
            try { return new UTF8Encoding(false, true).GetString(b); }
            catch { return Encoding.GetEncoding(1251).GetString(b); }   // старые русские блокноты
        }
    }

    /// <summary>Найденная запись для просмотра перед импортом.</summary>
    public class Found
    {
        public Entry Entry;
        public string What, Source;
        public bool Selected = true, Duplicate;
    }

    public static class Smart
    {
        // ───── известные токены и ключи API
        static readonly string[][] TokenPatterns =
        {
            new[] { @"\bgithub_pat_[A-Za-z0-9_]{40,}", "GitHub" }, new[] { @"\bgh[pousr]_[A-Za-z0-9]{30,}", "GitHub" },
            new[] { @"\bglpat-[A-Za-z0-9_\-]{20,}", "GitLab" }, new[] { @"\bsk-ant-[A-Za-z0-9_\-]{20,}", "Anthropic" },
            new[] { @"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}", "OpenAI" }, new[] { @"\bAKIA[0-9A-Z]{16}\b", "AWS" },
            new[] { @"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API" }, new[] { @"\bxox[abposr]-[A-Za-z0-9\-]{10,}", "Slack" },
            new[] { @"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b", "Telegram-бот" }, new[] { @"\bnpm_[A-Za-z0-9]{36}\b", "npm" },
            new[] { @"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", "SendGrid" }, new[] { @"\b[sr]k_live_[A-Za-z0-9]{20,}", "Stripe" },
            new[] { @"\bhf_[A-Za-z0-9]{30,}", "Hugging Face" }, new[] { @"\bdop_v1_[a-f0-9]{64}\b", "DigitalOcean" },
            new[] { @"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "JWT-токен" },
        };

        static readonly string[][] MailDomains =
        {
            new[] { "gmail.com googlemail.com", "Gmail" }, new[] { "proton.me protonmail.com pm.me", "Proton Mail" },
            new[] { "tuta.io tutanota.com tutanota.de tuta.com tutamail.com keemail.me", "Tuta Mail" },
            new[] { "outlook.com hotmail.com live.com msn.com", "Outlook" }, new[] { "yandex.ru yandex.kz ya.ru yandex.com", "Яндекс Почта" },
            new[] { "mail.ru bk.ru inbox.ru list.ru internet.ru", "Mail.ru" }, new[] { "icloud.com me.com mac.com", "iCloud Mail" },
        };

        public static string MailServiceForAddress(string email)
        {
            int at = email.LastIndexOf('@');
            if (at < 0) return "";
            string d = email.Substring(at + 1).ToLowerInvariant();
            foreach (var m in MailDomains) if (m[0].Split(' ').Contains(d)) return m[1];
            return "";
        }

        static readonly Regex Email = new Regex(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", RegexOptions.Compiled);
        static readonly Regex Url = new Regex(@"\bhttps?://[^\s""'<>]+", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        static readonly Regex Domain = new Regex(@"\b(?:[a-z0-9\-]+\.)+(?:com|ru|kz|net|org|io|gg|me|app|dev|gov|edu|co|uk|de|tv|info|biz|pro|xyz|online|store|shop|site|su|ua|by|uz|cc|ai)\b", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        static readonly Regex Phone = new Regex(@"(?<!\d)\+?[78]?[\s\-(]*\d{3}[\s\-)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}(?!\d)", RegexOptions.Compiled);
        static readonly Regex Base32 = new Regex(@"^(?:[A-Z2-7]{4}\s?){4,}[A-Z2-7]*=*$", RegexOptions.Compiled);

        static readonly string[][] Labels =
        {
            new[] { "login", @"логин|login|user(?:name)?|юзер|ник(?:нейм)?|nick(?:name)?|аккаунт|account|учётк\w*|учетк\w*|id" },
            new[] { "password", @"пароль|парол|пасс|pass(?:word)?|pwd|pw|пасворд" },
            new[] { "email", @"почта|e-?mail|mail|мыло|емейл|имейл" },
            new[] { "phone", @"телефон|тел|phone|номер|моб\w*" },
            new[] { "totp", @"2fa|totp|otp|секрет\w*|secret|ключ 2fa|google auth\w*|аутентиф\w*" },
            new[] { "recovery", @"резервн\w*(?: код\w*)?|backup(?: codes?)?|recovery(?: codes?)?|коды восстановления" },
            new[] { "url", @"сайт|site|url|ссылка|link|адрес" },
            new[] { "token", @"api[ _-]?key|apikey|token|токен|ключ api|access[ _-]?key" },
            new[] { "secretword", @"кодовое слово|секретный вопрос|ответ|answer|pin|пин(?:-?код)?|cvv|кодовое" },
        };

        static readonly Regex LabelLine = new Regex(@"^\s*(?<label>[^:=\-–—]{1,30}?)\s*[:=\-–—]+\s*(?<value>.+?)\s*$", RegexOptions.Compiled);
        static readonly Regex LabelOnly = new Regex(@"^\s*(?<label>[^:=\-–—]{1,30}?)\s*[:=\-–—]+\s*$", RegexOptions.Compiled);

        static string LabelKind(string label)
        {
            string l = label.Trim().ToLowerInvariant();
            foreach (var p in Labels) if (Regex.IsMatch(l, "^(?:" + p[1] + ")$")) return p[0];
            return null;
        }

        static string Cap(string s) { return s.Length == 0 ? s : char.ToUpper(s[0]) + s.Substring(1); }

        static bool LooksPassword(string s)
        {
            if (s.Length < 4 || s.Length > 80 || s.Contains(" ")) return false;
            if (Email.IsMatch(s) || Url.IsMatch(s)) return false;
            return true;
        }

        static bool LooksLogin(string s)
        {
            return s.Length >= 2 && s.Length <= 64 && !s.Contains(" ") && !Url.IsMatch(s);
        }

        // ───── разбор текста
        public static List<Found> FromText(string text, string source, string group)
        {
            var result = new List<Found>();
            text = text.Replace("\r\n", "\n").Replace('\r', '\n');

            // ключи и сертификаты блоками PEM
            foreach (Match m in Regex.Matches(text, @"-----BEGIN ([A-Z0-9 ]+)-----[\s\S]+?-----END \1-----"))
            {
                var f = FromPem(m.Value, source);
                if (f != null) result.Add(f);
                text = text.Replace(m.Value, "");
            }
            // ссылки otpauth://
            foreach (Match m in Regex.Matches(text, @"otpauth://[^\s""'<>]+"))
            {
                result.Add(FromOtpauth(m.Value, source));
                text = text.Replace(m.Value, "");
            }
            // токены известных сервисов
            foreach (var p in TokenPatterns)
                foreach (Match m in Regex.Matches(text, p[0]))
                {
                    if (result.Any(r => r.Entry["token"] == m.Value)) continue;
                    var e = new Entry { Kind = EntryKind.KeyCert, Title = p[1] + " — токен" };
                    e["keytype"] = Kinds.KeyTypes[5]; e["token"] = m.Value;
                    string line = LineOf(text, m.Index);
                    if (line.Trim() != m.Value) e["notes"] = line.Trim();
                    result.Add(new Found { Entry = e, What = "Токен " + p[1], Source = source });
                    text = text.Replace(line, "");
                }
            // .env: KEY=VALUE строками
            var envLines = text.Split('\n').Where(l => Regex.IsMatch(l, @"^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+")).ToList();
            if (envLines.Count >= 2 && envLines.Count * 2 >= text.Split('\n').Count(l => l.Trim().Length > 0))
            {
                var e = new Entry { Kind = EntryKind.KeyCert, Title = Lang.T("Настройки ") + Path.GetFileName(source) + (group != null ? " · " + group : "") };
                e["keytype"] = Kinds.KeyTypes[5];
                foreach (var l in envLines)
                {
                    int eq = l.IndexOf('=');
                    string k = l.Substring(0, eq).Trim(), v = l.Substring(eq + 1).Trim().Trim('"', '\'');
                    bool secret = Regex.IsMatch(k, "KEY|TOKEN|SECRET|PASS|PWD", RegexOptions.IgnoreCase);
                    e.Custom.Add(new CustomField { Name = k, Value = v, Secret = secret });
                }
                result.Add(new Found { Entry = e, What = "Настройки .env: " + envLines.Count + " значений", Source = source });
                return result;
            }

            // блоки, разделённые пустыми строками
            var blocks = new List<List<string>>();
            var cur = new List<string>();
            foreach (var raw in text.Split('\n'))
            {
                string l = raw.TrimEnd();
                if (l.Trim().Length == 0 || Regex.IsMatch(l, @"^\s*[-=_*#]{3,}\s*$")) { if (cur.Count > 0) blocks.Add(cur); cur = new List<string>(); continue; }
                cur.Add(l);
            }
            if (cur.Count > 0) blocks.Add(cur);

            foreach (var b in blocks)
            {
                // список «логин:пароль» построчно
                var combos = b.Select(ParseCombo).ToList();
                if (b.Count >= 2 && combos.All(c => c != null))
                {
                    int i = 0;
                    foreach (var c in combos) result.Add(Account(c[0], c[1], null, group, source, ++i));
                    continue;
                }
                var f = ParseBlock(b, group, source);
                if (f != null) result.Add(f);
            }
            return result;
        }

        static string LineOf(string text, int index)
        {
            int s = text.LastIndexOf('\n', Math.Max(0, index - 1)) + 1, e = text.IndexOf('\n', index);
            return text.Substring(s, (e < 0 ? text.Length : e) - s);
        }

        /// <summary>«логин:пароль», «почта | пароль», «логин пароль».</summary>
        static string[] ParseCombo(string line)
        {
            string l = line.Trim();
            if (LabelLine.IsMatch(l) && LabelKind(LabelLine.Match(l).Groups["label"].Value) != null) return null;
            foreach (var sep in new[] { " | ", "|", " ; ", ";", ":", " / ", "\t", " - ", " " })
            {
                int i = l.IndexOf(sep, StringComparison.Ordinal);
                if (i <= 0) continue;
                if (sep == ":" && (l.StartsWith("http", StringComparison.OrdinalIgnoreCase))) continue;
                string a = l.Substring(0, i).Trim(), p = l.Substring(i + sep.Length).Trim();
                bool leftMail = Email.IsMatch(a) && a == Email.Match(a).Value;
                // «регистратор: ps.kz» — это метка и значение, а не логин:пароль
                if (sep == ":" && i + 1 < l.Length && l[i + 1] == ' ' && !leftMail) continue;
                if ((sep == " " || sep == " - ") && !leftMail) continue;
                if (p.Contains(sep.Trim()) && sep != ":" && sep.Trim().Length > 0) continue;
                if (LooksLogin(a) && LooksPassword(p) && (Email.IsMatch(a) || a.Length >= 3)) return new[] { a, p };
            }
            return null;
        }

        static Found Account(string login, string password, string url, string group, string source, int index)
        {
            bool mail = Email.IsMatch(login) && login.Trim() == Email.Match(login).Value;
            string service = mail ? MailServiceForAddress(login) : "";
            bool mailGroup = group != null && Regex.IsMatch(group, "mail|почт", RegexOptions.IgnoreCase);
            var e = new Entry { Kind = (mail && (service.Length > 0 || mailGroup)) ? EntryKind.Email : EntryKind.Account };
            if (e.Kind == EntryKind.Email)
            {
                e["email"] = login; e["service"] = service;
                var preset = Kinds.MailPresets.FirstOrDefault(p => p[0] == service);
                if (preset != null) e["url"] = preset[1];
                e.Title = login.Substring(0, login.IndexOf('@'));
            }
            else
            {
                if (mail) e["email"] = login; else e["login"] = login;
                e.Title = group ?? (url != null ? HostName(url) : login);
            }
            e["password"] = password;
            if (url != null && e["url"].Length == 0) e["url"] = url;
            return new Found { Entry = e, What = e.Kind == EntryKind.Email ? "Почта " + (service.Length > 0 ? service : "") : "Аккаунт", Source = source };
        }

        static string HostName(string url)
        {
            var m = Domain.Match(url);
            if (!m.Success) return url;
            var parts = m.Value.ToLowerInvariant().Split('.');
            string main = parts.Length >= 2 ? parts[parts.Length - 2] : parts[0];
            return main.Length > 0 ? char.ToUpper(main[0]) + main.Substring(1) : main;
        }

        static Found ParseBlock(List<string> lines, string group, string source)
        {
            var e = new Entry();
            var notes = new List<string>();
            string title = null, url = null;
            var recovery = new List<string>();
            bool inRecovery = false;
            foreach (var raw in lines)
            {
                string l = raw.Trim();
                var lo = LabelOnly.Match(l);
                if (lo.Success && LabelKind(lo.Groups["label"].Value) == "recovery") { inRecovery = true; continue; }
                var lm = LabelLine.Match(l);
                string kind = lm.Success ? LabelKind(lm.Groups["label"].Value) : null;
                // «kira@mail.ru : пароль» — почта и пароль
                if (lm.Success && kind == null && e["password"].Length == 0)
                {
                    string lab = lm.Groups["label"].Value.Trim(), val = lm.Groups["value"].Value.Trim();
                    if (Email.IsMatch(lab) && Email.Match(lab).Value == lab && LooksPassword(val))
                    {
                        e["email"] = lab; e["password"] = val;
                        continue;
                    }
                }
                // «discord: myname / DiscPass99» — название и пара логин/пароль
                if (lm.Success && kind == null && e["password"].Length == 0)
                {
                    var inner = ParseCombo(lm.Groups["value"].Value);
                    if (inner != null)
                    {
                        if (title == null) title = lm.Groups["label"].Value.Trim();
                        if (Email.IsMatch(inner[0])) e["email"] = inner[0]; else e["login"] = inner[0];
                        e["password"] = inner[1];
                        continue;
                    }
                }
                // неизвестная метка — отдельным полем, ничего не теряем
                if (lm.Success && kind == null && !Url.IsMatch(l) && lm.Groups["label"].Value.Trim().Length >= 3 && (e.F.Count > 0 || title != null))
                {
                    e.Custom.Add(new CustomField { Name = Cap(lm.Groups["label"].Value.Trim()), Value = lm.Groups["value"].Value.Trim() });
                    continue;
                }
                if (kind != null)
                {
                    string v = lm.Groups["value"].Value.Trim();
                    inRecovery = kind == "recovery";
                    if (kind == "recovery") { if (v.Length > 0) recovery.Add(v); continue; }
                    if (kind == "url") { url = v; continue; }
                    if (kind == "secretword") { e.Custom.Add(new CustomField { Name = lm.Groups["label"].Value.Trim(), Value = v, Secret = true }); continue; }
                    if (kind == "totp") { e["totp"] = v.Replace(" ", ""); continue; }
                    if (kind == "token") { e["token"] = v; continue; }
                    if (kind == "login" && Email.IsMatch(v) && e["email"].Length == 0) { e["email"] = v; continue; }
                    if (e[kind].Length == 0) e[kind] = v; else notes.Add(l);
                    continue;
                }
                if (inRecovery && Regex.IsMatch(l, @"^[\w\- ]{4,20}$")) { recovery.Add(l); continue; }
                inRecovery = false;
                var combo = ParseCombo(l);
                if (combo != null && e["password"].Length == 0)
                {
                    if (Email.IsMatch(combo[0])) e["email"] = combo[0]; else e["login"] = combo[0];
                    e["password"] = combo[1];
                    continue;
                }
                var um = Url.Match(l);
                if (um.Success && url == null) { url = um.Value; if (l != um.Value) notes.Add(l); continue; }
                var em = Email.Match(l);
                if (em.Success && l == em.Value && e["email"].Length == 0) { e["email"] = em.Value; continue; }
                var ph = Phone.Match(l);
                if (ph.Success && ph.Value.Trim() == l && e["phone"].Length == 0) { e["phone"] = l; continue; }
                if (Base32.IsMatch(l.ToUpperInvariant()) && Totp.Parse(l) != null && e["totp"].Length == 0 && l.Replace(" ", "").Length >= 16) { e["totp"] = l.Replace(" ", ""); continue; }
                if (title == null && l.Length <= 40 && !l.Contains("@") && notes.Count == 0 && e.F.Count == 0) { title = l.TrimEnd(':', ' ', '-'); continue; }
                notes.Add(l);
            }
            if (url == null && title != null && Domain.IsMatch(title)) url = Domain.Match(title).Value;
            if (title != null && Domain.IsMatch(title) && Domain.Match(title).Value.Length == title.Length && !title.Contains("/")) title = HostName(title);
            if (recovery.Count > 0) e["recovery"] = string.Join("\n", recovery);
            bool hasCreds = e["password"].Length > 0 || e["login"].Length > 0 || e["email"].Length > 0 || e["totp"].Length > 0 ||
                            (title != null && (e["phone"].Length > 0 || e.Custom.Any(c => c.Secret)));
            if (e["token"].Length > 0 && !hasCreds)
            {
                e.Kind = EntryKind.KeyCert; e["keytype"] = Kinds.KeyTypes[5];
                e.Title = title ?? group ?? "Токен";
                if (url != null) e["url"] = url;
                if (notes.Count > 0) e["notes"] = string.Join("\n", notes);
                return new Found { Entry = e, What = "Токен / ключ API", Source = source };
            }
            if (!hasCreds)
            {
                if (notes.Count == 0 && title == null) return null;
                var n = new Entry { Kind = EntryKind.Note, Title = title ?? group ?? Path.GetFileNameWithoutExtension(source) };
                n["notes"] = string.Join("\n", lines);
                return new Found { Entry = n, What = "Заметка (не распознано — сохранён весь текст)", Source = source };
            }
            if (e["token"].Length > 0) { e.Custom.Add(new CustomField { Name = "Токен", Value = e["token"], Secret = true }); e["token"] = ""; }
            string email = e["email"];
            string service = email.Length > 0 ? MailServiceForAddress(email) : "";
            bool mailGroup = group != null && Regex.IsMatch(group, "mail|почт", RegexOptions.IgnoreCase);
            bool isMail = email.Length > 0 && e["login"].Length == 0 && (service.Length > 0 && (title == null || Regex.IsMatch(title, "mail|почт|gmail|proton|tuta|outlook|яндекс|yandex", RegexOptions.IgnoreCase)) || mailGroup);
            if (isMail)
            {
                e.Kind = EntryKind.Email;
                e["service"] = service;
                var preset = Kinds.MailPresets.FirstOrDefault(p => p[0] == service);
                e["url"] = url ?? (preset != null ? preset[1] : "");
                e.Title = title != null && !Kinds.MailPresets.Any(p => p[0].Equals(title, StringComparison.OrdinalIgnoreCase)) ? title : email.Substring(0, email.IndexOf('@'));
            }
            else
            {
                e.Kind = EntryKind.Account;
                if (url != null) e["url"] = url;
                e.Title = title ?? group ?? (url != null ? HostName(url) : e["login"].Length > 0 ? e["login"] : email);
            }
            if (e["totp"].Length > 0 && Totp.Parse(e["totp"]) == null) { notes.Add("2FA: " + e["totp"]); e["totp"] = ""; }
            if (notes.Count > 0) e["notes"] = string.Join("\n", notes);
            var what = new List<string>();
            if (e["login"].Length > 0 || e["email"].Length > 0) what.Add("логин");
            if (e["password"].Length > 0) what.Add("пароль");
            if (e["totp"].Length > 0) what.Add("2FA");
            if (e["recovery"].Length > 0) what.Add("резервные коды");
            if (e.Custom.Count > 0) what.Add("доп. поля");
            return new Found { Entry = e, What = (isMail ? "Почта" : "Аккаунт") + ": " + string.Join(", ", what), Source = source };
        }

        // ───── ключи, сертификаты, 2FA
        static Found FromPem(string pem, string source)
        {
            string head = Regex.Match(pem, "-----BEGIN ([A-Z0-9 ]+)-----").Groups[1].Value;
            var e = new Entry { Kind = EntryKind.KeyCert };
            string name = Path.GetFileName(source ?? "");
            if (head == "CERTIFICATE")
            {
                try { CertImport.Fill(e, CertImport.Load(Encoding.ASCII.GetBytes(pem), null)); }
                catch { e["publickey"] = pem; }
                e["keytype"] = Kinds.KeyTypes[0];
                if (e.Title.Length == 0) e.Title = name;
                return new Found { Entry = e, What = "Сертификат " + e["subject"], Source = source };
            }
            if (head.StartsWith("PGP"))
            {
                e["keytype"] = Kinds.KeyTypes[4];
                if (head.Contains("PRIVATE")) e["privatekey"] = pem; else e["publickey"] = pem;
                e.Title = Lang.T("PGP-ключ ") + name;
                return new Found { Entry = e, What = head.Contains("PRIVATE") ? "PGP-ключ (закрытый)" : "PGP-ключ (открытый)", Source = source };
            }
            if (head.Contains("PRIVATE KEY"))
            {
                bool ssh = head.Contains("OPENSSH") || name.StartsWith("id_", StringComparison.OrdinalIgnoreCase);
                e["keytype"] = ssh ? Kinds.KeyTypes[3] : Kinds.KeyTypes[0];
                e["privatekey"] = pem;
                if (pem.Contains("ENCRYPTED")) e["notes"] = "Ключ зашифрован — нужна парольная фраза.";
                e.Title = (ssh ? "SSH-ключ " : "Закрытый ключ ") + name;
                return new Found { Entry = e, What = ssh ? "SSH-ключ (закрытый)" : "Закрытый ключ", Source = source };
            }
            if (head.Contains("PUBLIC KEY"))
            {
                e["keytype"] = Kinds.KeyTypes[7]; e["publickey"] = pem; e.Title = Lang.T("Открытый ключ ") + name;
                return new Found { Entry = e, What = "Открытый ключ", Source = source };
            }
            return null;
        }

        public static Found FromSshPublic(string line, string source)
        {
            var p = line.Trim().Split(new[] { ' ' }, 3, StringSplitOptions.RemoveEmptyEntries);
            var e = new Entry { Kind = EntryKind.KeyCert };
            e["keytype"] = Kinds.KeyTypes[3];
            e["publickey"] = line.Trim();
            try
            {
                using (var sha = SHA256.Create())
                    e["fingerprint"] = "SHA256:" + Convert.ToBase64String(sha.ComputeHash(Convert.FromBase64String(p[1]))).TrimEnd('=');
            }
            catch { }
            if (p.Length > 2) e["alias"] = p[2];
            e.Title = Lang.T("SSH-ключ ") + (p.Length > 2 ? p[2] : Path.GetFileName(source ?? ""));
            return new Found { Entry = e, What = "SSH-ключ (открытый, " + p[0] + ")", Source = source };
        }

        public static Found FromOtpauth(string uri, string source)
        {
            var e = new Entry { Kind = EntryKind.Account };
            e["totp"] = uri;
            string label = "";
            try
            {
                int s = uri.IndexOf("totp/", StringComparison.OrdinalIgnoreCase);
                int q = uri.IndexOf('?');
                if (s >= 0 && q > s) label = Uri.UnescapeDataString(uri.Substring(s + 5, q - s - 5));
            }
            catch { }
            var issuer = Regex.Match(uri, @"[?&]issuer=([^&]+)");
            string iss = issuer.Success ? Uri.UnescapeDataString(issuer.Groups[1].Value) : (label.Contains(":") ? label.Substring(0, label.IndexOf(':')) : "");
            string account = label.Contains(":") ? label.Substring(label.IndexOf(':') + 1) : label;
            if (Email.IsMatch(account))
            {
                string svc = MailServiceForAddress(account);
                e["email"] = account;
                if (svc.Length > 0 || Regex.IsMatch(iss, "google|gmail|proton|tuta|outlook|microsoft|yandex|mail", RegexOptions.IgnoreCase))
                {
                    e.Kind = EntryKind.Email;
                    e["service"] = svc;
                    var preset = Kinds.MailPresets.FirstOrDefault(x => x[0] == svc);
                    if (preset != null) e["url"] = preset[1];
                    e.Title = account.Substring(0, account.IndexOf('@'));
                }
            }
            else if (account.Length > 0) e["login"] = account;
            if (e.Title.Length == 0) e.Title = iss.Length > 0 ? iss : account.Length > 0 ? account : "2FA";
            return new Found { Entry = e, What = "2FA (коды подтверждения) " + iss, Source = source };
        }

        /// <summary>Содержимое QR-кода → запись: 2FA, Wi-Fi, ссылка или текст.</summary>
        public static Found FromQrText(string qr, string source)
        {
            if (qr.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) return FromOtpauth(qr, source);
            if (qr.StartsWith("otpauth-migration://", StringComparison.OrdinalIgnoreCase))
            {
                var n = new Entry { Kind = EntryKind.Note, Title = Lang.T("Экспорт Google Authenticator") };
                n["notes"] = qr;
                return new Found { Entry = n, What = "Экспорт Google Authenticator (сохранён как заметка)", Source = source };
            }
            if (qr.StartsWith("WIFI:", StringComparison.OrdinalIgnoreCase))
            {
                Func<string, string> field = k =>
                {
                    var m = Regex.Match(qr, @"[:;]" + k + @":((?:\\.|[^;])*)");
                    return m.Success ? Regex.Replace(m.Groups[1].Value, @"\\(.)", "$1") : "";
                };
                var e = new Entry { Kind = EntryKind.Account, Title = "Wi-Fi " + field("S") };
                e["login"] = field("S"); e["password"] = field("P");
                e["notes"] = "Сеть Wi-Fi, защита: " + (field("T").Length > 0 ? field("T") : "нет");
                return new Found { Entry = e, What = "Wi-Fi сеть и пароль", Source = source };
            }
            var t = FromText(qr, source, null);
            if (t.Count > 0 && t[0].Entry.Kind != EntryKind.Note) return t[0];
            var note = new Entry { Kind = EntryKind.Note, Title = Url.IsMatch(qr) ? "Ссылка из QR" : "Текст из QR" };
            note["notes"] = qr;
            if (Url.IsMatch(qr)) note.Custom.Add(new CustomField { Name = "Ссылка", Value = Url.Match(qr).Value });
            return new Found { Entry = note, What = "Текст из QR-кода", Source = source };
        }

        // ───── файл и папка
        /// <summary>Один файл → найденные записи. askPassword — пароль для .pfx/.p12/.jks (null — пропустить).</summary>
        public static List<Found> FromFile(string name, byte[] data, Func<string, string> askPassword, string group, bool scanQr = true)
        {
            var list = new List<Found>();
            string ext = Path.GetExtension(name).ToLowerInvariant();
            var type = FileKinds.Of(name);
            string source = name;

            if (CertImport.NeedsPassword(name) || ext == ".cer" || ext == ".crt" || ext == ".der")
            {
                var e = new Entry { Kind = EntryKind.KeyCert };
                string pwd = CertImport.NeedsPassword(name) && askPassword != null ? askPassword(Path.GetFileName(name)) : null;
                try
                {
                    var cert = CertImport.Load(data, CertImport.NeedsPassword(name) ? (pwd ?? "") : null);
                    if (cert != null)
                    {
                        CertImport.Fill(e, cert);
                        e["keytype"] = ext == ".jks" || ext == ".keystore" ? Kinds.KeyTypes[2] : Kinds.KeyTypes[0];
                        if (pwd != null) e["keypass"] = pwd;
                    }
                }
                catch { e.Title = Path.GetFileName(name); e["notes"] = "Не удалось прочитать (нужен пароль?) — файл сохранён."; }
                if (e.Title.Length == 0) e.Title = Path.GetFileName(name);
                e.Files.Add(new Attachment { Name = Path.GetFileName(name), Data = data });
                list.Add(new Found { Entry = e, What = "Сертификат / ключ " + ext, Source = source });
                return list;
            }

            if (type == MediaType.Image && scanQr && data.Length <= 8 * 1024 * 1024)
            {
                string qr = null;
                try { qr = Imaging.ScanQr(data); } catch { }
                if (qr != null && (qr.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase) || qr.StartsWith("WIFI:", StringComparison.OrdinalIgnoreCase)))
                {
                    var f = FromQrText(qr, source);
                    f.Entry.Files.Add(new Attachment { Name = Path.GetFileName(name), Data = data });
                    f.What = "QR-код → " + f.What;
                    list.Add(f);
                    return list;
                }
            }

            if (type != MediaType.Image && type != MediaType.Video && type != MediaType.Audio && FileKinds.LooksText(data))
            {
                string text = FileKinds.ReadText(data);
                string trimmed = text.Trim();
                if (Regex.IsMatch(trimmed, @"^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-ssh-\S+) [A-Za-z0-9+/=]+"))
                {
                    list.Add(FromSshPublic(trimmed.Split('\n')[0], source));
                    return list;
                }
                if (trimmed.StartsWith("PuTTY-User-Key-File"))
                {
                    var e = new Entry { Kind = EntryKind.KeyCert, Title = Lang.T("SSH-ключ PuTTY ") + Path.GetFileName(name) };
                    e["keytype"] = Kinds.KeyTypes[3]; e["privatekey"] = text;
                    list.Add(new Found { Entry = e, What = "SSH-ключ PuTTY (.ppk)", Source = source });
                    return list;
                }
                if (type == MediaType.Json && Regex.IsMatch(text, "\"type\"\\s*:\\s*\"service_account\""))
                {
                    var e = new Entry { Kind = EntryKind.KeyCert, Title = "Google service account " + Regex.Match(text, "\"project_id\"\\s*:\\s*\"([^\"]+)\"").Groups[1].Value };
                    e["keytype"] = Kinds.KeyTypes[5];
                    e["clientid"] = Regex.Match(text, "\"client_email\"\\s*:\\s*\"([^\"]+)\"").Groups[1].Value;
                    e.Files.Add(new Attachment { Name = Path.GetFileName(name), Data = data });
                    list.Add(new Found { Entry = e, What = "Ключ сервисного аккаунта Google (JSON)", Source = source });
                    return list;
                }
                var found = FromText(text, source, group);
                bool credsLike = found.Any(f => f.Entry.Kind != EntryKind.Note);
                if (credsLike || type == MediaType.Text && Path.GetExtension(name) != ".json")
                {
                    list.AddRange(found.Where(f => f.Entry.Kind != EntryKind.Note || credsLike || found.Count <= 3));
                    if (list.Count > 0) return list;
                }
            }

            // всё остальное — медиафайл / документ
            var m = new Entry { Kind = EntryKind.Media, Title = Path.GetFileNameWithoutExtension(name) };
            m.Files.Add(new Attachment { Name = Path.GetFileName(name), Data = data });
            list.Add(new Found { Entry = m, What = FileKinds.Label(type) + " · " + Size(data.Length), Source = source });
            return list;
        }

        public static string Size(long n) { return n < 1024 ? n + " Б" : n < 1048576 ? (n / 1024) + " КБ" : (n / 1048576.0).ToString("0.0") + " МБ"; }

        /// <summary>
        /// Папка целиком: подпапки верхнего уровня — группы (arena, mail, funpay…).
        /// Картинки и медиа одной папки собираются в одну запись «Медиафайлы».
        /// </summary>
        public static List<Found> FromFolder(string root, Func<string, string> askPassword, Action<string> progress, bool keepSources)
        {
            var result = new List<Found>();
            var files = Directory.GetFiles(root, "*", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
            var media = new Dictionary<string, Entry>();
            Entry sources = null;
            int i = 0;
            foreach (var path in files)
            {
                i++;
                if (progress != null) progress("Разбираю " + i + " из " + files.Count + ": " + Path.GetFileName(path));
                var info = new FileInfo(path);
                if (info.Length > 50L * 1024 * 1024) { result.Add(Skipped(path, root, "больше 50 МБ — пропущен")); continue; }
                if (info.Length == 0) continue;
                string rel = path.Substring(root.Length).TrimStart('\\', '/');
                string dir = Path.GetDirectoryName(rel);
                string group = dir.Length > 0 ? dir.Split('\\', '/')[0] : null;
                byte[] data = File.ReadAllBytes(path);
                var type = FileKinds.Of(path);
                bool small = data.Length <= 2 * 1024 * 1024;
                var found = FromFile(path, data, askPassword, group, small);
                foreach (var f in found)
                {
                    f.Source = rel;
                    if (f.Entry.Kind == EntryKind.Media)
                    {
                        // медиа одной папки — одной записью
                        string key = dir.Length > 0 ? dir : "(корень)";
                        Entry m;
                        if (!media.TryGetValue(key, out m))
                        {
                            m = new Entry { Kind = EntryKind.Media, Title = dir.Length > 0 ? Path.GetFileName(dir) : Path.GetFileName(root) };
                            if (dir.Length > 0) m["notes"] = "Папка: " + dir;
                            media[key] = m;
                            result.Add(new Found { Entry = m, Source = dir.Length > 0 ? dir : "." });
                        }
                        m.Files.AddRange(f.Entry.Files);
                    }
                    else result.Add(f);
                }
                // исходные текстовые файлы с паролями — вложениями одной заметки, чтобы ничего не потерялось
                if (keepSources && type == MediaType.Text && found.Any(f => f.Entry.Kind != EntryKind.Media))
                {
                    if (sources == null)
                    {
                        sources = new Entry { Kind = EntryKind.Note, Title = Lang.T("Исходные файлы импорта ") + DateTime.Now.ToString("dd.MM.yyyy") };
                        sources["notes"] = "Оригиналы файлов, из которых сделан импорт. На случай, если что-то разобралось неточно.";
                    }
                    sources.Files.Add(new Attachment { Name = rel.Replace('\\', '_').Replace('/', '_'), Data = data });
                }
            }
            if (sources != null) result.Add(new Found { Entry = sources, What = "Копии исходных файлов: " + sources.Files.Count, Source = "все текстовые файлы" });
            result = Merge(result);
            foreach (var f in result.Where(f => f.Entry.Kind == EntryKind.Media && f.What == null))
                f.What = "Медиафайлы: " + f.Entry.Files.Count + " шт · " + Size(f.Entry.Files.Sum(x => (long)x.Data.Length));
            return result;
        }

        static Found Skipped(string path, string root, string why)
        {
            var e = new Entry { Kind = EntryKind.Note, Title = Path.GetFileName(path) };
            e["notes"] = "Не импортирован: " + why;
            return new Found { Entry = e, What = "Пропущен: " + why, Source = path.Substring(root.Length).TrimStart('\\'), Selected = false };
        }

        /// <summary>Один и тот же аккаунт из разных файлов (пароль из .txt + 2FA со скриншота) — склеиваем в одну запись.</summary>
        public static List<Found> Merge(List<Found> list)
        {
            var result = new List<Found>();
            foreach (var f in list)
            {
                var e = f.Entry;
                Found twin = null;
                if (e.Kind == EntryKind.Account || e.Kind == EntryKind.Email)
                    twin = result.FirstOrDefault(g =>
                    {
                        var x = g.Entry;
                        if (x.Kind != e.Kind || !x.Title.Equals(e.Title, StringComparison.CurrentCultureIgnoreCase)) return false;
                        string a = x["login"] + x["email"], b = e["login"] + e["email"];
                        if (a.Length > 0 && b.Length > 0 && !a.Equals(b, StringComparison.OrdinalIgnoreCase)) return false;
                        return !(x["password"].Length > 0 && e["password"].Length > 0 && x["password"] != e["password"]);
                    });
                if (twin == null) { result.Add(f); continue; }
                foreach (var kv in e.F) if (twin.Entry[kv.Key].Length == 0) twin.Entry[kv.Key] = kv.Value;
                twin.Entry.Files.AddRange(e.Files);
                twin.Entry.Custom.AddRange(e.Custom);
                twin.What = (twin.What ?? "") + " + " + (f.What ?? "");
                twin.Source = twin.Source + " + " + f.Source;
            }
            return result;
        }

        /// <summary>Отмечаем то, что уже есть в сейфе (то же название, логин и пароль).</summary>
        public static void MarkDuplicates(List<Found> found, VaultData data)
        {
            foreach (var f in found)
            {
                var e = f.Entry;
                if (e.Kind == EntryKind.Media || e.Kind == EntryKind.Note) continue;
                if (data.Entries.Any(x => x.Kind == e.Kind && x.Title == e.Title && x["login"] == e["login"] && x["email"] == e["email"] && x["password"] == e["password"]))
                { f.Duplicate = true; f.Selected = false; }
            }
        }
    }
}
