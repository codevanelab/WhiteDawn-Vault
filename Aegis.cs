// WhiteDawn Vault — перенос 2FA из Aegis (Android): файл экспорта aegis-export-*.json, открытый или зашифрованный паролем Aegis.
// Формат Aegis: {"version":1,"header":{"slots":[…],"params":{nonce,tag}},"db":…}; в зашифрованном db — base64 AES-256-GCM,
// ключ базы лежит в слоте-пароле (type 1), зашифрованный ключом scrypt(пароль, salt, n, r, p). Без библиотек: scrypt и GCM — здесь.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WhiteDawnSafe
{
    public class AegisException : Exception { public AegisException(string m) : base(m) { } }

    public static class Aegis
    {
        /// <summary>Запись 2FA из Aegis. Value — готовое значение поля «2FA» (ключ или otpauth); null — такой тип/параметры не поддерживаются (Problem — почему).</summary>
        public class Item { public string Issuer = "", Name = "", Note = "", Type = "", Secret = "", Algo = "SHA1", Value, Problem; public int Digits = 6, Period = 30; }

        /// <summary>Что будет с записью: Target — куда (существующая или новая), Skip — почему не переносится (null — переносится).</summary>
        public class Planned { public Item Item; public Entry Target; public bool IsNew; public string Skip; }

        /// <summary>Похоже на экспорт Aegis (JSON с header и db).</summary>
        public static bool Looks(byte[] file)
        {
            if (file == null || file.Length < 20 || file.Length > 20000000) return false;
            try
            {
                var root = Json.Parse(Encoding.UTF8.GetString(file)) as Dictionary<string, object>;
                return root != null && root.ContainsKey("header") && root.ContainsKey("db");
            }
            catch { return false; }
        }

        /// <summary>Зашифрован ли экспорт (нужен пароль Aegis).</summary>
        public static bool Encrypted(byte[] file)
        {
            var root = Root(file);
            return root["db"] is string;
        }

        /// <summary>Записи из файла. password — пароль Aegis (для зашифрованного экспорта), иначе null.</summary>
        public static List<Item> Read(byte[] file, string password)
        {
            var root = Root(file);
            Dictionary<string, object> db;
            if (root["db"] is string)
            {
                if (string.IsNullOrEmpty(password)) throw new AegisException("Экспорт Aegis зашифрован — нужен пароль Aegis.");
                var header = root["header"] as Dictionary<string, object>;
                var slots = header != null ? header.Get("slots") as List<object> : null;
                var prm = header != null ? header.Get("params") as Dictionary<string, object> : null;
                if (slots == null || prm == null) throw new AegisException("Заголовок экспорта Aegis повреждён.");
                byte[] master = null;
                bool anyPassword = false;
                foreach (var so in slots)
                {
                    var s = so as Dictionary<string, object>;
                    if (s == null || Num(s.Get("type")) != 1) continue;   // 1 — пароль; биометрия (2) с ПК не открывается
                    anyPassword = true;
                    var kp = s.Get("key_params") as Dictionary<string, object>;
                    int n = Num(s.Get("n")), r = Num(s.Get("r")), p = Num(s.Get("p"));
                    if (kp == null || n < 2 || n > (1 << 22) || (n & (n - 1)) != 0 || r < 1 || r > 32 || p < 1 || p > 16) continue;
                    byte[] key = Scrypt.Derive(Encoding.UTF8.GetBytes(password), Hex(s.Get("salt") as string), n, r, p, 32);
                    master = Gcm.Open(key, Hex(kp.Get("nonce") as string), Hex(s.Get("key") as string), Hex(kp.Get("tag") as string));
                    Array.Clear(key, 0, key.Length);
                    if (master != null) break;
                }
                if (!anyPassword) throw new AegisException("Этот экспорт открывается только отпечатком пальца. В Aegis задайте пароль хранилища и экспортируйте снова.");
                if (master == null) throw new AegisException("Неверный пароль Aegis.");
                byte[] plain = Gcm.Open(master, Hex(prm.Get("nonce") as string), Convert.FromBase64String((string)root["db"]), Hex(prm.Get("tag") as string));
                Array.Clear(master, 0, master.Length);
                if (plain == null) throw new AegisException("Пароль подошёл, но данные экспорта Aegis повреждены.");
                db = Json.Parse(Encoding.UTF8.GetString(plain)) as Dictionary<string, object>;
            }
            else db = root["db"] as Dictionary<string, object>;
            var entries = db != null ? db.Get("entries") as List<object> : null;
            if (entries == null) throw new AegisException("В файле Aegis нет записей.");

            var list = new List<Item>();
            foreach (var eo in entries)
            {
                var e = eo as Dictionary<string, object>;
                if (e == null) continue;
                var info = e.Get("info") as Dictionary<string, object> ?? new Dictionary<string, object>();
                var it = new Item
                {
                    Type = ((e.Get("type") as string) ?? "").ToLowerInvariant(), Issuer = ((e.Get("issuer") as string) ?? "").Trim(),
                    Name = ((e.Get("name") as string) ?? "").Trim(), Note = ((e.Get("note") as string) ?? "").Trim(),
                    Secret = ((info.Get("secret") as string) ?? "").Trim(), Algo = ((info.Get("algo") as string) ?? "SHA1").ToUpperInvariant(),
                    Digits = info.ContainsKey("digits") ? Num(info["digits"]) : 6, Period = info.ContainsKey("period") ? Num(info["period"]) : 30,
                };
                if (it.Type != "totp") it.Problem = it.Type == "hotp" ? "коды по счётчику (HOTP) не поддерживаются" : it.Type == "steam" ? "Steam Guard не поддерживается" : "тип «" + it.Type + "» не поддерживается";
                else
                {
                    string label = it.Issuer.Length > 0 && it.Name.Length > 0 ? it.Issuer + ":" + it.Name : it.Issuer + it.Name;
                    it.Value = Totp.Build(it.Secret, it.Algo, it.Digits, it.Period, label);
                    if (it.Value == null) it.Problem = "параметры не поддерживаются (" + it.Algo + ", " + it.Digits + " цифр, " + it.Period + " с)";
                }
                list.Add(it);
            }
            return list;
        }

        /// <summary>
        /// Куда переносить: ключ уже есть — пропуск; одна подходящая запись без 2FA (сервис совпадает с названием/сайтом/почтовым сервисом,
        /// а имя из Aegis, если есть, — с логином или почтой) — в неё; иначе — новая запись «Аккаунт».
        /// </summary>
        public static List<Planned> Plan(VaultData d, List<Item> items)
        {
            var plan = new List<Planned>();
            var taken = new HashSet<Entry>();
            foreach (var it in items)
            {
                var pl = new Planned { Item = it };
                plan.Add(pl);
                if (it.Value == null) { pl.Skip = it.Problem; continue; }
                string secret = Totp.Parse(it.Value).Secret;
                var have = d.Entries.FirstOrDefault(e => { var p = Totp.Parse(e["totp"]); return p != null && p.Secret == secret; });
                if (have != null) { pl.Skip = "уже есть в «" + have.Title + "»"; pl.Target = have; continue; }
                var free = d.Entries.Where(e => !taken.Contains(e) && e["totp"].Trim().Length == 0 &&
                                                (e.Kind == EntryKind.Account || e.Kind == EntryKind.Email) && SameService(e, it.Issuer)).ToList();
                var byName = it.Name.Length == 0 ? free : free.Where(e => Eq(e["login"], it.Name) || Eq(e["email"], it.Name)).ToList();
                var target = byName.Count == 1 ? byName[0] : byName.Count == 0 && free.Count == 1 && it.Name.Length == 0 ? free[0] : null;
                if (target != null) { pl.Target = target; taken.Add(target); continue; }
                var n = new Entry { Kind = EntryKind.Account, Title = it.Issuer.Length > 0 ? it.Issuer : it.Name.Length > 0 ? it.Name : "2FA" };
                if (it.Name.Length > 0) { if (it.Name.Contains("@")) n["email"] = it.Name; else n["login"] = it.Name; }
                if (it.Note.Length > 0) n["notes"] = it.Note;
                pl.Target = n; pl.IsNew = true;
            }
            return plan;
        }

        /// <summary>Перенести отмеченное: ключ в поле «2FA», новые записи — в сейф. Возвращает, сколько записей изменено/добавлено.</summary>
        public static int Apply(VaultData d, IEnumerable<Planned> chosen)
        {
            int n = 0;
            foreach (var pl in chosen)
            {
                if (pl.Skip != null || pl.Target == null) continue;
                pl.Target["totp"] = pl.Item.Value;
                pl.Target.Modified = DateTime.Now;
                if (pl.IsNew) { pl.Target.Created = DateTime.Now; d.Entries.Add(pl.Target); }
                n++;
            }
            return n;
        }

        /// <summary>Запись Aegis подходит к записи сейфа: тот же сервис и (если в Aegis есть имя) тот же логин или почта.</summary>
        public static bool Matches(Entry e, Item it)
        {
            return SameService(e, it.Issuer) && (it.Name.Length == 0 || Eq(e["login"], it.Name) || Eq(e["email"], it.Name));
        }

        static bool SameService(Entry e, string issuer)
        {
            string i = Norm(issuer);
            if (i.Length < 2) return false;
            foreach (var s in new[] { e.Title, e["url"], e["service"], e.Kind == EntryKind.Email ? Mail.ServiceOf(e) : "" })
            {
                string v = Norm(s);
                if (v.Length >= 2 && (v.Contains(i) || i.Contains(v))) return true;
            }
            return false;
        }

        static string Norm(string s) { return new string((s ?? "").ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray()); }
        static bool Eq(string a, string b) { return a.Trim().Length > 0 && string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase); }

        static Dictionary<string, object> Root(byte[] file)
        {
            Dictionary<string, object> root;
            try { root = Json.Parse(Encoding.UTF8.GetString(file)) as Dictionary<string, object>; }
            catch { throw new AegisException("Это не файл экспорта Aegis (JSON не читается)."); }
            if (root == null || !root.ContainsKey("header") || !root.ContainsKey("db")) throw new AegisException("Это не файл экспорта Aegis.");
            return root;
        }

        static object Get(this Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) ? v : null; }
        static int Num(object o) { return o is double ? (int)(double)o : 0; }

        static byte[] Hex(string s)
        {
            if (s == null || s.Length % 2 != 0) throw new AegisException("Заголовок экспорта Aegis повреждён.");
            var b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = byte.Parse(s.Substring(2 * i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return b;
        }
    }

    /// <summary>Небольшой разбор JSON: объект → Dictionary, массив → List, число → double, строка, true/false, null.</summary>
    public static class Json
    {
        public static object Parse(string s)
        {
            int i = 0;
            var v = Value(s, ref i);
            Ws(s, ref i);
            if (i != s.Length) throw new FormatException("лишнее после JSON");
            return v;
        }

        static void Ws(string s, ref int i) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; }

        static object Value(string s, ref int i)
        {
            Ws(s, ref i);
            if (i >= s.Length) throw new FormatException("JSON оборван");
            char c = s[i];
            if (c == '{')
            {
                var d = new Dictionary<string, object>();
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Ws(s, ref i);
                    string k = Str(s, ref i);
                    Ws(s, ref i);
                    if (i >= s.Length || s[i] != ':') throw new FormatException("нет :");
                    i++;
                    d[k] = Value(s, ref i);
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == '}') { i++; return d; }
                    throw new FormatException("нет }");
                }
            }
            if (c == '[')
            {
                var l = new List<object>();
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    l.Add(Value(s, ref i));
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == ']') { i++; return l; }
                    throw new FormatException("нет ]");
                }
            }
            if (c == '"') return Str(s, ref i);
            if (s.Substring(i).StartsWith("true")) { i += 4; return true; }
            if (s.Substring(i).StartsWith("false")) { i += 5; return false; }
            if (s.Substring(i).StartsWith("null")) { i += 4; return null; }
            int st = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (st == i) throw new FormatException("неизвестное значение");
            return double.Parse(s.Substring(st, i - st), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        static string Str(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("нет строки");
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != (char)92) { sb.Append(c); continue; }   // 92 — обратная косая черта
                char e = s[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 't': sb.Append('\t'); break;
                    case 'r': sb.Append('\r'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u': sb.Append((char)int.Parse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture)); i += 4; break;
                    default: sb.Append(e); break;   // кавычка, косая черта, обратная косая черта
                }
            }
            throw new FormatException("строка не закрыта");
        }
    }

    /// <summary>scrypt (RFC 7914) — ключ из пароля Aegis.</summary>
    public static class Scrypt
    {
        public static byte[] Derive(byte[] password, byte[] salt, int n, int r, int p, int dkLen)
        {
            byte[] b = Pbkdf2(password, salt, p * 128 * r);
            var x = new uint[32 * r];
            var v = new uint[32 * r * n];
            for (int i = 0; i < p; i++)
            {
                int off = i * 128 * r;
                for (int k = 0; k < 32 * r; k++) x[k] = BitConverter.ToUInt32(b, off + 4 * k);
                for (int j = 0; j < n; j++) { Array.Copy(x, 0, v, j * 32 * r, 32 * r); BlockMix(x, r); }
                for (int j = 0; j < n; j++)
                {
                    int idx = (int)(x[(2 * r - 1) * 16] & (uint)(n - 1));
                    for (int k = 0; k < 32 * r; k++) x[k] ^= v[idx * 32 * r + k];
                    BlockMix(x, r);
                }
                for (int k = 0; k < 32 * r; k++) { var w = BitConverter.GetBytes(x[k]); Buffer.BlockCopy(w, 0, b, off + 4 * k, 4); }
            }
            Array.Clear(v, 0, v.Length);
            return Pbkdf2(password, b, dkLen);
        }

        static void BlockMix(uint[] b, int r)
        {
            var x = new uint[16];
            var y = new uint[32 * r];
            Array.Copy(b, (2 * r - 1) * 16, x, 0, 16);
            for (int i = 0; i < 2 * r; i++)
            {
                for (int k = 0; k < 16; k++) x[k] ^= b[i * 16 + k];
                Salsa8(x);
                Array.Copy(x, 0, y, (i % 2 == 0 ? i / 2 : r + i / 2) * 16, 16);
            }
            Array.Copy(y, b, 32 * r);
        }

        static uint R(uint a, int c) { return (a << c) | (a >> (32 - c)); }

        static void Salsa8(uint[] b)
        {
            var x = (uint[])b.Clone();
            for (int i = 0; i < 8; i += 2)
            {
                x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9); x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
                x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9); x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
                x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9); x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
                x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9); x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
                x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9); x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18);
                x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9); x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18);
                x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9); x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
                x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9); x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
            }
            for (int i = 0; i < 16; i++) b[i] += x[i];
        }

        /// <summary>PBKDF2-HMAC-SHA256 с одной итерацией (так в scrypt); соль любой длины.</summary>
        static byte[] Pbkdf2(byte[] password, byte[] salt, int dkLen)
        {
            var result = new byte[dkLen];
            using (var h = new HMACSHA256(password))
            {
                var block = new byte[salt.Length + 4];
                Buffer.BlockCopy(salt, 0, block, 0, salt.Length);
                for (int i = 1, pos = 0; pos < dkLen; i++)
                {
                    block[salt.Length] = (byte)(i >> 24); block[salt.Length + 1] = (byte)(i >> 16);
                    block[salt.Length + 2] = (byte)(i >> 8); block[salt.Length + 3] = (byte)i;
                    byte[] t = h.ComputeHash(block);
                    int n = Math.Min(t.Length, dkLen - pos);
                    Buffer.BlockCopy(t, 0, result, pos, n);
                    pos += n;
                }
            }
            return result;
        }
    }

    /// <summary>AES-GCM (NIST SP 800-38D), nonce 12 байт, тег 16 байт, без доп. данных — как в Aegis. В .NET Framework своего нет.</summary>
    public static class Gcm
    {
        /// <summary>Расшифровать и проверить тег; null — ключ неверный или данные изменены.</summary>
        public static byte[] Open(byte[] key, byte[] nonce, byte[] ct, byte[] tag)
        {
            if (nonce.Length != 12 || tag.Length != 16) return null;
            using (var aes = Ecb(key))
            {
                byte[] expect = Tag(aes, nonce, ct);
                if (!Crypto.Same(expect, tag)) return null;
                return Ctr(aes, nonce, ct);
            }
        }

        /// <summary>Зашифровать (для проверок): шифротекст и тег.</summary>
        public static byte[] Seal(byte[] key, byte[] nonce, byte[] plain, out byte[] tag)
        {
            using (var aes = Ecb(key))
            {
                byte[] ct = Ctr(aes, nonce, plain);
                tag = Tag(aes, nonce, ct);
                return ct;
            }
        }

        static ICryptoTransform Ecb(byte[] key)
        {
            var a = Aes.Create();
            a.Mode = CipherMode.ECB; a.Padding = PaddingMode.None; a.Key = key;
            return a.CreateEncryptor();
        }

        static byte[] Block(ICryptoTransform aes, byte[] b) { var o = new byte[16]; aes.TransformBlock(b, 0, 16, o, 0); return o; }

        static byte[] Counter(byte[] nonce, uint n)
        {
            var c = new byte[16];
            Buffer.BlockCopy(nonce, 0, c, 0, 12);
            c[12] = (byte)(n >> 24); c[13] = (byte)(n >> 16); c[14] = (byte)(n >> 8); c[15] = (byte)n;
            return c;
        }

        static byte[] Ctr(ICryptoTransform aes, byte[] nonce, byte[] input)
        {
            var o = new byte[input.Length];
            for (int i = 0; i < input.Length; i += 16)
            {
                byte[] ks = Block(aes, Counter(nonce, (uint)(i / 16 + 2)));   // счётчик 1 — для тега, данные с 2
                for (int k = 0; k < 16 && i + k < input.Length; k++) o[i + k] = (byte)(input[i + k] ^ ks[k]);
            }
            return o;
        }

        static byte[] Tag(ICryptoTransform aes, byte[] nonce, byte[] ct)
        {
            byte[] h = Block(aes, new byte[16]);
            var y = new byte[16];
            for (int i = 0; i < ct.Length; i += 16)
            {
                for (int k = 0; k < 16 && i + k < ct.Length; k++) y[k] ^= ct[i + k];
                y = Mul(y, h);
            }
            var len = new byte[16];
            ulong bits = (ulong)ct.Length * 8;
            for (int k = 0; k < 8; k++) len[15 - k] = (byte)(bits >> (8 * k));
            for (int k = 0; k < 16; k++) y[k] ^= len[k];
            y = Mul(y, h);
            byte[] ek = Block(aes, Counter(nonce, 1));
            for (int k = 0; k < 16; k++) y[k] ^= ek[k];
            return y;
        }

        /// <summary>Умножение в GF(2^128) по правилам GCM.</summary>
        static byte[] Mul(byte[] x, byte[] y)
        {
            var z = new byte[16];
            var v = (byte[])y.Clone();
            for (int i = 0; i < 128; i++)
            {
                if ((x[i / 8] & (0x80 >> (i % 8))) != 0) for (int k = 0; k < 16; k++) z[k] ^= v[k];
                bool lsb = (v[15] & 1) != 0;
                for (int k = 15; k > 0; k--) v[k] = (byte)((v[k] >> 1) | (v[k - 1] << 7));
                v[0] >>= 1;
                if (lsb) v[0] ^= 0xE1;
            }
            return z;
        }
    }
}
