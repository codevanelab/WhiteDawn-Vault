// WhiteDawn Vault — журнал изменений и синхронизация двух сейфов (ПК ↔ флешка ↔ телефон).
// Правило объединения: у каждой записи побеждает более свежая версия; удаление побеждает, если оно позже последней правки.
using System;
using System.Collections.Generic;
using System.Linq;

namespace WhiteDawnSafe
{
    public enum ChangeAction : byte { Added = 1, Changed = 2, Deleted = 3, Synced = 4 }

    public class Change
    {
        public DateTime When;
        public string Device = "", EntryId = "", Title = "";
        public ChangeAction Action;

        public string Key { get { return When.Ticks + "|" + Device + "|" + (int)Action + "|" + EntryId; } }

        public Change Copy() { return new Change { When = When, Device = Device, Action = Action, EntryId = EntryId, Title = Title }; }

        public string Verb
        {
            get
            {
                switch (Action)
                {
                    case ChangeAction.Added: return "добавлено";
                    case ChangeAction.Changed: return "изменено";
                    case ChangeAction.Deleted: return "удалено";
                    default: return "синхронизация";
                }
            }
        }
    }

    public static class Journal
    {
        public const int Max = 3000;

        /// <summary>Имя этого устройства в журнале. Телефон пишет своё.</summary>
        public static string Device { get { return "ПК " + Environment.MachineName; } }

        /// <summary>Снимок: id → [отпечаток содержимого, название].</summary>
        public static Dictionary<string, string[]> Snapshot(VaultData d)
        {
            var s = new Dictionary<string, string[]>();
            foreach (var e in d.Entries) s[e.Id] = new[] { Serializer.Hash(e), e.Title };
            return s;
        }

        /// <summary>Записи на момент снимка: удалённая запись по ним уходит в корзину целиком.</summary>
        public static Dictionary<string, Entry> Refs(VaultData d)
        {
            var r = new Dictionary<string, Entry>();
            foreach (var e in d.Entries) r[e.Id] = e;
            return r;
        }

        /// <summary>
        /// Сравнивает данные со снимком последнего сохранения и пишет в журнал, что изменилось на этом устройстве.
        /// Удалённые записи (refs — записи на момент снимка) — в корзину на 30 дней.
        /// </summary>
        public static int Track(Dictionary<string, string[]> before, VaultData d, Dictionary<string, Entry> refs = null)
        {
            if (before == null) return 0;
            var now = DateTime.Now;
            int n = 0;
            var ids = new HashSet<string>();
            foreach (var e in d.Entries)
            {
                ids.Add(e.Id);
                string[] old;
                if (!before.TryGetValue(e.Id, out old))
                {
                    d.Deleted.Remove(e.Id);
                    d.Trash.RemoveAll(t => t.Entry.Id == e.Id);   // восстановлена из корзины
                    Add(d, now, ChangeAction.Added, e.Id, e.Title); n++;
                }
                else if (old[0] != Serializer.Hash(e))
                {
                    if (e.Modified < now.AddSeconds(-5)) e.Modified = now;   // правка без отметки времени (например, «избранное»)
                    Add(d, now, ChangeAction.Changed, e.Id, e.Title); n++;
                }
            }
            foreach (var kv in before)
            {
                if (ids.Contains(kv.Key)) continue;
                d.Deleted[kv.Key] = now;
                Entry gone;
                if (refs != null && refs.TryGetValue(kv.Key, out gone)) TrashBin.Put(d, gone, now);
                Add(d, now, ChangeAction.Deleted, kv.Key, kv.Value[1]); n++;
            }
            Trim(d);
            return n;
        }

        public static void Add(VaultData d, DateTime when, ChangeAction a, string id, string title)
        {
            d.Journal.Add(new Change { When = when, Device = Device, Action = a, EntryId = id ?? "", Title = title ?? "" });
        }

        public static void Trim(VaultData d)
        {
            if (d.Journal.Count > Max) d.Journal.RemoveRange(0, d.Journal.Count - Max);
            // метки удаления старше двух лет не нужны: такой старый сейф лучше не объединять вслепую
            var old = DateTime.Now.AddYears(-2);
            foreach (var id in d.Deleted.Where(kv => kv.Value < old).Select(kv => kv.Key).ToList()) d.Deleted.Remove(id);
            TrashBin.Trim(d);
        }
    }

    /// <summary>Удалённая запись в корзине: целиком, с временем удаления.</summary>
    public class Trashed
    {
        public Entry Entry;
        public DateTime When;
        public Trashed Copy() { return new Trashed { Entry = Entry.Clone(), When = When }; }
    }

    /// <summary>Корзина: удалённое вручную и при синхронизации хранится 30 дней, его можно вернуть.</summary>
    public static class TrashBin
    {
        public const int Days = 30;

        public static void Put(VaultData d, Entry e, DateTime when)
        {
            d.Trash.RemoveAll(t => t.Entry.Id == e.Id);
            d.Trash.Add(new Trashed { Entry = e, When = when });
        }

        public static void Trim(VaultData d)
        {
            var old = DateTime.Now.AddDays(-Days);
            d.Trash.RemoveAll(t => t.When < old);
        }

        /// <summary>Вернуть запись: она снова в сейфе, время правки — сейчас (так при синхронизации она победит удаление).</summary>
        public static Entry Restore(VaultData d, Trashed t)
        {
            var e = t.Entry.Clone();
            e.Modified = DateTime.Now;
            d.Trash.Remove(t);
            d.Deleted.Remove(e.Id);
            if (!d.Entries.Any(x => x.Id == e.Id)) d.Entries.Add(e);
            return e;
        }
    }

    /// <summary>Часы устройств не сходятся: в сейфе есть правки «из будущего».</summary>
    public class ClockSkewException : Exception
    {
        public readonly TimeSpan Skew;
        public ClockSkewException(TimeSpan skew) : base("Часы не сходятся") { Skew = skew; }

        public string Text
        {
            get
            {
                string ago = Skew.TotalHours >= 1 ? (int)Skew.TotalHours + " ч " + Skew.Minutes + " мин" : (int)Skew.TotalMinutes + " мин";
                return "Часы не сходятся: в сейфах есть правки на " + ago + " позже, чем сейчас показывают часы этого устройства.\n\n" +
                       "Похоже, здесь или на том устройстве, где правили, неверные дата и время. Тогда синхронизация может принять старую правку " +
                       "за новую. Проверьте дату и время (лучше — «автоматически»).\n\nВсё удалённое в любом случае попадёт в корзину на " + TrashBin.Days + " дней.";
            }
        }
    }

    public class SyncReport
    {
        public int AddedHere, ChangedHere, DeletedHere, AddedThere, ChangedThere, DeletedThere;
        public bool NothingToDo { get { return AddedHere + ChangedHere + DeletedHere + AddedThere + ChangedThere + DeletedThere == 0; } }

        public static string Line(int added, int changed, int deleted)
        {
            var p = new List<string>();
            if (added > 0) p.Add("новых " + added);
            if (changed > 0) p.Add("обновлено " + changed);
            if (deleted > 0) p.Add("удалено " + deleted);
            return p.Count == 0 ? "без изменений" : string.Join(", ", p);
        }
    }

    public static class Sync
    {
        /// <summary>
        /// Объединяет два сейфа в обе стороны: после вызова у here и there одинаковые записи, метки удаления и журнал.
        /// Настройки (автоблокировка, защита экрана) у каждого остаются свои.
        /// </summary>
        public static SyncReport Merge(VaultData here, VaultData there, string otherName)
        {
            var r = new SyncReport();
            // время в сейфе — местное; у того файла пояс может быть другим (телефон в поездке, эмулятор в GMT)
            long delta = Zone.Delta(here, there);
            if (delta != 0) Zone.Shift(there, delta);
            var dead = new Dictionary<string, DateTime>(here.Deleted);
            foreach (var kv in there.Deleted)
            {
                DateTime t;
                if (!dead.TryGetValue(kv.Key, out t) || kv.Value > t) dead[kv.Key] = kv.Value;
            }
            var a = here.Entries.GroupBy(e => e.Id).ToDictionary(g => g.Key, g => g.First());
            var b = there.Entries.GroupBy(e => e.Id).ToDictionary(g => g.Key, g => g.First());
            var order = here.Entries.Select(e => e.Id).Concat(there.Entries.Select(e => e.Id)).Distinct().ToList();

            var result = new List<Entry>();
            var removed = new Dictionary<string, Entry>();   // удалены при объединении — в корзину
            foreach (var id in order)
            {
                Entry x, y;
                a.TryGetValue(id, out x); b.TryGetValue(id, out y);
                bool same = x != null && y != null && Serializer.Hash(x) == Serializer.Hash(y);
                Entry win = x == null ? y : y == null ? x : same || x.Modified >= y.Modified ? x : y;
                if (x != null && y != null && !same)
                {
                    // проигравшая версия не пропадает бесследно: её пароли — в «старые пароли»
                    Entry loser = ReferenceEquals(win, x) ? y : x;
                    win = win.Clone();
                    Passwords.RememberOld(loser, win);
                }
                DateTime del;
                if (dead.TryGetValue(id, out del))
                {
                    if (del >= win.Modified) { removed[id] = win; win = null; }   // удалили позже последней правки
                    else dead.Remove(id);                    // правка после удаления — запись возвращается
                }

                if (win != null) result.Add(win);
                if (x == null && win != null) r.AddedHere++;
                if (x != null && win == null) r.DeletedHere++;
                if (x != null && win != null && Serializer.Hash(x) != Serializer.Hash(win)) r.ChangedHere++;
                if (y == null && win != null) r.AddedThere++;
                if (y != null && win == null) r.DeletedThere++;
                if (y != null && win != null && Serializer.Hash(y) != Serializer.Hash(win)) r.ChangedThere++;
            }

            var journal = new Dictionary<string, Change>();
            foreach (var c in here.Journal.Concat(there.Journal)) journal[c.Key] = c;
            var merged = journal.Values.OrderBy(c => c.When).ToList();
            merged.Add(new Change { When = DateTime.Now, Device = Journal.Device, Action = ChangeAction.Synced, Title = otherName ?? "" });

            // корзина: обе корзины + удалённое сейчас; то, что живо, из корзины убирается
            var trash = new Dictionary<string, Trashed>();
            foreach (var t in here.Trash.Concat(there.Trash))
            {
                Trashed c;
                if (!trash.TryGetValue(t.Entry.Id, out c) || t.When > c.When) trash[t.Entry.Id] = t;
            }
            foreach (var kv in removed)
                if (!trash.ContainsKey(kv.Key)) trash[kv.Key] = new Trashed { Entry = kv.Value, When = dead[kv.Key] };
            foreach (var e in result) trash.Remove(e.Id);
            var bin = trash.Values.OrderBy(t => t.When).ToList();

            foreach (var d in new[] { here, there })
            {
                d.Entries = d == here ? result : result.Select(e => e.Clone()).ToList();
                d.Deleted = new Dictionary<string, DateTime>(dead);
                d.Journal = d == here ? new List<Change>(merged) : merged.Select(c => c.Copy()).ToList();
                d.Trash = d == here ? new List<Trashed>(bin) : bin.Select(t => t.Copy()).ToList();
                Journal.Trim(d);
            }
            if (delta != 0) Zone.Shift(there, -delta);   // тому файлу — время в его поясе
            return r;
        }
    }

    /// <summary>Часовые пояса: каждое устройство пишет в свой сейф сдвиг от UTC (Settings["utcOffset"], минуты).</summary>
    public static class Zone
    {
        public static int NowMinutes { get { return (int)TimeZoneInfo.Local.GetUtcOffset(DateTime.Now).TotalMinutes; } }

        public static void Stamp(VaultData d) { d.Settings["utcOffset"] = NowMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture); }

        /// <summary>
        /// При открытии: время сейфа переводится в пояс этого устройства (сейф пришёл с телефона в другом поясе, переход на летнее время).
        /// Правило: время в сейфе всегда в том поясе, что записан в utcOffset.
        /// </summary>
        public static void ToLocal(VaultData d)
        {
            int? was = Of(d);
            if (was.HasValue && was.Value != NowMinutes) Shift(d, (NowMinutes - was.Value) * TimeSpan.TicksPerMinute);
            Stamp(d);
        }

        public static int? Of(VaultData d)
        {
            string v; int m;
            return d.Settings.TryGetValue("utcOffset", out v) && int.TryParse(v, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out m) ? m : (int?)null;
        }

        /// <summary>На сколько тиков сдвинуть время того сейфа, чтобы оно стало временем этого. Пояс неизвестен (старый файл) — 0.</summary>
        public static long Delta(VaultData here, VaultData there)
        {
            int? t = Of(there);
            if (!t.HasValue) return 0;
            int h = Of(here) ?? NowMinutes;
            return (h - t.Value) * TimeSpan.TicksPerMinute;
        }

        public static void Shift(VaultData d, long ticks)
        {
            foreach (var e in d.Entries) { e.Created = Add(e.Created, ticks); e.Modified = Add(e.Modified, ticks); }
            foreach (var id in d.Deleted.Keys.ToList()) d.Deleted[id] = Add(d.Deleted[id], ticks);
            foreach (var c in d.Journal) c.When = Add(c.When, ticks);
            foreach (var t in d.Trash) { t.When = Add(t.When, ticks); t.Entry.Created = Add(t.Entry.Created, ticks); t.Entry.Modified = Add(t.Entry.Modified, ticks); }
        }

        /// <summary>Самое позднее время в сейфе (правки, журнал, удаления) — для проверки часов.</summary>
        public static DateTime Latest(VaultData d)
        {
            var t = DateTime.MinValue;
            foreach (var e in d.Entries) if (e.Modified > t) t = e.Modified;
            foreach (var c in d.Journal) if (c.When > t) t = c.When;
            foreach (var v in d.Deleted.Values) if (v > t) t = v;
            return t;
        }

        /// <summary>
        /// Насколько правки в сейфах опережают часы этого устройства (с учётом поясов). Больше 10 минут — часы где-то неверные.
        /// </summary>
        public static TimeSpan Skew(VaultData here, VaultData there)
        {
            var now = DateTime.Now;
            var a = Latest(here);
            var b = Latest(there);
            if (b > DateTime.MinValue) b = Add(b, Delta(here, there));
            var max = a > b ? a : b;
            return max > now ? max - now : TimeSpan.Zero;
        }

        public static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(10);

        static DateTime Add(DateTime t, long ticks)
        {
            long v = t.Ticks + ticks;
            return v <= DateTime.MinValue.Ticks ? DateTime.MinValue : v >= DateTime.MaxValue.Ticks ? DateTime.MaxValue : new DateTime(v);
        }
    }

    public static class Passwords
    {
        /// <summary>Старые значения паролей и ключей — в поле «oldpasswords» (последние 10).</summary>
        public static void RememberOld(Entry old, Entry now)
        {
            if (old == null || now == null) return;
            var lines = now["oldpasswords"].Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).ToList();
            foreach (var k in new[] { "password", "keypass", "token", "license" })
            {
                if (old[k].Length == 0 || old[k] == now[k]) continue;
                string row = "\t" + old[k].Replace("\n", " ").Replace("\t", " ");
                if (lines.Any(l => l.EndsWith(row))) continue;
                string label = Kinds.Fields(old).Concat(Kinds.Fields(now)).Where(f => f.Key == k).Select(f => f.Label).FirstOrDefault() ?? k;
                lines.Insert(0, DateTime.Now.ToString("dd.MM.yyyy HH:mm") + "\t" + label + row);
            }
            now["oldpasswords"] = string.Join("\n", lines.Take(10));
        }
    }
}
