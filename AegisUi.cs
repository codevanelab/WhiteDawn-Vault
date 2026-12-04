// WhiteDawn Vault — окно переноса 2FA из Aegis: файл экспорта → пароль Aegis (если зашифрован) → что куда встанет, с галочками.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace WhiteDawnSafe
{
    static class AegisUi
    {
        /// <summary>Записи из экспорта Aegis; зашифрованный — спрашивает пароль Aegis (неверный — ещё раз). null — отмена или ошибка (сказано).</summary>
        public static List<Aegis.Item> Open(Window owner, byte[] file)
        {
            bool encrypted = Aegis.Encrypted(file);
            List<Aegis.Item> items = null;
            while (items == null)
            {
                string pwd = null;
                if (encrypted)
                {
                    pwd = PasswordPrompt.Ask(owner, "Пароль Aegis", "Это экспорт Aegis, он зашифрован. Пароль хранилища Aegis (тот, которым вы открываете Aegis):");
                    if (pwd == null) return null;
                }
                try { BusyWindow.Run(owner, "Открываю экспорт Aegis…", () => { items = Aegis.Read(file, pwd); }); }
                catch (AegisException ex)
                {
                    if (encrypted && ex.Message.StartsWith("Неверный")) { Dlg.Warn(owner, "Неверный пароль Aegis. Попробуйте ещё раз."); continue; }
                    Dlg.Warn(owner, ex.Message); return null;
                }
                catch (Exception ex) { Dlg.Error(owner, "Экспорт Aegis не прочитан: " + ex.Message); return null; }
            }
            if (items.Count == 0) { Dlg.Info(owner, "В экспорте Aegis нет записей."); return null; }
            return items;
        }

        /// <summary>Перенести коды 2FA из файла экспорта Aegis в сейф. true — сейф изменён (сохраняет вызывающий).</summary>
        public static bool Run(Window owner, Session session)
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = Lang.T("Файл экспорта Aegis (Настройки Aegis → Импорт и экспорт → Экспорт)"),
                Filter = Lang.T("Экспорт Aegis (*.json)|*.json|Все файлы|*.*") };
            if (d.ShowDialog(owner) != true) return false;
            byte[] file;
            try { file = File.ReadAllBytes(d.FileName); } catch (Exception ex) { Dlg.Error(owner, "Файл не читается: " + ex.Message); return false; }
            if (!Aegis.Looks(file)) { Dlg.Warn(owner, "Это не файл экспорта Aegis.\n\nВ Aegis: Настройки → Импорт и экспорт → Экспорт → формат Aegis (.json)."); return false; }
            bool encrypted = Aegis.Encrypted(file);
            var items = Open(owner, file);
            if (items == null) return false;

            var plan = Aegis.Plan(session.Data, items);
            var w = new AegisWindow(owner, plan);
            w.ShowDialog();
            if (w.Chosen == null) return false;
            int n = Aegis.Apply(session.Data, w.Chosen);

            string done = "Перенесено кодов 2FA: " + n + ".";
            if (!encrypted)
            {
                if (Dlg.Ask(owner, done + "\n\nФайл экспорта открытый — в нём все ключи 2FA без пароля. Переместить его в Корзину?\nПотом очистите Корзину.", "В Корзину", "Оставить"))
                {
                    try { Microsoft.VisualBasic.FileIO.FileSystem.DeleteFile(d.FileName, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin); }
                    catch (Exception ex) { Dlg.Warn(owner, "Не удалось переместить файл: " + ex.Message); }
                }
            }
            else Dlg.Info(owner, done);
            return n > 0;
        }
    }

    /// <summary>Что куда встанет: запись Aegis → существующая запись сейфа или новая; пропущенные — серым с причиной.</summary>
    class AegisWindow : ChromeWindow
    {
        public List<Aegis.Planned> Chosen;

        public AegisWindow(Window owner, List<Aegis.Planned> plan) : base("Перенос 2FA из Aegis", 760, 720, true)
        {
            if (owner != null) Owner = owner;
            var s = new StackPanel { Margin = new Thickness(28, 0, 28, 16) };
            s.Children.Add(U.T("Перенос 2FA из Aegis", "H1"));
            s.Children.Add(U.M(U.T("Ключ встанет в запись сейфа с тем же сервисом (и логином или почтой), если у неё ещё нет 2FA, — иначе будет новая запись «Аккаунт». " +
                                   "Снимите галочку, чтобы не переносить.", "MutedText", 13), 0, 6, 0, 14));
            var boxes = new List<KeyValuePair<CheckBox, Aegis.Planned>>();
            foreach (var pl in plan)
            {
                string who = pl.Item.Issuer.Length > 0 && pl.Item.Name.Length > 0 ? pl.Item.Issuer + " · " + pl.Item.Name : pl.Item.Issuer + pl.Item.Name;
                if (who.Length == 0) who = "без названия";
                var line = new TextBlock { TextWrapping = TextWrapping.Wrap };
                line.Inlines.Add(new System.Windows.Documents.Run(who) { FontWeight = FontWeights.SemiBold, Foreground = R.B("Text") });
                if (pl.Skip != null)
                    line.Inlines.Add(new System.Windows.Documents.Run("   —  " + pl.Skip) { Foreground = R.B("Muted") });
                else
                    line.Inlines.Add(new System.Windows.Documents.Run(pl.IsNew ? "   →  новая запись «" + pl.Target.Title + "»" : "   →  в «" + pl.Target.Title + "»")
                                     { Foreground = R.B(pl.IsNew ? "Accent" : "Good") });
                UIElement row;
                if (pl.Skip == null)
                {
                    var cb = new CheckBox { IsChecked = true, Content = line, VerticalContentAlignment = VerticalAlignment.Center };
                    boxes.Add(new KeyValuePair<CheckBox, Aegis.Planned>(cb, pl));
                    row = cb;
                }
                else { line.Margin = new Thickness(22, 0, 0, 0); row = line; }
                s.Children.Add(new Border { Child = row, Background = R.B("Card"), CornerRadius = new CornerRadius(10), Padding = new Thickness(12, 9, 12, 9), Margin = new Thickness(0, 0, 0, 4) });
            }
            Body = Scroll(s, 0, 0);
            int can = boxes.Count;
            AddFooter(can > 0 ? "Перенести" : "Нечего переносить", () =>
            {
                if (can == 0) { Close(); return; }
                Chosen = boxes.Where(b => b.Key.IsChecked == true).Select(b => b.Value).ToList();
                Close();
            }, G.Save, "Primary");
            if (can > 0) AddFooter("Отмена", Close);
        }
    }
}
