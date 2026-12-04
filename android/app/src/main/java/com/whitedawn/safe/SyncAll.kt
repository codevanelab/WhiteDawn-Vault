// WhiteDawn Vault (Android) — «Синхронизировать всё»: все устройства, к которым телефону дали доступ (флешки OTG, папки),
// по очереди и вторым кругом, чтобы и первые получили записи последних. В конце — отчёт по каждому устройству.
// Само при входе в сейф, если подключена флешка с копией этого сейфа (только копии: чужой сейф требует пароль — вручную).
package com.whitedawn.safe

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import com.whitedawn.safe.core.*

object SyncAll {
    class Result(val text: String, val changed: Boolean, val synced: Int)

    /** Устройства, выбранные раньше (доступ сохранён): флешки и папки. */
    fun trees(ctx: Context): List<Uri> =
        ctx.contentResolver.persistedUriPermissions
            .filter { it.isWritePermission && DocumentsContract.isTreeUri(it.uri) }
            .map { it.uri }

    private class Target(val label: String, val uri: Uri, val name: String)

    /** Синхронизация потоком (сейф с медиа весит сотни МБ). Вызывать не из главного потока; данные сейфа в это время не трогать. */
    fun run(ctx: Context, s: Session): Result {
        val lines = mutableListOf<String>()
        val targets = mutableListOf<Target>()
        for (t in trees(ctx)) {
            val label = Device.label(ctx, t)
            if (!Device.isAvailable(ctx, t)) { lines.add("—  $label — не подключено"); continue }
            val f = try { Device.find(ctx, t) } catch (e: Exception) { null }
            if (f == null) { lines.add("—  $label — сейфа нет"); continue }
            targets.add(Target(label, f.uri, f.name))
        }
        val reports = LinkedHashMap<Target, SyncReport>()
        val failed = LinkedHashMap<Target, String>()
        var addedHere = 0; var changedHere = 0; var deletedHere = 0

        fun one(t: Target) {
            val p = Payload.locate(Files.source(ctx, t.uri)) ?: throw CorruptVault("в файле нет целого сейфа")
            if (!VaultCodec.sameKeys(p.head(), s.keys)) throw java.io.IOException("другой сейф (свой мастер-пароль) — синхронизируйте вручную: «Выбрать файл вручную»")
            App.store.saveProgramFrom(p)   // программа .exe — пока файл ещё старый
            val plan = s.syncFrom(p, null, t.name)
            try {
                App.store.writeWith { plan.writeHere(it) }
                // записи там те же — флешку не переписываем: большой сейф пишется на неё долго
                if (!plan.report.nothingToDo) Files.writeWith(ctx, t.uri) { plan.writeThere(it) }
            } finally { plan.close() }
            val r = plan.report
            addedHere += r.addedHere; changedHere += r.changedHere; deletedHere += r.deletedHere
            val prev = reports[t]
            if (prev == null) reports[t] = r
            else { prev.addedThere += r.addedThere; prev.changedThere += r.changedThere; prev.deletedThere += r.deletedThere }
        }

        fun pass(list: List<Target>) {
            for (t in list) {
                if (t in failed) continue
                try { one(t) }
                catch (e: ClockSkew) { failed[t] = "часы расходятся — синхронизируйте это устройство отдельно" }
                catch (e: CorruptVault) {
                    // копия этого сейфа не читается — обычно флешку вынули, пока шла запись
                    failed[t] = "файл повреждён (похоже, флешку вынули во время записи). Ваши данные целы здесь и на ПК. " +
                        "Вставьте флешку в ПК и нажмите «Синхронизировать всё» — ПК предложит записать файл заново."
                }
                catch (e: Exception) { failed[t] = e.message ?: e.javaClass.simpleName }
            }
        }

        pass(targets)
        // второй круг: записи с последних устройств — на первые
        val last = targets.indexOfLast { t -> reports[t]?.let { it.addedHere + it.changedHere + it.deletedHere > 0 } == true }
        if (last > 0) pass(targets.take(last))

        val report = targets.map { t ->
            val err = failed[t]
            val r = reports[t]
            when {
                err != null -> "✗  ${t.label} / ${t.name} — НЕ синхронизировано: $err"
                r != null && r.addedThere + r.changedThere + r.deletedThere > 0 -> "✓  ${t.label} / ${t.name} — обновлено: " + SyncReport.line(r.addedThere, r.changedThere, r.deletedThere)
                else -> "=  ${t.label} / ${t.name} — уже было актуально, не менялось"
            }
        }
        val changed = addedHere + changedHere + deletedHere > 0 || reports.values.any { it.addedThere + it.changedThere + it.deletedThere > 0 }
        val text = "Этот телефон — " + SyncReport.line(addedHere, changedHere, deletedHere) + "\n" +
            (report + lines).joinToString("\n") +
            (if (deletedHere + reports.values.sumOf { it.deletedThere } > 0) "\n\nУдалённое лежит в корзине ${TrashBin.DAYS} дней: Настройки → Корзина." else "")
        return Result(text, changed || failed.isNotEmpty(), reports.size)
    }
}
