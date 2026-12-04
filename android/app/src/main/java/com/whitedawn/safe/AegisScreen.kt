// WhiteDawn Vault (Android) — перенос 2FA из Aegis: кнопка в настройках → файл экспорта → пароль Aegis (если зашифрован) → что куда, с галочками.
package com.whitedawn.safe

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.whitedawn.safe.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun AegisImportButton() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val s = App.session ?: return
    var file by remember { mutableStateOf<ByteArray?>(null) }
    var askPwd by remember { mutableStateOf(false) }
    var pwd by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var plan by remember { mutableStateOf<List<Aegis.Planned>?>(null) }
    val checked = remember { mutableStateMapOf<Int, Boolean>() }

    fun open(bytes: ByteArray, password: String?) {
        busy = true; error = ""
        scope.launch {
            try {
                val items = withContext(Dispatchers.Default) { Aegis.read(bytes, password) }   // scrypt — не в главном потоке
                val p = Aegis.plan(s.data, items)
                checked.clear(); p.forEachIndexed { i, pl -> if (pl.skip == null) checked[i] = true }
                plan = p; file = null
            } catch (e: AegisException) {
                if (password != null && e.message?.startsWith("Неверный") == true) { error = "Неверный пароль Aegis."; askPwd = true }
                else { error = e.message ?: "Экспорт Aegis не прочитан."; file = null }
            } catch (e: Exception) { error = "Экспорт Aegis не прочитан: " + (e.message ?: e.javaClass.simpleName); file = null }
            finally { busy = false }
        }
    }

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u == null) return@rememberLauncherForActivityResult
        error = ""
        val bytes = try { ctx.contentResolver.openInputStream(u)?.use { it.readBytes() } } catch (e: Exception) { null }
        when {
            bytes == null || bytes.size > 20_000_000 -> error = "Файл не читается."
            !Aegis.looks(bytes) -> error = "Это не файл экспорта Aegis. В Aegis: Настройки → Импорт и экспорт → Экспорт → формат Aegis (.json)."
            Aegis.encrypted(bytes) -> { file = bytes; pwd = ""; askPwd = true }
            else -> open(bytes, null)
        }
    }

    OutlinedButton(onClick = { pick.launch(arrayOf("application/json", "text/*", "application/octet-stream")) }, enabled = !busy && !App.saving,
        modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text(if (busy) "Открываю экспорт Aegis…" else "Перенести 2FA из Aegis (.json)") }
    if (error.isNotEmpty() && !askPwd) Text(error, color = C.Bad, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))

    if (askPwd) AlertDialog(
        onDismissRequest = { askPwd = false; pwd = ""; file = null; error = "" },
        title = { Text("Пароль Aegis") },
        text = {
            Column {
                Text("Экспорт зашифрован. Пароль хранилища Aegis (тот, которым вы открываете Aegis):", color = C.Muted)
                Spacer(Modifier.height(10.dp))
                PasswordField(pwd, "Пароль Aegis") { pwd = it }
                if (error.isNotEmpty()) Text(error, color = C.Bad, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
            }
        },
        confirmButton = {
            TextButton(onClick = { val f = file; val p = pwd; askPwd = false; pwd = ""; if (f != null) open(f, p) }, enabled = pwd.isNotEmpty()) { Text("Открыть") }
        },
        dismissButton = { TextButton(onClick = { askPwd = false; pwd = ""; file = null; error = "" }) { Text("Отмена") } },
        containerColor = C.Panel,
    )

    plan?.let { p ->
        AlertDialog(
            onDismissRequest = { plan = null },
            title = { Text("Перенос 2FA из Aegis") },
            text = {
                Column(Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState())) {
                    Text("Ключ встанет в запись с тем же сервисом (и логином или почтой), если у неё ещё нет 2FA, — иначе будет новая запись «Аккаунт».",
                        color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.padding(bottom = 8.dp))
                    p.forEachIndexed { i, pl ->
                        val who = (if (pl.item.issuer.isNotEmpty() && pl.item.name.isNotEmpty()) pl.item.issuer + " · " + pl.item.name else pl.item.issuer + pl.item.name)
                            .ifEmpty { "без названия" }
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 2.dp)) {
                            if (pl.skip == null) Checkbox(checked[i] == true, { checked[i] = it }) else Spacer(Modifier.width(48.dp))
                            Column {
                                Text(who, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text(pl.skip ?: if (pl.isNew) "→ новая запись «${pl.target!!.title}»" else "→ в «${pl.target!!.title}»",
                                    color = if (pl.skip != null) C.Muted else if (pl.isNew) C.Accent else C.Good, fontSize = 12.5.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                val chosen = p.filterIndexed { i, pl -> pl.skip == null && checked[i] == true }
                TextButton(onClick = {
                    plan = null
                    val n = Aegis.apply(s.data, chosen)
                    if (n > 0) App.save()
                    App.alert = "Перенесено кодов 2FA: $n.\n\nЕсли экспорт был без пароля — удалите файл экспорта: в нём все ключи 2FA открытым текстом."
                }, enabled = chosen.isNotEmpty()) { Text("Перенести (${chosen.size})") }
            },
            dismissButton = { TextButton(onClick = { plan = null }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }
}
