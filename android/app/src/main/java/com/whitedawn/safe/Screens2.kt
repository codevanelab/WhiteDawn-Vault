// WhiteDawn Vault (Android) — экраны: редактор записи, синхронизация с флешкой, журнал, настройки.
@file:OptIn(ExperimentalMaterial3Api::class)

package com.whitedawn.safe

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.whitedawn.safe.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate

@Composable
private fun BackBar(title: String, actions: @Composable RowScope.() -> Unit = {}) {
    TopAppBar(
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        navigationIcon = { IconButton(onClick = { App.back() }) { Icon(Icons.Filled.ArrowBack, "Назад") } },
        actions = actions,
        colors = TopAppBarDefaults.topAppBarColors(containerColor = C.Bg),
    )
}

// ───────────────────────── Редактор ─────────────────────────
private class CustomRow(name: String, value: String, secret: Boolean) {
    var name by mutableStateOf(name)
    var value by mutableStateOf(value)
    var secret by mutableStateOf(secret)
}

@Composable
fun EditScreen(id: String?, scan: Boolean = false) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val s = App.session ?: return
    val src = remember(id) { s.data.entries.firstOrNull { it.id == id }?.clone() ?: Entry(kindCode = EntryKind.Account.code) }
    val isNew = id == null || s.data.entries.none { it.id == id }
    val f = remember(id) { mutableStateMapOf<String, String>().apply { putAll(src.f) } }
    var kind by remember(id) { mutableStateOf(src.kind) }
    val customs = remember(id) { mutableStateListOf<CustomRow>().apply { addAll(src.custom.map { CustomRow(it.name, it.value, it.secret) }) } }
    var error by remember { mutableStateOf("") }
    var scanning by remember(id) { mutableStateOf(scan) }
    var reading by remember { mutableStateOf(false) }

    /** Текст QR-кода → поле «2FA»; пустые название и почта/логин заполняются из ссылки (сервис:аккаунт). */
    fun applyOtp(text: String) {
        val p = Totp.parse(text)
        if (p != null && !text.startsWith("otpauth", ignoreCase = true)) {   // голый ключ Base32 из файла
            f["totp"] = text.trim(); error = ""; App.toast("Ключ 2FA найден"); return
        }
        if (p == null || !text.startsWith("otpauth://totp/", ignoreCase = true)) {
            error = when {
                text.startsWith("otpauth-migration:", ignoreCase = true) -> "Это перенос из Google Authenticator (несколько аккаунтов сразу) — он не поддерживается. Отсканируйте QR-код с сайта для каждого аккаунта отдельно."
                text.startsWith("otpauth://hotp", ignoreCase = true) -> "Это код по счётчику (HOTP) — поддерживаются только коды по времени (TOTP), как в Google Authenticator."
                else -> "Это не QR-код 2FA."
            }
            return
        }
        f["totp"] = text.trim()
        val account = p.label.substringAfter(':').trim()
        val issuer = p.issuer.ifEmpty { if (p.label.contains(':')) p.label.substringBefore(':').trim() else "" }
        if ((f["title"] ?: "").isBlank()) f["title"] = issuer.ifEmpty { account.ifEmpty { "2FA" } }
        if (account.contains('@')) { if ((f["email"] ?: "").isBlank()) f["email"] = account }
        else if (account.isNotEmpty() && kind == EntryKind.Account && (f["login"] ?: "").isBlank()) f["login"] = account
        error = ""
        App.toast("QR-код 2FA распознан")
    }

    // экспорт Aegis у поля 2FA: ключ этой записи — сразу, иначе выбор из списка (перенести всё — Настройки)
    var aegisFile by remember { mutableStateOf<ByteArray?>(null) }
    var aegisPwd by remember { mutableStateOf("") }
    var aegisChoice by remember { mutableStateOf<List<Aegis.Item>?>(null) }
    fun putAegis(it: Aegis.Item) {
        f["totp"] = it.value!!
        if ((f["title"] ?: "").isBlank() && it.issuer.isNotEmpty()) f["title"] = it.issuer
        error = ""; App.toast("Ключ 2FA из Aegis вставлен: " + (it.issuer + " " + it.name).trim())
    }
    fun openAegis(bytes: ByteArray, password: String?) {
        reading = true
        scope.launch {
            try {
                val ok = withContext(Dispatchers.Default) { Aegis.read(bytes, password) }.filter { it.value != null }
                if (ok.isEmpty()) error = "В экспорте Aegis нет поддерживаемых кодов (только коды по времени — TOTP)."
                else {
                    val probe = Entry(kindCode = kind.code).also { e -> for ((k, v) in f) if (v.isNotBlank()) e[k] = v }
                    val match = ok.filter { Aegis.matches(probe, it) }
                    if (match.size == 1) putAegis(match[0]) else aegisChoice = if (match.size > 1) match else ok
                }
                aegisFile = null
            } catch (e: AegisException) {
                error = if (e.message?.startsWith("Неверный") == true) "Неверный пароль Aegis." else (e.message ?: "Экспорт Aegis не прочитан.")
                if (e.message?.startsWith("Неверный") != true) aegisFile = null
            } catch (e: Exception) { error = "Экспорт Aegis не прочитан: " + (e.message ?: ""); aegisFile = null }
            finally { reading = false }
        }
    }

    val picture = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u == null) return@rememberLauncherForActivityResult
        val isAegisBytes = if ((ctx.contentResolver.getType(u) ?: "").startsWith("image/")) null
            else try { ctx.contentResolver.openInputStream(u)?.use { it.readNBytesCompat(20_000_001) } } catch (e: Exception) { null }
        if (isAegisBytes != null && isAegisBytes.size <= 20_000_000 && Aegis.looks(isAegisBytes)) {
            error = ""
            if (Aegis.encrypted(isAegisBytes)) { aegisPwd = ""; aegisFile = isAegisBytes } else openAegis(isAegisBytes, null)
            return@rememberLauncherForActivityResult
        }
        reading = true
        scope.launch {
            // картинка — QR-код; текстовый файл (txt, json, csv…) — ссылка otpauth:// или ключ
            val isImage = (ctx.contentResolver.getType(u) ?: "").startsWith("image/")
            var codes: String? = null
            val t = withContext(Dispatchers.Default) {
                if (isImage) try { QrImage.scan(ctx, u) } catch (e: Exception) { null }
                else try {
                    val text = ctx.contentResolver.openInputStream(u)?.use { String(it.readNBytesCompat(5_000_000), Charsets.UTF_8) } ?: ""
                    codes = Totp.findBackupCodes(text)
                    Totp.findInText(text)
                } catch (e: Exception) { null }
            }
            reading = false
            if (t != null) applyOtp(t)
            val c = codes
            if (c != null) {
                // резервные коды — в своё поле; уже вписанные не затираются
                val old = (f["recovery"] ?: "").trim()
                if (old.isEmpty() || old == c) { f["recovery"] = c; App.toast("Резервные коды вписаны: ${c.lines().size} шт.") }
                else error = "В записи уже есть резервные коды — найденные в файле (${c.lines().size} шт.) не вписаны. Очистите поле, чтобы заменить."
            }
            if (t == null && c == null)
                error = if (isImage) "QR-код на картинке не найден. Возьмите скриншот покрупнее, чтобы код был целиком."
                        else "В файле нет ни ключа 2FA (ссылки otpauth:// или ключа из букв A–Z и цифр 2–7), ни резервных кодов."
        }
    }

    // ключи из файлов (как в Windows-версии): можно выбрать оба сразу — закрытый (часто без расширения) и .pub;
    // каждый сам ложится в своё поле: PRIVATE KEY → «Закрытый ключ», остальное → «Открытый»
    var keyAsk by remember { mutableStateOf<Map<String, String>?>(null) }
    fun putKeys(found: Map<String, String>) {
        f.putAll(found); error = ""
        App.toast(if (found.size == 2) "Загружена пара ключей" else if ("privatekey" in found) "Закрытый ключ загружен" else "Открытый ключ загружен")
    }
    val keyFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        reading = true
        scope.launch {
            val texts = withContext(Dispatchers.IO) {
                uris.take(4).map { u ->
                    try {
                        val b = ctx.contentResolver.openInputStream(u)?.use { it.readNBytesCompat(200_001) } ?: ByteArray(0)
                        if (b.size <= 200_000 && b.all { it.toInt() == 9 || it.toInt() == 10 || it.toInt() == 13 || it.toInt() in 32..126 }) String(b, Charsets.US_ASCII) else null
                    } catch (e: Exception) { null }
                }
            }
            reading = false
            val found = mutableMapOf<String, String>()
            for (t in texts.filterNotNull().filter { it.isNotBlank() }) found[if ("PRIVATE KEY" in t) "privatekey" else "publickey"] = t
            if (found.isEmpty()) { error = "Это не текстовый файл ключа (OpenSSH, PEM, ssh-…)."; return@launch }
            val busy = found.filter { (k, v) -> (f[k] ?: "").isNotBlank() && (f[k] ?: "").trim() != v.trim() }
            if (busy.isNotEmpty()) keyAsk = found else putKeys(found)
        }
    }

    /** Найденные резервные коды → поле; уже вписанные не затираются. */
    fun putCodes(codes: String?, where: String) {
        if (codes == null) { error = "В $where не нашлось резервных кодов: нужно хотя бы 4 кода (например «1234 5678» или «a1b2c-3d4e5»)."; return }
        val old = (f["recovery"] ?: "").trim()
        if (old.isNotEmpty() && old != codes) { error = "В записи уже есть резервные коды. Очистите поле, чтобы заменить их найденными (${codes.lines().size} шт.)."; return }
        f["recovery"] = codes; error = ""
        App.toast("Резервные коды вписаны: ${codes.lines().size} шт.")
    }

    val codesFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u == null) return@rememberLauncherForActivityResult
        reading = true
        scope.launch {
            val isImage = (ctx.contentResolver.getType(u) ?: "").startsWith("image/")
            val codes = withContext(Dispatchers.Default) {
                try {
                    if (isImage) QrImage.scan(ctx, u)?.let { Totp.findBackupCodes(it) }
                    else ctx.contentResolver.openInputStream(u)?.use { Totp.findBackupCodes(String(it.readNBytesCompat(5_000_000), Charsets.UTF_8)) }
                } catch (e: Exception) { null }
            }
            reading = false
            if (codes == null && isImage) error = "На картинке нет QR-кода с кодами. Фото или скриншот кодов распознаёт Windows-версия; на телефоне скопируйте коды текстом и нажмите «Из буфера»."
            else putCodes(codes, "файле")
        }
    }

    // сканер рисуется на месте редактора: введённое в форму не теряется
    if (scanning) { QrScanner(onResult = { scanning = false; applyOtp(it) }, onClose = { scanning = false }); return }

    fun collect(): Entry {
        val r = src.clone()
        r.kind = kind
        r.f.clear()
        for ((k, v) in f) if (v.isNotBlank()) r[k] = v
        r.title = (f["title"] ?: "").trim()
        r.custom = customs.filter { it.name.isNotBlank() || it.value.isNotBlank() }.map { CustomField(it.name.trim(), it.value, it.secret) }.toMutableList()
        return r
    }

    // автоблокировка не теряет введённое: черновик без проверок уходит в сейф (App.lock)
    val startHash = remember(id) { Serializer.hash(collect()) }
    DisposableEffect(id) {
        var last = startHash
        val draft = {
            val r = collect()
            val h = Serializer.hash(r)
            if (h == last) null else {
                last = h
                if (r.title.isEmpty()) r.title = "Черновик " + java.text.SimpleDateFormat("dd.MM.yyyy HH:mm", java.util.Locale.ROOT).format(java.util.Date())
                r
            }
        }
        App.draft = draft
        onDispose { if (App.draft === draft) App.draft = null }
    }

    fun save() {
        val r = collect()
        if (r.title.isEmpty()) { error = "Введите название — по нему вы будете находить запись."; return }
        if (r["totp"].isNotEmpty() && Totp.parse(r["totp"]) == null) { error = "Ключ 2FA не распознан. Исправьте его или очистите поле."; return }
        r.modified = Ticks.now()
        val i = s.data.entries.indexOfFirst { it.id == r.id }
        if (i >= 0) { Passwords.rememberOld(s.data.entries[i], r); s.data.entries[i] = r } else { r.created = Ticks.now(); s.data.entries.add(r) }
        if (App.save()) {
            App.toast(if (i >= 0) "Изменения сохранены" else "Запись добавлена")
            App.back()
            if (i < 0) App.go(Screen.Detail(r.id))
        }
    }

    Scaffold(
        containerColor = C.Bg,
        topBar = { BackBar(if (isNew) "Новая запись" else "Изменить") { IconButton(onClick = { save() }) { Icon(Icons.Filled.Check, "Сохранить", tint = C.Accent) } } },
    ) { pad ->
        Column(Modifier.padding(pad).imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 60.dp)) {
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val kinds = listOf(EntryKind.Account, EntryKind.Email, EntryKind.KeyCert, EntryKind.Note) + (if (src.kind == EntryKind.Media) listOf(EntryKind.Media) else emptyList())
                for (k in kinds) Chip(k.title, kind == k) { kind = k }
            }
            Field("Название *", f["title"] ?: "") { f["title"] = it }
            val probe = Entry(kindCode = kind.code).also { if ((f["keytype"] ?: "").isNotEmpty()) it["keytype"] = f["keytype"]!! }
            for (d in Kinds.fields(probe)) {
                if (d.action == FieldAction.Choice) {
                    val options = if (d.key == "service") Mail.all(s.data).map { it[0] } else d.choices ?: emptyList()
                    ChoiceField(d.label, f[d.key] ?: "", options) { v ->
                        f[d.key] = v
                        if (d.key == "service") Mail.all(s.data).firstOrNull { it[0] == v }?.let { if ((f["url"] ?: "").isEmpty()) f["url"] = it[1] }
                    }
                } else Field(d.label, f[d.key] ?: "", d.secret, d.multiline, d.mono, d.hint,
                    generate = if (d.action == FieldAction.Generate) ({ f[d.key] = Passwords.generate(20) }) else null) { f[d.key] = it }
                if (d.action == FieldAction.KeyFile && d.key == "privatekey")
                    OutlinedButton(onClick = { error = ""; keyFiles.launch(arrayOf("*/*")) }, enabled = !reading, modifier = Modifier.padding(top = 6.dp)) {
                        Text(if (reading) "Читаю ключи…" else "Ключи из файлов (можно оба сразу)")
                    }
                if (d.key == "recovery") Row(Modifier.padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    // резервные коды не переписывать руками: текстовый файл, QR-код или скопированный текст страницы
                    OutlinedButton(onClick = { error = ""; codesFile.launch(arrayOf("text/*", "image/*", "application/json", "application/octet-stream")) }, enabled = !reading) {
                        Text(if (reading) "Ищу коды…" else "Коды из файла")
                    }
                    OutlinedButton(onClick = { putCodes(clipText(ctx)?.let { Totp.findBackupCodes(it) }, "буфере") }) { Text("Из буфера") }
                }
                if (d.action == FieldAction.Totp)
                    TotpTools(f[d.key] ?: "", (f["title"] ?: "").trim(), reading, onScan = { error = ""; scanning = true },
                        onPicture = { error = ""; picture.launch(arrayOf("image/*", "text/*", "application/json", "application/octet-stream")) }) { f[d.key] = it }
            }

            Section("Свои поля")
            Text("Например: «PIN-код», «Кодовое слово», «Номер договора». Отметьте «Скрыто» для секретных.", color = C.Muted, fontSize = 12.5.sp)
            for (c in customs) {
                CardBox(Modifier.padding(top = 8.dp)) {
                    OutlinedTextField(c.name, { c.name = it }, label = { Text("Название поля") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    Field("Значение", c.value, c.secret) { c.value = it }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(c.secret, { c.secret = it }); Text("Скрыто", modifier = Modifier.weight(1f))
                        SmallBtn("Удалить поле", C.Bad) { customs.remove(c) }
                    }
                }
            }
            OutlinedButton(onClick = { customs.add(CustomRow("", "", false)) }, modifier = Modifier.padding(top = 10.dp)) { Text("+ Добавить поле") }

            if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 14.dp))
            Button(onClick = { save() }, modifier = Modifier.fillMaxWidth().padding(top = 20.dp).height(52.dp)) { Text("Сохранить") }
        }
    }

    aegisFile?.let { bytes ->
        AlertDialog(
            onDismissRequest = { aegisFile = null; aegisPwd = "" },
            title = { Text("Пароль Aegis") },
            text = {
                Column {
                    Text("Это экспорт Aegis, он зашифрован. Пароль хранилища Aegis (тот, которым вы открываете Aegis):", color = C.Muted)
                    Spacer(Modifier.height(10.dp))
                    PasswordField(aegisPwd, "Пароль Aegis") { aegisPwd = it }
                    if (error.isNotEmpty()) Text(error, color = C.Bad, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
                }
            },
            confirmButton = { TextButton(onClick = { val p = aegisPwd; aegisPwd = ""; openAegis(bytes, p) }, enabled = aegisPwd.isNotEmpty() && !reading) { Text("Открыть") } },
            dismissButton = { TextButton(onClick = { aegisFile = null; aegisPwd = ""; error = "" }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }

    aegisChoice?.let { list ->
        AlertDialog(
            onDismissRequest = { aegisChoice = null },
            title = { Text("Какой код вставить?") },
            text = {
                Column(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                    for (it in list) TextButton(onClick = { aegisChoice = null; putAegis(it) }, modifier = Modifier.fillMaxWidth()) {
                        Text((if (it.issuer.isNotEmpty() && it.name.isNotEmpty()) it.issuer + " · " + it.name else it.issuer + it.name).ifEmpty { "без названия" },
                            modifier = Modifier.fillMaxWidth())
                    }
                }
            },
            confirmButton = { TextButton(onClick = { aegisChoice = null }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }

    keyAsk?.let { found ->
        AlertDialog(
            onDismissRequest = { keyAsk = null },
            title = { Text("Заменить ключи?") },
            text = { Text("В записи уже есть " + found.keys.filter { (f[it] ?: "").isNotBlank() }.joinToString(" и ") { if (it == "privatekey") "закрытый" else "открытый" } +
                " ключ. Заменить ключами из файлов?", color = C.Muted) },
            confirmButton = { TextButton(onClick = { keyAsk = null; putKeys(found) }) { Text("Заменить", color = C.Warn) } },
            dismissButton = { TextButton(onClick = { keyAsk = null }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }
}

@Composable
private fun Field(label: String, value: String, secret: Boolean = false, multiline: Boolean = false, mono: Boolean = false,
                  hint: String? = null, generate: (() -> Unit)? = null, onChange: (String) -> Unit) {
    var shown by remember { mutableStateOf(!secret) }
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) },
        placeholder = if (hint != null) ({ Text(hint, color = C.Faint) }) else null,
        singleLine = !multiline, minLines = if (multiline) 3 else 1,
        visualTransformation = if (shown || multiline) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = if (secret) KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false) else KeyboardOptions.Default,
        textStyle = TextStyle(fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default, fontSize = 16.sp),
        trailingIcon = if (secret || generate != null) ({
            Row {
                if (generate != null) SmallBtn("Создать") { generate(); shown = true }
                if (secret && !multiline) SmallBtn(if (shown) "Скрыть" else "Показ.", C.Muted) { shown = !shown }
            }
        }) else null,
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
    )
}

/** Под полем «2FA»: QR камерой или с картинки, параметры (алгоритм, цифры, период) и живой код — как в Google Authenticator. */
@Composable
private fun TotpTools(value: String, title: String, reading: Boolean, onScan: () -> Unit, onPicture: () -> Unit, onChange: (String) -> Unit) {
    var params by remember { mutableStateOf(false) }
    val p = remember(value) { Totp.parse(value) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(Unit) { while (true) { delay(1000); now = System.currentTimeMillis() / 1000 } }
    Row(Modifier.horizontalScroll(rememberScrollState()).padding(top = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = onScan, enabled = !reading) { Text("Сканировать QR") }
        OutlinedButton(onClick = onPicture, enabled = !reading) { Text(if (reading) "Ищу ключ…" else "QR или файл") }
        OutlinedButton(onClick = { params = !params }) { Text(if (params) "Скрыть параметры" else "Параметры") }
    }
    val note = when {
        value.isBlank() -> "Ключ сайт показывает при включении 2FA (обычно под QR-кодом). Можно вставить и ссылку otpauth://" to C.Muted
        p == null -> "Ключ не распознан — проверьте, что скопирован полностью (буквы A–Z и цифры 2–7)." to C.Bad
        else -> {
            val extra = if (p.algorithm != "SHA1" || p.digits != 6 || p.period != 30) "  ·  ${p.algorithm}, ${p.digits} цифр, ${p.period} с" else ""
            "✓ Код сейчас: ${Totp.pretty(Totp.code(p, now))}  ·  ещё ${Totp.secondsLeft(p, now)} с$extra" to C.Good
        }
    }
    Text(note.first, color = note.second, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
    if (!params) return
    CardBox(Modifier.padding(top = 8.dp)) {
        if (p == null) { Text("Сначала введите ключ или отсканируйте QR-код.", color = C.Muted); return@CardBox }
        // поле хранит ключ (обычные настройки) или ссылку otpauth://totp/ с параметрами — тот же формат, что на ПК
        fun set(alg: String = p.algorithm, digits: Int = p.digits, period: Int = p.period) {
            Totp.build(p.secret, alg, digits, period, p.label.ifEmpty { title })?.let(onChange)
        }
        Text("Обычно менять не нужно: почти все сайты используют SHA1, 6 цифр, 30 секунд. Меняйте, только если сайт указал другое.", color = C.Muted, fontSize = 12.5.sp)
        Text("Алгоритм", color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { for (a in Totp.ALGORITHMS) Chip(a, p.algorithm == a) { set(alg = a) } }
        Text("Цифр в коде", color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { for (d in 6..8) Chip("$d", p.digits == d) { set(digits = d) } }
        Text("Новый код каждые, секунд", color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (sec in listOf(15, 30, 60, 90, 120)) Chip("$sec", p.period == sec) { set(period = sec) }
        }
    }
}

@Composable
private fun ChoiceField(label: String, value: String, options: List<String>, onPick: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(Modifier.padding(top = 8.dp)) {
        OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth().height(56.dp)) {
            Column(Modifier.weight(1f)) {
                Text(label, color = C.Muted, fontSize = 11.5.sp)
                Text(value.ifEmpty { "не выбрано" }, color = if (value.isEmpty()) C.Faint else C.Text)
            }
            Text("▾", color = C.Muted)
        }
        DropdownMenu(open, { open = false }, containerColor = C.Panel) {
            for (o in options) DropdownMenuItem(text = { Text(o) }, onClick = { onPick(o); open = false })
            if (value.isNotEmpty()) DropdownMenuItem(text = { Text("— очистить", color = C.Muted) }, onClick = { onPick(""); open = false })
        }
    }
}

// ───────────────────────── Синхронизация ─────────────────────────
/** Один раз выбрать устройство (флешку или папку) — дальше одна кнопка: сейф на нём находится сам, нет — создаётся WhiteDawn.wdsync. */
@Composable
fun SyncScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val s = App.session ?: return
    App.rev
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var device by remember { mutableStateOf(App.store.deviceName) }
    var askCreate by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<Triple<Uri, Payload, String>?>(null) }
    var restore by remember { mutableStateOf<Pair<Uri, ByteArray>?>(null) }
    var pwd by remember { mutableStateOf("") }

    var skewAsk by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    // первый слой: перед синхронизацией подтвердить ПИН (чтобы со стороны данные не слили, пока сейф открыт)
    var pinOk by remember { mutableStateOf(!s.hasPin) }
    var gated by remember { mutableStateOf<(() -> Unit)?>(null) }
    fun gate(action: () -> Unit) {
        // подставной сейф на устройство ничего не пишет; ответ — как при обычной недоступной флешке
        val go = { if (s.isDuress) error = "«${device.ifEmpty { "Устройство" }}» недоступно. Подключите флешку или выберите устройство заново." else action() }
        if (pinOk) go() else gated = go
    }

    /** other == null — файла ещё нет, он создаётся. Сейф читается и пишется потоком: с медиа он весит сотни МБ. */
    fun run(target: Uri, other: Payload?, password: String?, name: String, allowClockSkew: Boolean = false) {
        busy = true; error = ""; result = ""; restore = null
        scope.launch {
            try {
                val r = withContext(Dispatchers.IO) {
                    if (other != null) App.store.saveProgramFrom(other)   // программа .exe — пока файл ещё старый
                    val plan = s.syncFrom(other, password, name, allowClockSkew)
                    try {
                        App.store.writeWith { plan.writeHere(it) }            // сначала телефон, потом устройство
                        // записи там те же — флешку не переписываем (большой сейф пишется на неё долго)
                        if (other == null || !plan.report.nothingToDo) Files.writeWith(ctx, target) { plan.writeThere(it) }
                    } finally { plan.close() }
                    plan.report
                }
                App.rev++
                if (s.pinAdopted) {
                    s.pinAdopted = false
                    App.refreshNeedPin()
                    App.alert = "ПИН и метка с ПК перенесены на телефон.\n\nСо следующего входа телефон спросит тот же ПИН, что и компьютер, а потом мастер-пароль."
                }
                result = when {
                    other == null -> "Создан файл $name на «${device.ifEmpty { "устройстве" }}». Записей в нём: ${r.addedThere}.\n\nWindows-версия найдёт его сама, когда вставите флешку в ПК."
                    r.nothingToDo -> "Сейфы уже одинаковые — менять нечего."
                    else -> "Готово.\n\nНа телефоне: " + SyncReport.line(r.addedHere, r.changedHere, r.deletedHere) +
                        "\nНа устройстве: " + SyncReport.line(r.addedThere, r.changedThere, r.deletedThere) +
                        (if (r.deletedHere + r.deletedThere > 0) "\n\nУдалённое лежит в корзине ${TrashBin.DAYS} дней: Настройки → Корзина." else "")
                }
            } catch (e: WrongPassword) { error = "Неверный пароль того сейфа." }
            catch (e: ClockSkew) { skewAsk = e.text to { run(target, other, password, name, true) } }
            catch (e: Exception) { error = "Синхронизация не выполнена: " + (e.message ?: e.javaClass.simpleName) }
            finally { busy = false }
        }
    }

    /** Файл найден или выбран: проверить и синхронизировать (или спросить пароль, если это чужой сейф). */
    fun withFile(target: Uri, src: Source, name: String) {
        val payload = try { Payload.locate(src) } catch (e: Exception) { null }
        when {
            payload == null -> {
                error = "В файле «$name» нет целого сейфа (испорчен или это другой файл)."
                // испорченный .exe небольшого размера (только программа) — можно записать в него сейф с телефона
                val head = try { src.read(0, minOf(src.size, 2L).toInt()) } catch (e: Exception) { ByteArray(0) }
                if (head.size == 2 && head[0] == 'M'.code.toByte() && head[1] == 'Z'.code.toByte() && src.size <= 20_000_000)
                    restore = target to src.read(0, src.size.toInt())
            }
            VaultCodec.sameKeys(payload.head(), s.keys) -> run(target, payload, null, name)
            else -> pending = Triple(target, payload, name)
        }
    }

    fun start() {
        val tree = App.store.deviceUri ?: return
        busy = true; error = ""; result = ""; restore = null
        scope.launch {
            try {
                val found = withContext(Dispatchers.IO) { Device.find(ctx, tree) }
                if (found == null) { busy = false; askCreate = true; return@launch }
                val src = withContext(Dispatchers.IO) { Files.source(ctx, found.uri) }
                busy = false
                withFile(found.uri, src, found.name)
            } catch (e: Exception) {
                busy = false
                error = "«${device.ifEmpty { "Устройство" }}» недоступно. Подключите флешку или выберите устройство заново."
            }
        }
    }

    val pickDevice = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { u ->
        if (u != null) {
            Files.keep(ctx, u)
            App.store.deviceUri = u
            App.store.deviceName = Device.label(ctx, u)
            device = App.store.deviceName
            start()
        }
    }
    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) {
            Files.keep(ctx, u)
            val name = Files.name(ctx, u)
            val src = try { Files.source(ctx, u) } catch (e: Exception) { null }
            if (src == null) error = "Файл «$name» не читается." else withFile(u, src, name)
        }
    }

    Scaffold(containerColor = C.Bg, topBar = { BackBar("Синхронизация") }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
            Text("Телефон находит сейф на флешке сам (WhiteDawn.wdsync или WhiteDawnSafe.exe) и обменивается изменениями в обе стороны: " +
                "по каждой записи остаётся более свежая правка, удалённое удаляется и там. Файл зашифрован и подписан — без мастер-пароля его не прочитать и не подменить.",
                color = C.Muted, fontSize = 13.5.sp)
            Section("Устройство")
            CardBox {
                Text(device.ifEmpty { "не выбрано" }, fontWeight = FontWeight.SemiBold)
                val last = s.data.journal.lastOrNull { it.action == ChangeAction.Synced }
                Text(if (last == null) "Синхронизаций ещё не было." else "Последняя: " + fmt(last.whenTicks) + " — " + last.device, color = C.Muted, fontSize = 13.sp)
            }
            if (SyncAll.trees(ctx).isNotEmpty()) {
                Button(onClick = { gate { App.syncAll(auto = false) } }, enabled = !busy && !App.saving,
                    modifier = Modifier.fillMaxWidth().padding(top = 16.dp).height(52.dp)) { Text("Синхронизировать всё") }
                Text("Все подключённые флешки и папки, выбранные раньше. В конце — где обновлено, а где нет. " +
                    "При входе в сейф это происходит само, если флешка подключена.", color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            }
            OutlinedButton(onClick = { gate { if (App.store.deviceUri == null) pickDevice.launch(null) else start() } }, enabled = !busy,
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) {
                Text(if (App.store.deviceUri == null) "Выбрать устройство и синхронизировать" else "Только «${device.ifEmpty { "устройство" }}»")
            }
            OutlinedButton(onClick = { gate { pickDevice.launch(null) } }, enabled = !busy, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                Text(if (App.store.deviceUri == null) "Выбрать устройство" else "Другое устройство")
            }
            Text("Выбирайте саму флешку (USB-накопитель). В эмуляторе флешки нет — подойдёт папка, например Documents.",
                color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            if (busy) Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 14.dp)) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = C.Accent)
                Text("Синхронизирую…", color = C.Muted, modifier = Modifier.padding(start = 10.dp))
            }
            if (result.isNotEmpty()) CardBox(Modifier.padding(top = 16.dp)) { Text(result, color = C.Good) }
            if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 14.dp))
            restore?.let { (uri, program) ->
                OutlinedButton(onClick = {
                    scope.launch {
                        try {
                            // только данные: ПИН-слой телефона в .exe на флешке не кладётся; пишется потоком
                            withContext(Dispatchers.IO) {
                                Files.writeWith(ctx, uri) { o ->
                                    o.write(program)
                                    val c = CountingOutputStream(o)
                                    s.dataTo(c)
                                    val w = BinWriter(o); w.long(c.count); w.bytes("WDVAULT!".toByteArray(Charsets.US_ASCII))
                                }
                            }
                            error = ""; restore = null; result = "Сейф с телефона записан в этот файл."
                        } catch (e: Exception) { error = "Не удалось записать: " + e.message }
                    }
                }, modifier = Modifier.fillMaxWidth().padding(top = 10.dp)) { Text("Записать сейф с телефона в этот файл") }
            }
            TextButton(onClick = { gate { pickFile.launch(arrayOf("*/*")) } }, enabled = !busy, modifier = Modifier.padding(top = 18.dp)) {
                Text("Выбрать файл вручную…", color = C.Muted)
            }
        }
    }

    gated?.let {
        PinConfirmDialog(s, onConfirmed = { pinOk = true; val a = gated; gated = null; a?.invoke() }, onDismiss = { gated = null })
    }

    if (askCreate) AlertDialog(
        onDismissRequest = { askCreate = false },
        title = { Text("Сейфа на устройстве нет") },
        text = { Text("Создать на «${device.ifEmpty { "устройстве" }}» файл ${Session.SYNC_FILE}? В нём будут ваши записи в зашифрованном виде — открыть его можно только мастер-паролем. Windows-версия найдёт его сама.", color = C.Muted) },
        confirmButton = {
            TextButton(onClick = {
                askCreate = false
                val tree = App.store.deviceUri ?: return@TextButton
                scope.launch {
                    try { val u = withContext(Dispatchers.IO) { Device.create(ctx, tree) }; run(u, null, null, Session.SYNC_FILE) }
                    catch (e: Exception) { error = "Не удалось создать файл: " + e.message }
                }
            }) { Text("Создать") }
        },
        dismissButton = { TextButton(onClick = { askCreate = false }) { Text("Отмена") } },
        containerColor = C.Panel,
    )

    skewAsk?.let { (text, go) ->
        AlertDialog(
            onDismissRequest = { skewAsk = null },
            title = { Text("Часы не сходятся") },
            text = { Text(text, color = C.Muted) },
            confirmButton = { TextButton(onClick = { skewAsk = null; go() }) { Text("Всё равно синхронизировать", color = C.Warn) } },
            dismissButton = { TextButton(onClick = { skewAsk = null }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }

    pending?.let { (target, file, name) ->
        AlertDialog(
            onDismissRequest = { pending = null; pwd = "" },
            title = { Text("Другой сейф") },
            text = { Column { Text("«$name» — не копия сейфа телефона. Мастер-пароль того сейфа:", color = C.Muted); Spacer(Modifier.height(10.dp)); PasswordField(pwd, "Мастер-пароль") { pwd = it } } },
            confirmButton = { TextButton(onClick = { pending = null; val p = pwd; pwd = ""; run(target, file, p, name) }, enabled = pwd.isNotEmpty()) { Text("Синхронизировать") } },
            dismissButton = { TextButton(onClick = { pending = null; pwd = "" }) { Text("Отмена") } },
            containerColor = C.Panel,
        )
    }
}

// ───────────────────────── Корзина ─────────────────────────
@Composable
fun TrashScreen() {
    val s = App.session ?: return
    App.rev
    val items = s.data.trash.sortedByDescending { it.whenTicks }
    Scaffold(containerColor = C.Bg, topBar = { BackBar("Корзина") }) { pad ->
        LazyColumn(Modifier.padding(pad), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 40.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            item {
                Text("Удалённые записи — здесь, вручную или при синхронизации, ${TrashBin.DAYS} дней. «Вернуть» — и при следующей синхронизации " +
                    "запись вернётся на флешку и ПК.", color = C.Muted, fontSize = 13.5.sp, modifier = Modifier.padding(bottom = 8.dp))
            }
            if (items.isEmpty()) item { Text("Корзина пуста.", color = C.Muted, modifier = Modifier.padding(top = 12.dp)) }
            items(items, key = { it.entry.id }) { t ->
                val left = maxOf(0L, TrashBin.DAYS - (Ticks.now() - t.whenTicks) / Ticks.DAY)
                CardBox {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Avatar(t.entry, 38)
                        Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                            Text(t.entry.title.ifEmpty { t.entry.kind.title }, fontWeight = FontWeight.SemiBold, maxLines = 1)
                            Text("удалено " + fmt(t.whenTicks) + "  ·  ещё $left дн", color = C.Muted, fontSize = 12.sp)
                        }
                        OutlinedButton(onClick = {
                            TrashBin.restore(s.data, t)
                            if (App.save()) App.toast("Запись возвращена")
                        }) { Text("Вернуть") }
                    }
                }
            }
        }
    }
}

// ───────────────────────── Журнал ─────────────────────────
@Composable
fun JournalScreen() {
    val s = App.session ?: return
    App.rev
    var filter by remember { mutableIntStateOf(0) }
    val items = s.data.journal.filter { filter == 0 || it.actionCode == filter }.sortedByDescending { it.whenTicks }.take(500)
    val alive = s.data.entries.map { it.id }.toHashSet()
    Scaffold(containerColor = C.Bg, topBar = { BackBar("Журнал изменений") }) { pad ->
        Column(Modifier.padding(pad)) {
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for ((k, t) in listOf(0 to "Все", 1 to "Добавлено", 2 to "Изменено", 3 to "Удалено", 4 to "Синхронизации")) Chip(t, filter == k) { filter = k }
            }
            LazyColumn(contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 40.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (items.isEmpty()) item { Text("Пока пусто. Записи появятся после первых изменений.", color = C.Muted, modifier = Modifier.padding(top = 20.dp)) }
                var day: LocalDate? = null
                for (c in items) {
                    val d = Ticks.toLocal(c.whenTicks).toLocalDate()
                    if (d != day) {
                        day = d
                        val today = LocalDate.now()
                        val head = if (d == today) "Сегодня" else if (d == today.minusDays(1)) "Вчера" else "%02d.%02d.%04d".format(d.dayOfMonth, d.monthValue, d.year)
                        item(key = "h$d") { Section(head) }
                    }
                    item(key = c.key) { JournalRow(c, c.action != ChangeAction.Synced && c.action != ChangeAction.Deleted && c.entryId !in alive) }
                }
            }
        }
    }
}

@Composable
private fun JournalRow(c: Change, gone: Boolean) {
    val (mark, color) = when (c.action) {
        ChangeAction.Added -> "+" to C.Good
        ChangeAction.Changed -> "✎" to C.Warn
        ChangeAction.Deleted -> "×" to C.Bad
        else -> "⟳" to C.Muted
    }
    CardBox {
        Row(verticalAlignment = Alignment.CenterVertically) {
            val t = Ticks.toLocal(c.whenTicks)
            Text("%02d:%02d".format(t.hour, t.minute), color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.width(48.dp))
            Text(mark, color = color, fontSize = 18.sp, fontWeight = FontWeight.Bold, modifier = Modifier.width(26.dp))
            Column(Modifier.weight(1f)) {
                Text(if (c.action == ChangeAction.Synced) "Синхронизация с " + c.title else c.title.ifEmpty { "без названия" }, fontWeight = FontWeight.SemiBold, maxLines = 1)
                Text((if (c.action == ChangeAction.Synced) "" else c.action.verb + "  ·  ") + c.device + if (gone) "  ·  позже удалено" else "", color = C.Muted, fontSize = 12.sp)
            }
        }
    }
}

// ───────────────────────── Настройки ─────────────────────────
@Composable
fun SettingsScreen() {
    val s = App.session ?: return
    App.rev
    var askWipe by remember { mutableStateOf(false) }
    Scaffold(containerColor = C.Bg, topBar = { BackBar("Настройки") }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 40.dp)) {
            Section("Язык / Language")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Chip("Русский", !Lang.en) { Lang.set("ru") }
                Chip("English", Lang.en) { Lang.set("en") }
            }
            Text("Язык интерфейса. Названия и содержимое ваших записей не переводятся.",
                color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp, bottom = 10.dp))
            CardBox {
                Text("Защита экрана включена всегда", color = C.Good, fontWeight = FontWeight.SemiBold)
                Text("Скриншоты и запись экрана запрещены, в списке недавних приложений содержимое скрыто.", color = C.Muted, fontSize = 13.sp)
            }
            Section("Автоблокировка в фоне")
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (m in listOf(1, 3, 5, 10, 30, 0)) Chip(if (m == 0) "никогда" else "$m мин", s.data.autoLockMinutes == m) {
                    s.data.autoLockMinutes = m; App.save()
                }
            }
            Text("Через сколько минут в фоне сейф закрывается и снова спрашивает пароль. Если телефон перезапустит приложение — тоже спросит.",
                color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
            Section("Очищать буфер обмена через")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (c in listOf(10, 20, 30, 60)) Chip("$c с", s.data.clipboardSeconds == c) { s.data.clipboardSeconds = c; App.save() }
            }
            Section("Сейф")
            CardBox {
                Text("Записей: ${s.data.entries.size}", fontWeight = FontWeight.SemiBold)
                Text("В журнале устройство называется «$deviceName».", color = C.Muted, fontSize = 13.sp)
                Text("Устройство для синхронизации: " + App.store.deviceName.ifEmpty { "не выбрано" }, color = C.Muted, fontSize = 13.sp)
            }
            OutlinedButton(onClick = { App.go(Screen.Journal) }, modifier = Modifier.fillMaxWidth().padding(top = 10.dp)) { Text("Журнал изменений (${s.data.journal.size})") }
            OutlinedButton(onClick = { App.go(Screen.Trash) }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text("Корзина (${s.data.trash.size})") }
            OutlinedButton(onClick = { App.go(Screen.Sync) }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text("Синхронизация с флешкой") }
            AegisImportButton()
            OutlinedButton(onClick = { App.lock() }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text("Заблокировать") }

            Section("Защита входа — ПИН и метка")
            if (s.isDuress) {
                // подставной сейф: метка и журнал как обычно, менять первый слой нечем (кнопок нет)
                val m = s.mark!!
                CardBox {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        MarkPattern(m.pattern, 52)
                        Column(Modifier.padding(start = 14.dp)) {
                            Text(m.name.ifEmpty { "ПИН включён" }, fontWeight = FontWeight.SemiBold)
                            Text(if (m.phrase.isEmpty()) "Личная метка задана" else "« ${m.phrase} »", color = C.Muted, fontSize = 12.5.sp)
                            Text("Входов: ${m.loginCount}", color = C.Muted, fontSize = 12.sp)
                        }
                    }
                }
                OutlinedButton(onClick = { App.go(Screen.Attempts) }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("Журнал входов (${m.attempts.size})") }
            } else if (s.hasPin) {
                val m = s.mark!!
                CardBox {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        MarkPattern(m.pattern, 52)
                        Column(Modifier.padding(start = 14.dp)) {
                            Text(m.name.ifEmpty { "ПИН включён" }, fontWeight = FontWeight.SemiBold)
                            Text(if (m.phrase.isEmpty()) "Личная метка задана" else "« ${m.phrase} »", color = C.Muted, fontSize = 12.5.sp)
                            Text("Входов: ${m.loginCount}", color = C.Muted, fontSize = 12.sp)
                        }
                    }
                }
                Text("ПИН открывает только метку — сами записи держит мастер-пароль. Главный знак подлинности — ваша метка, а не надпись.",
                    color = C.Muted, fontSize = 12.5.sp, modifier = Modifier.padding(top = 8.dp))
                OutlinedButton(onClick = { App.go(Screen.PinSetup) }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("Сменить ПИН и метку") }
                OutlinedButton(onClick = { App.go(Screen.Attempts) }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text("Журнал входов (${m.attempts.size})") }
                OutlinedButton(onClick = {
                    if (s.hasDuressPin) { s.removeDuressPin(); App.save(); App.toast("Подставной ПИН убран") } else App.go(Screen.DuressSetup)
                }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) { Text(if (s.hasDuressPin) "Убрать ПИН под принуждением" else "Задать ПИН под принуждением") }
                OutlinedButton(onClick = { s.removePin(); if (App.save()) { App.refreshNeedPin(); App.pinMark = null; App.toast("ПИН убран") } },
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp), colors = ButtonDefaults.outlinedButtonColors(contentColor = C.Bad)) { Text("Убрать ПИН и метку") }
            } else if (s.enteredWithoutPin) {
                Text("Вы вошли без ПИНа. Чтобы задать новый ПИН, сначала уберите старый (это удалит метку и подставной ПИН).", color = C.Muted, fontSize = 13.sp)
                OutlinedButton(onClick = { s.removePin(); if (App.save()) { App.refreshNeedPin(); App.toast("ПИН убран") } },
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp), colors = ButtonDefaults.outlinedButtonColors(contentColor = C.Bad)) { Text("Убрать ПИН и метку") }
            } else {
                Text("Первый слой: ПИН открывает вашу личную метку (имя, фразу, узор) до мастер-пароля. По метке вы сразу видите, что перед вами ваш сейф, а не подделка.",
                    color = C.Muted, fontSize = 13.sp)
                OutlinedButton(onClick = { App.go(Screen.PinSetup) }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("Настроить ПИН и метку") }
            }

            Section("Опасно")
            OutlinedButton(onClick = { askWipe = true }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.outlinedButtonColors(contentColor = C.Bad)) {
                Text("Удалить сейф с этого телефона")
            }
            Text("WhiteDawn Vault для Android 1.0", color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 24.dp))
        }
    }
    if (askWipe) AlertDialog(
        onDismissRequest = { askWipe = false },
        title = { Text("Удалить сейф с телефона?") },
        text = { Text("Файл на флешке и сейф на ПК не тронутся. Правки, которые ещё не синхронизированы, пропадут.") },
        confirmButton = {
            TextButton(onClick = { askWipe = false; App.lock(); App.store.wipe(); App.hasVault = false }) { Text("Удалить", color = C.Bad) }
        },
        dismissButton = { TextButton(onClick = { askWipe = false }) { Text("Отмена") } },
        containerColor = C.Panel,
    )
}
/** Не больше max байт из потока: текстовый файл с ключом 2FA маленький, а выбрать могут что угодно. */
private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (out.size() < max) {
        val n = read(buf, 0, minOf(buf.size, max - out.size()))
        if (n < 0) break
        out.write(buf, 0, n)
    }
    return out.toByteArray()
}

/** Текст из буфера обмена (null — там не текст). */
private fun clipText(ctx: android.content.Context): String? {
    val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
    val clip = cm.primaryClip ?: return null
    if (clip.itemCount == 0) return null
    return clip.getItemAt(0).coerceToText(ctx)?.toString()
}
