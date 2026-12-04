// WhiteDawn Vault (Android) — экраны: первый запуск, вход, список, запись.
@file:OptIn(ExperimentalMaterial3Api::class)

package com.whitedawn.safe

import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.whitedawn.safe.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun PasswordField(value: String, label: String, enabled: Boolean = true, onDone: () -> Unit = {}, onChange: (String) -> Unit) {
    var shown by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) }, singleLine = true, enabled = enabled,
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done, autoCorrectEnabled = false),
        keyboardActions = KeyboardActions(onDone = { onDone() }),
        trailingIcon = { SmallBtn(if (shown) "Скрыть" else "Показ.", C.Muted) { shown = !shown } },
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun BusyLine(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 14.dp)) {
        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = C.Accent)
        Text(text, color = C.Muted, modifier = Modifier.padding(start = 10.dp))
    }
}

// ───────────────────────── Первый запуск ─────────────────────────
@Composable
fun WelcomeScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var uri by remember { mutableStateOf<Uri?>(null) }
    var name by remember { mutableStateOf("") }
    var fileName by remember { mutableStateOf("") }
    var pwd by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var device by remember { mutableStateOf<Pair<Uri, String>?>(null) }
    // файл проверяется сразу после выбора: ярлык (.lnk) или чужой файл не доходит до ввода пароля
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u == null) return@rememberLauncherForActivityResult
        val n = Files.name(ctx, u)
        // читаются только начало и конец файла: сейф с медиа может весить сотни МБ
        val src = try { Files.source(ctx, u) } catch (e: Exception) { null }
        val ok = src != null && try { Payload.locate(src) != null } catch (e: Exception) { false }
        if (!ok) {
            uri = null; name = ""
            error = when {
                n.endsWith(".lnk", ignoreCase = true) -> "«$n» — это ярлык, а не сейф. Выберите сам файл WhiteDawn Vault.exe."
                src == null -> "Файл «$n» не читается."
                else -> "В файле «$n» (${sizeText(src.size)}) нет сейфа WhiteDawn. Выберите WhiteDawn Vault.exe с вашими данными."
            }
            return@rememberLauncherForActivityResult
        }
        Files.keep(ctx, u); uri = u; fileName = n; name = n + "  ·  " + sizeText(src!!.size); error = ""; device = null
    }

    // устройство (флешка или папка): сейф на нём находится сам — WhiteDawn.wdsync или WhiteDawnSafe.exe
    val pickDevice = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { t ->
        if (t == null) return@rememberLauncherForActivityResult
        Files.keep(ctx, t)
        val label = Device.label(ctx, t)
        busy = true; error = ""
        scope.launch {
            try {
                val found = withContext(Dispatchers.IO) { Device.find(ctx, t) }
                if (found == null) { uri = null; error = "На «$label» нет сейфа WhiteDawn (WhiteDawn.wdsync или WhiteDawnSafe.exe). Создайте его на ПК кнопкой ⟳ «Синхронизировать с флешкой»." }
                else {
                    val size = withContext(Dispatchers.IO) { Files.sizeOf(ctx, found.uri) }
                    uri = found.uri; fileName = found.name; name = "$label / ${found.name}  ·  ${sizeText(size)}"; device = t to label
                }
            } catch (e: Exception) { error = "«$label» не читается: " + (e.message ?: "") }
            finally { busy = false }
        }
    }

    fun open() {
        val u = uri ?: return
        if (pwd.isEmpty() || busy) return
        busy = true; error = ""
        scope.launch {
            try {
                val ses = withContext(Dispatchers.IO) {
                    val p = Payload.locate(Files.source(ctx, u)) ?: throw CorruptVault("В этом файле нет сейфа WhiteDawn.")
                    val s = Session.openFrom(p, pwd, null, null, deviceName)
                    // блок данных (копия потоком) и ПИН-слой файла как есть: телефон спросит тот же ПИН, что и ПК
                    val tail = p.tail()
                    App.store.writeWith { o -> p.open(0, p.blockLen).use { copyStream(it, o, p.blockLen) }; MarkCodec.blocksIn(tail).forEach { o.write(it) } }
                    App.store.saveProgramFrom(p)
                    s
                }
                App.store.sourceUri = u; App.store.sourceName = fileName
                device?.let { (t, label) -> App.store.deviceUri = t; App.store.deviceName = label }
                pwd = ""
                App.session = ses
                App.hasVault = true
                App.home()
            } catch (e: WrongPassword) { error = "Неверный мастер-пароль." }
            catch (e: Exception) { error = e.message ?: "Не удалось открыть файл." }
            finally { busy = false }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(24.dp))
        Halo(140) { Logo(88) }
        Text("WhiteDawn Vault", fontSize = 26.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
        Text(
            "Подключите флешку с сейфом (через OTG-переходник) и выберите её — сейф найдётся сам. " +
                "Телефон сохранит свою зашифрованную копию и будет синхронизироваться с флешкой в обе стороны.",
            color = C.Muted, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 10.dp, bottom = 24.dp),
        )
        Button(onClick = { pickDevice.launch(null) }, enabled = !busy, modifier = Modifier.fillMaxWidth().height(52.dp)) {
            Text("Найти сейф на устройстве")
        }
        OutlinedButton(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !busy, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
            Text("Выбрать файл вручную")
        }
        if (uri != null) {
            CardBox(Modifier.padding(top = 18.dp)) {
                Text("Файл", color = C.Muted, fontSize = 12.5.sp)
                Text(name, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.height(16.dp))
            PasswordField(pwd, "Мастер-пароль", enabled = !busy, onDone = { open() }) { pwd = it }
            Button(onClick = { open() }, enabled = !busy && pwd.isNotEmpty(), modifier = Modifier.fillMaxWidth().padding(top = 14.dp).height(52.dp)) {
                Text("Открыть и сохранить на телефоне")
            }
            if (busy) BusyLine("Проверяю пароль — несколько секунд…")
        }
        if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 12.dp))
    }
}

// ───────────────────────── Вход ─────────────────────────
@Composable
fun UnlockScreen() {
    val scope = rememberCoroutineScope()
    var pwd by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var attempts by remember { mutableIntStateOf(0) }
    var waitLeft by remember { mutableIntStateOf(0) }

    LaunchedEffect(waitLeft) { if (waitLeft > 0) { delay(1000); waitLeft-- } }

    val mark = App.pinMark
    val duress = mark != null && mark.duress

    fun open() {
        if (pwd.isEmpty() || busy || waitLeft > 0) return
        busy = true; error = ""
        scope.launch {
            try {
                val s = withContext(Dispatchers.Default) {
                    val payload = App.store.payload()
                    val ses = if (duress) Session.openDuressFrom(payload, mark!!, App.pinValue!!, deviceName)
                              else Session.openFrom(payload, pwd, mark, App.pinValue, deviceName)
                    if (mark != null) {
                        for (f in PinGate.sessionFails) ses.mark?.attempts?.add(PinAttempt(f, deviceName, PinAttempt.FAIL))
                        PinGate.sessionFails.clear()
                        ses.recordLogin(if (duress) PinAttempt.DURESS else PinAttempt.OK)
                        App.store.writeWith { ses.commitTo(it) }
                    }
                    ses
                }
                pwd = ""
                App.session = s
                App.home()
                if (s.pinLayerMissing) App.alert = "ПИН на этом телефоне был включён, но из сейфа он пропал — первый слой кто-то вырезал.\n\n" +
                    "Данные целы (их защищает мастер-пароль). Задайте ПИН заново: Настройки → «Настроить ПИН и метку»."
            } catch (e: WrongPassword) {
                attempts++
                waitLeft = if (attempts < 3) 0 else minOf(60, 1 shl (attempts - 2))
                error = "Неверный пароль."
            } catch (e: Exception) { error = e.message ?: "Ошибка" }
            finally { busy = false }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(if (mark != null) 24.dp else 48.dp))
        Halo(140) { Logo(88) }
        Text("WhiteDawn Vault", fontSize = 26.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
        // одинаково и под принуждением — иначе подставной вход видно
        Text("Введите мастер-пароль", color = C.Muted, modifier = Modifier.padding(top = 4.dp, bottom = if (mark != null) 14.dp else 26.dp))
        if (mark != null) {
            MarkFull(mark, 80)
            MarkReport(mark)
            Spacer(Modifier.height(18.dp))
        }
        PasswordField(pwd, "Мастер-пароль", enabled = !busy && waitLeft == 0, onDone = { open() }) { pwd = it }
        Button(onClick = { open() }, enabled = !busy && waitLeft == 0 && pwd.isNotEmpty(), modifier = Modifier.fillMaxWidth().padding(top = 14.dp).height(52.dp)) {
            Text("Открыть сейф")
        }
        if (busy) BusyLine("Проверяю — несколько секунд…")
        if (error.isNotEmpty()) Text(if (waitLeft > 0) "$error Следующая попытка через $waitLeft с" else error, color = C.Bad, modifier = Modifier.padding(top = 12.dp))
        Text(deviceName, color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 36.dp))
    }
}

// ───────────────────────── Список ─────────────────────────
private val categories = listOf("all" to "Все", "fav" to "★ Избранное", "totp" to "2FA-коды", "mail" to "Почта", "acc" to "Аккаунты",
    "key" to "Ключи", "note" to "Заметки", "media" to "Медиа", "exp" to "⚠ Сроки")

private fun inCategory(e: Entry, c: String): Boolean = when (c) {
    "fav" -> e.favorite
    "totp" -> e["totp"].isNotEmpty()
    "mail" -> e.kind == EntryKind.Email
    "acc" -> e.kind == EntryKind.Account
    "key" -> e.kind == EntryKind.KeyCert
    "note" -> e.kind == EntryKind.Note
    "media" -> e.kind == EntryKind.Media
    "exp" -> e.temporary && (e.validTo ?: Long.MAX_VALUE) - Ticks.now() <= (e["remind"].toIntOrNull() ?: 30) * Ticks.DAY
    else -> true
}

@Composable
fun HomeScreen() {
    val s = App.session ?: return
    App.rev
    LaunchedEffect(s) { App.syncAll(auto = true) }   // подключена флешка с копией сейфа — синхронизировать сразу после входа
    var q by remember { mutableStateOf("") }
    var cat by remember { mutableStateOf("all") }
    // раздел «2FA-коды» — все коды сразу, как в приложении-аутентификаторе; одни часы на весь список
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(cat) { while (cat == "totp") { now = System.currentTimeMillis() / 1000; delay(1000) } }
    Scaffold(
        containerColor = C.Bg,
        topBar = {
            TopAppBar(
                title = { Row(verticalAlignment = Alignment.CenterVertically) { Logo(28); Text("  WhiteDawn Vault", fontWeight = FontWeight.SemiBold) } },
                actions = {
                    IconButton(onClick = { App.go(Screen.Sync) }) { Icon(Icons.Filled.Refresh, "Синхронизация") }
                    IconButton(onClick = { App.go(Screen.Settings) }) { Icon(Icons.Filled.Settings, "Настройки") }
                    IconButton(onClick = { App.lock() }) { Icon(Icons.Filled.Lock, "Заблокировать") }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = C.Bg),
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { App.go(Screen.Edit(null, scan = cat == "totp")) }, containerColor = C.Accent) { Icon(Icons.Filled.Add, "Добавить") }
        },
    ) { pad ->
        Column(Modifier.padding(pad)) {
            OutlinedTextField(
                q, { q = it }, placeholder = { Text("Поиск") }, singleLine = true,
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            )
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for ((k, t) in categories) Chip(t, cat == k) { cat = k }
            }
            val list = s.data.entries.filter { inCategory(it, cat) && it.matches(q.trim()) }
                .sortedWith(compareByDescending<Entry> { it.favorite }.thenBy { it.title.lowercase() })
            LazyColumn(contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 96.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (list.isEmpty()) item {
                    Text(when {
                        s.data.entries.isEmpty() -> "Сейф пока пуст — нажмите «+»."
                        cat == "totp" && q.isBlank() -> "Кодов 2FA пока нет. Нажмите «+» и наведите камеру на QR-код, который сайт показывает при включении 2FA, " +
                            "или добавьте ключ в поле «2FA — секретный ключ» любой записи."
                        else -> "Ничего не найдено."
                    }, color = C.Muted, modifier = Modifier.padding(top = 30.dp))
                }
                if (cat == "totp") items(list, key = { it.id }) { e -> AuthRow(e, now) { App.go(Screen.Detail(e.id)) } }
                else items(list, key = { it.id }) { e -> EntryRow(e) { App.go(Screen.Detail(e.id)) } }
            }
        }
    }
}

@Composable
fun EntryRow(e: Entry, onClick: () -> Unit) {
    CardBox(onClick = onClick) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Avatar(e)
            Column(Modifier.weight(1f).padding(start = 12.dp)) {
                Text(e.title.ifEmpty { e.kind.title }, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(e.subtitle, color = C.Muted, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (e.isExpired) Pill("истёк", C.Bad)
            else if (inCategory(e, "exp")) Pill("скоро", C.Warn)
            if (e.favorite) Text(" ★", color = C.Accent)
        }
    }
}

/** Строка раздела «2FA-коды»: текущий код, сколько секунд осталось, копирование одной кнопкой. */
@Composable
fun AuthRow(e: Entry, now: Long, onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val p = remember(e["totp"]) { Totp.parse(e["totp"]) }
    val title = e.title.ifEmpty { e.kind.title }
    CardBox(onClick = onOpen) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Avatar(e)
            Column(Modifier.weight(1f).padding(start = 12.dp)) {
                Text(title, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (p == null) Text("Ключ 2FA с ошибкой — откройте и исправьте", color = C.Bad, fontSize = 13.sp)
                else {
                    val left = Totp.secondsLeft(p, now)
                    Text(Totp.pretty(Totp.code(p, now)), color = if (left <= 5) C.Bad else C.Accent, fontSize = 26.sp, fontFamily = Mono, fontWeight = FontWeight.Bold)
                    if (e.subtitle.isNotEmpty()) Text(e.subtitle, color = C.Muted, fontSize = 12.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
            if (p != null) {
                val left = Totp.secondsLeft(p, now)
                Column(horizontalAlignment = Alignment.End) {
                    Text("$left с", color = if (left <= 5) C.Bad else C.Muted, fontSize = 13.sp)
                    // код берётся в момент нажатия: на границе 30 секунд не скопируется устаревший
                    SmallBtn("Копир.") { Clip.copy(ctx, Totp.code(p, System.currentTimeMillis() / 1000), App.clipSeconds); App.toast("Код «$title» скопирован") }
                }
            }
        }
        if (p != null) {
            val left = Totp.secondsLeft(p, now)
            LinearProgressIndicator(progress = { left / p.period.toFloat() }, color = if (left <= 5) C.Bad else C.Accent, trackColor = C.Line,
                modifier = Modifier.fillMaxWidth().padding(top = 6.dp).height(3.dp))
        }
    }
}

// ───────────────────────── Запись ─────────────────────────
fun fmt(ticks: Long): String {
    val t = Ticks.toLocal(ticks)
    return "%02d.%02d.%04d %02d:%02d".format(t.dayOfMonth, t.monthValue, t.year, t.hour, t.minute)
}

fun sizeText(n: Long): String = if (n < 1024) "$n Б" else if (n < 1048576) "${n / 1024} КБ" else "%.1f МБ".format(n / 1048576.0)

@Composable
fun DetailScreen(id: String) {
    val ctx = LocalContext.current
    val s = App.session ?: return
    App.rev
    val e = s.data.entries.firstOrNull { it.id == id }
    if (e == null) { LaunchedEffect(id) { App.back() }; return }
    var askDelete by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = C.Bg,
        topBar = {
            TopAppBar(
                title = {},
                navigationIcon = { IconButton(onClick = { App.back() }) { Icon(Icons.Filled.ArrowBack, "Назад") } },
                actions = {
                    IconButton(onClick = { e.favorite = !e.favorite; App.save() }) {
                        Icon(Icons.Filled.Star, "Избранное", tint = if (e.favorite) C.Accent else C.Faint)
                    }
                    IconButton(onClick = { App.go(Screen.Edit(e.id)) }) { Icon(Icons.Filled.Edit, "Изменить") }
                    IconButton(onClick = { askDelete = true }) { Icon(Icons.Filled.Delete, "Удалить") }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = C.Bg),
            )
        },
    ) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 40.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Avatar(e, 58)
                Column(Modifier.padding(start = 14.dp)) {
                    Text(e.title.ifEmpty { e.kind.title }, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
                    Text(e.subtitle, color = C.Muted)
                }
            }
            if (e.temporary) {
                val to = e.validTo
                Row(Modifier.padding(top = 12.dp)) {
                    Pill(if (e.isExpired) "Срок истёк" else if (to != null) "Действует до " + fmt(to) else "Временный", if (e.isExpired) C.Bad else C.Warn)
                }
            }

            Section("Данные")
            CardBox {
                var any = false
                for (d in Kinds.fields(e)) {
                    val v = e[d.key]
                    if (v.isEmpty()) continue
                    any = true
                    if (d.action == FieldAction.Totp) TotpView(d.label, v)
                    else ValueRow(d.label, v, d.secret, d.mono, d.multiline, onOpen = if (d.action == FieldAction.Url) ({ openUrl(ctx, v) }) else null)
                }
                for (c in e.custom) { any = true; ValueRow(c.name.ifEmpty { "Поле" }, c.value, c.secret) }
                if (!any) Text("Пусто — нажмите «Изменить».", color = C.Muted)
            }

            val old = e["oldpasswords"].split('\n').filter { it.isNotEmpty() }
            if (old.isNotEmpty()) {
                Section("Старые пароли")
                CardBox {
                    for (line in old) {
                        val p = line.split('\t')
                        if (p.size >= 3) ValueRow(p[0] + " · " + p[1], p[2], secret = true, mono = true)
                    }
                }
            }

            if (e.files.isNotEmpty()) {
                Section("Файлы (${e.files.size})")
                CardBox {
                    for (f in e.files) {
                        val img = remember(f) {
                            if (f.data.size < 15_000_000 && f.name.substringAfterLast('.').lowercase() in setOf("jpg", "jpeg", "png", "webp", "bmp", "gif"))
                                BitmapFactory.decodeByteArray(f.data, 0, f.data.size)?.asImageBitmap() else null
                        }
                        if (img != null) Image(img, f.name, contentScale = ContentScale.FillWidth,
                            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp).clip(RoundedCornerShape(10.dp)))
                        Text(f.name + "  ·  " + sizeText(f.data.size.toLong()), color = C.Muted, fontSize = 13.sp, modifier = Modifier.padding(bottom = 6.dp))
                    }
                }
            }

            if (e.history.isNotEmpty()) {
                Section("История")
                CardBox { for (h in e.history.reversed()) Text(h, color = C.Muted, fontSize = 13.sp, modifier = Modifier.padding(vertical = 2.dp)) }
            }
            Text("Создано " + fmt(e.created) + "  ·  изменено " + fmt(e.modified), color = C.Faint, fontSize = 12.sp, modifier = Modifier.padding(top = 18.dp))
        }
    }

    if (askDelete) AlertDialog(
        onDismissRequest = { askDelete = false },
        title = { Text("Удалить «${e.title}»?") },
        text = { Text("Запись полежит в корзине ${TrashBin.DAYS} дней (Настройки → Корзина). При синхронизации удалится и на флешке.") },
        confirmButton = {
            TextButton(onClick = {
                askDelete = false
                s.data.entries.removeAll { it.id == e.id }
                if (App.save()) { App.toast("Запись удалена"); App.back() }
            }) { Text("Удалить", color = C.Bad) }
        },
        dismissButton = { TextButton(onClick = { askDelete = false }) { Text("Отмена") } },
        containerColor = C.Panel,
    )
}

fun openUrl(ctx: android.content.Context, v: String) {
    try {
        val u = if (v.contains("://")) v else "https://$v"
        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (_: Exception) { App.toast("Ссылка не открывается") }
}

/** Живой код 2FA: обновляется каждую секунду. */
@Composable
fun TotpView(label: String, secret: String) {
    val ctx = LocalContext.current
    val p = remember(secret) { Totp.parse(secret) }
    if (p == null) { ValueRow(label, secret, secret = true, mono = true); return }
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(secret) { while (true) { delay(1000); now = System.currentTimeMillis() / 1000 } }
    val code = Totp.code(p, now)
    val left = Totp.secondsLeft(p, now)
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text("Код 2FA", color = C.Muted, fontSize = 12.5.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(Totp.pretty(code), color = C.Accent, fontSize = 28.sp, fontFamily = Mono, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            Text("$left с", color = if (left <= 5) C.Bad else C.Muted, fontSize = 13.sp)
            SmallBtn("Копир.") { Clip.copy(ctx, code, App.clipSeconds); App.toast("Код скопирован") }
        }
        LinearProgressIndicator(progress = { left / p.period.toFloat() }, color = if (left <= 5) C.Bad else C.Accent, trackColor = C.Line,
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp).height(3.dp))
    }
}
