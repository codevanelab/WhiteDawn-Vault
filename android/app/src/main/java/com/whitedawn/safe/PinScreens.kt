// WhiteDawn Vault (Android) — первый слой: ввод ПИНа, личная метка с узором, настройка ПИНа, подставной ПИН, журнал входов.
@file:OptIn(ExperimentalMaterial3Api::class)

package com.whitedawn.safe

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.whitedawn.safe.core.*
import kotlin.random.Random

/** Блокировка перебора ПИНа в этом запуске приложения: 5 ошибок → 1 мин, далее 5, 15, 30, 60 мин. */
object PinGate {
    var fails = 0
    private var lockUntilMs = 0L
    val sessionFails = mutableListOf<Long>()
    private val tiers = intArrayOf(1, 5, 15, 30, 60)

    fun wrong() {
        fails++
        sessionFails.add(Ticks.now())
        if (fails >= 5) lockUntilMs = SystemClock.elapsedRealtime() + tiers[minOf(fails - 5, tiers.size - 1)] * 60_000L
    }

    fun reset() { fails = 0; lockUntilMs = 0 }
    val lockSecondsLeft: Int get() = if (lockUntilMs > SystemClock.elapsedRealtime()) ((lockUntilMs - SystemClock.elapsedRealtime()) / 1000 + 1).toInt() else 0
}

private val pinPalette = listOf(0xFFF08A3C, 0xFF5B8DEF, 0xFF3CCB7F, 0xFFA66BE8, 0xFFE8577A, 0xFF2BB5C4, 0xFFC9A24A, 0xFF6FB1FF)

fun markColor(seed: Int, shift: Int): Color {
    val idx = ((seed.toUInt() + shift.toUInt() * 2246822519u) % pinPalette.size.toUInt()).toInt()
    return Color(pinPalette[idx])
}

/** Узор-идентикон из зерна (симметричный) — личная метка, узнаваемая с одного взгляда. */
@Composable
fun MarkPattern(seed: Int, size: Int = 92) {
    val c1 = markColor(seed, 0)
    val c2 = markColor(seed, 3)
    Box(
        Modifier.size(size.dp).clip(RoundedCornerShape((size * 0.16).dp))
            .background(Brush.linearGradient(listOf(Color(0xFF1C1F2C), Color(0xFF12141C))))
            .border(1.5.dp, c1.copy(alpha = 0.5f), RoundedCornerShape((size * 0.16).dp))
            .padding((size * 0.1).dp),
    ) {
        Column(Modifier.fillMaxSize()) {
            for (row in 0 until 5) {
                Row(Modifier.weight(1f).fillMaxWidth()) {
                    for (col in 0 until 5) {
                        val m = minOf(col, 4 - col)
                        val h = seed.toUInt() * 2654435761u + (m * 5 + row).toUInt() * 40503u
                        val on = ((h shr 17) and 1u) == 1u
                        Box(
                            Modifier.weight(1f).fillMaxHeight().padding((size * 0.03).dp)
                                .clip(RoundedCornerShape((size * 0.04).dp))
                                .background(if (on) (if (((m + row) and 1) == 0) c1 else c2) else Color.Transparent),
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun MarkFull(mark: PinMark, size: Int = 86) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        MarkPattern(mark.pattern, size)
        if (mark.name.isNotEmpty()) Text(mark.name, fontSize = 19.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 10.dp))
        if (mark.phrase.isNotEmpty()) Text("« ${mark.phrase} »", color = C.Text, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 3.dp))
    }
}

@Composable
fun MarkReport(mark: PinMark) {
    Column(Modifier.padding(top = 12.dp)) {
        ReportLine(true, "Вход № ${mark.loginCount + 1}")
        if (mark.loginCount > 0 && mark.lastLoginTicks > 0)
            ReportLine(true, "Прошлый вход: " + fmt(mark.lastLoginTicks) + (if (mark.lastDevice.isEmpty()) "" else ", " + mark.lastDevice))
        val fails = PinGate.sessionFails.size
        if (fails > 0) ReportLine(false, "Неудачных попыток ПИНа перед входом: $fails")
    }
}

@Composable
private fun ReportLine(ok: Boolean, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(vertical = 3.dp)) {
        Text(if (ok) "✓" else "⚠", color = if (ok) C.Good else C.Bad, fontWeight = FontWeight.Bold, modifier = Modifier.padding(end = 8.dp))
        Text(text, color = if (ok) C.Muted else C.Bad, fontSize = 13.sp)
    }
}

// ───────────────────────── Ввод ПИНа ─────────────────────────
@Composable
fun PinScreen() {
    var buffer by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var tick by remember { mutableIntStateOf(0) }
    val tail = remember { App.store.tail() }   // только метка и восстановление — не весь сейф
    var showForgot by remember { mutableStateOf(false) }
    var secretWord by remember { mutableStateOf("") }
    var forgotErr by remember { mutableStateOf("") }

    LaunchedEffect(tick, PinGate.lockSecondsLeft) {
        if (PinGate.lockSecondsLeft > 0) { kotlinx.coroutines.delay(1000); tick++ }
    }
    val locked = PinGate.lockSecondsLeft > 0

    fun submit() {
        if (locked || buffer.isEmpty()) return
        val m = MarkCodec.tryOpenIn(tail, buffer)
        if (m == null) {
            PinGate.wrong(); buffer = ""; error = "Неверный ПИН."; tick++
            return
        }
        PinGate.reset()
        App.pinMark = m; App.pinValue = buffer; App.pinChecked = true
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(30.dp))
        Halo(120) { Logo(76) }
        Text("WhiteDawn Vault", fontSize = 25.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
        Text("Введите ПИН", color = C.Muted, modifier = Modifier.padding(top = 2.dp, bottom = 18.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            val dots = maxOf(buffer.length, 6)
            for (i in 0 until dots) Box(Modifier.size(12.dp).clip(CircleShape).background(if (i < buffer.length) C.Accent else C.Line))
        }
        if (error.isNotEmpty() || locked) Text(
            if (locked) (PinGate.lockSecondsLeft.let { if (it >= 60) "Слишком много попыток. Подождите ${it / 60} мин ${it % 60} с" else "Слишком много попыток. Подождите $it с" }) else error,
            color = C.Bad, modifier = Modifier.padding(top = 12.dp),
        )
        Spacer(Modifier.height(18.dp))
        val keys = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "⌫")
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
            for (r in 0 until 4) Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                for (c in 0 until 3) {
                    val k = keys[r * 3 + c]
                    if (k.isEmpty()) { Spacer(Modifier.size(76.dp)); continue }
                    OutlinedButton(
                        onClick = { if (!locked) { error = ""; if (k == "⌫") { if (buffer.isNotEmpty()) buffer = buffer.dropLast(1) } else if (buffer.length < 20) buffer += k } },
                        enabled = !locked, modifier = Modifier.size(76.dp), shape = RoundedCornerShape(16.dp),
                    ) { Text(k, fontSize = 22.sp) }
                }
            }
        }
        Button(onClick = { submit() }, enabled = !locked && buffer.isNotEmpty(), modifier = Modifier.fillMaxWidth().padding(top = 20.dp).height(52.dp)) {
            Text("Открыть")
        }
        TextButton(onClick = { forgotErr = ""; secretWord = ""; showForgot = true }, enabled = !locked, modifier = Modifier.padding(top = 10.dp)) { Text("Забыл ПИН", color = C.Muted) }
    }

    if (showForgot) AlertDialog(
        onDismissRequest = { showForgot = false },
        title = { Text("Забыл ПИН") },
        text = {
            Column {
                Text("Введите секретное слово, заданное при настройке ПИНа.", color = C.Muted)
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(secretWord, { secretWord = it }, label = { Text("Секретное слово") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                if (forgotErr.isNotEmpty()) Text(forgotErr, color = C.Bad, modifier = Modifier.padding(top = 8.dp))
            }
        },
        confirmButton = {
            TextButton(onClick = {
                if (PinGate.lockSecondsLeft > 0) { showForgot = false; return@TextButton }
                val recovered = RecCodec.tryOpenIn(tail, secretWord)
                val m = if (recovered != null) MarkCodec.tryOpenIn(tail, recovered) else null
                if (recovered != null && m != null) { PinGate.reset(); App.pinMark = m; App.pinValue = recovered; App.pinChecked = true }
                else {
                    PinGate.wrong(); tick++   // подбор секретного слова — под той же блокировкой, что и ПИН
                    if (PinGate.lockSecondsLeft > 0) showForgot = false else forgotErr = "Секретное слово неверное."
                }
            }) { Text("Войти") }
        },
        dismissButton = { TextButton(onClick = { showForgot = false }) { Text("Отмена") } },
        containerColor = C.Panel,
    )
}

// ───────────────────────── Настройка ПИНа ─────────────────────────
@Composable
fun PinSetupScreen() {
    val s = App.session ?: return
    var name by remember { mutableStateOf(s.mark?.name ?: "") }
    var phrase by remember { mutableStateOf(s.mark?.phrase ?: "") }
    var pattern by remember { mutableIntStateOf(s.mark?.pattern ?: Random.nextInt()) }
    var secret by remember { mutableStateOf("") }
    var pin1 by remember { mutableStateOf("") }
    var pin2 by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }

    fun digits(v: String) = v.filter { it.isDigit() }.take(20)

    fun save() {
        if (pin1.length < 6) { error = "ПИН должен быть не меньше 6 цифр."; return }
        if (pin1 != pin2) { error = "ПИН не совпадает."; return }
        if (pin1.toSet().size < 2 || sequential(pin1)) { error = "Слишком простой ПИН (одни цифры или подряд)."; return }
        if (name.isBlank() && phrase.isBlank()) { error = "Задайте имя сейфа или фразу-метку."; return }
        if (secret.trim().length < 4) { error = "Секретное слово — не короче 4 символов (нужно, если забудете ПИН)."; return }
        if (secret.trim() == pin1) { error = "Секретное слово не должно совпадать с ПИНом."; return }
        if (s.clashesWithDuress(pin1)) { error = "Этот ПИН совпадает с ПИНом под принуждением. Выберите другой."; return }
        val duressDropped = s.setPin(pin1, phrase.trim(), pattern, name.trim(), secret.trim())
        if (App.save()) {
            App.pinMark = s.mark; App.pinValue = s.pin; App.refreshNeedPin(); App.back()
            if (duressDropped) App.alert = "Метка изменилась, поэтому ПИН под принуждением снят: подставной сейф показывал бы старую метку и выдал бы себя.\n\nЗадайте его заново в Настройках."
            else App.toast("ПИН сохранён")
        }
    }

    Scaffold(containerColor = C.Bg, topBar = { PinBar(if (s.hasPin) "Сменить ПИН" else "Настроить ПИН") }) { pad ->
        Column(Modifier.padding(pad).imePadding().verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text("ПИН открывает вашу личную метку до мастер-пароля. По метке вы сразу видите, что перед вами ваш сейф, а не подделка. Данные по-прежнему под мастер-паролем.",
                color = C.Muted, fontSize = 13.5.sp)
            Section("Имя сейфа")
            OutlinedTextField(name, { name = it }, label = { Text("Например: Рассвет") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Section("Фраза-метка (её знаете только вы)")
            OutlinedTextField(phrase, { phrase = it }, label = { Text("Например: Белый рассвет над городом") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Section("Секретное слово (если забудете ПИН)")
            OutlinedTextField(secret, { secret = it }, label = { Text("Например: улица детства") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
            Text("Его спросят при нажатии «Забыл ПИН». Без него войти в обход ПИНа нельзя. Запомните отдельно.", color = C.Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
            Section("Узор")
            Row(verticalAlignment = Alignment.CenterVertically) {
                MarkPattern(pattern, 92)
                OutlinedButton(onClick = { pattern = Random.nextInt() }, modifier = Modifier.padding(start = 16.dp)) { Text("Другой узор") }
            }
            Section("ПИН — не меньше 6 цифр")
            OutlinedTextField(pin1, { pin1 = digits(it) }, label = { Text("ПИН") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth().padding(top = 4.dp))
            OutlinedTextField(pin2, { pin2 = digits(it) }, label = { Text("Повторите ПИН") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
            if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 12.dp))
            Button(onClick = { save() }, modifier = Modifier.fillMaxWidth().padding(top = 18.dp).height(52.dp)) { Text(if (s.hasPin) "Сохранить" else "Включить ПИН") }
        }
    }
}

private fun sequential(p: String): Boolean {
    if (p.length < 2) return false
    val dir = p[1] - p[0]
    if (dir != 1 && dir != -1) return false
    for (i in 1 until p.length) if (p[i] - p[i - 1] != dir) return false
    return true
}

// ───────────────────────── Подставной ПИН ─────────────────────────
@Composable
fun DuressSetupScreen() {
    val s = App.session ?: return
    var pin1 by remember { mutableStateOf("") }
    var pin2 by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    fun digits(v: String) = v.filter { it.isDigit() }.take(20)

    fun save() {
        if (pin1.length < 6) { error = "ПИН должен быть не меньше 6 цифр."; return }
        if (pin1 != pin2) { error = "ПИН не совпадает."; return }
        if (s.pin != null && pin1 == s.pin) { error = "Подставной ПИН должен отличаться от обычного."; return }
        s.setDuressPin(pin1, VaultData())
        if (App.save()) { App.toast("Подставной ПИН задан"); App.back() }
    }

    Scaffold(containerColor = C.Bg, topBar = { PinBar("ПИН под принуждением") }) { pad ->
        Column(Modifier.padding(pad).imePadding().verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text("Если ПИН требуют силой — введите этот ПИН. Откроется пустой подставной сейф, а настоящие данные останутся скрыты. Снаружи его не отличить от обычного входа.",
                color = C.Muted, fontSize = 13.5.sp)
            Text("Записи в подставной сейф добавите сами: войдите этим ПИНом и любым паролем, затем заполните его как обычный сейф.",
                color = C.Muted, fontSize = 13.sp, modifier = Modifier.padding(top = 10.dp))
            Section("Подставной ПИН — не меньше 6 цифр")
            OutlinedTextField(pin1, { pin1 = digits(it) }, label = { Text("ПИН") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
            OutlinedTextField(pin2, { pin2 = digits(it) }, label = { Text("Повторите") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth().padding(top = 8.dp))
            if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 12.dp))
            Button(onClick = { save() }, modifier = Modifier.fillMaxWidth().padding(top = 18.dp).height(52.dp)) { Text("Включить") }
        }
    }
}

// ───────────────────────── Журнал входов ─────────────────────────
@Composable
fun AttemptsScreen() {
    val s = App.session ?: return
    val mark = s.mark
    Scaffold(containerColor = C.Bg, topBar = { PinBar("Журнал входов") }) { pad ->
        Column(Modifier.padding(pad).verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text("Всего входов: ${mark?.loginCount ?: 0}", color = C.Muted, modifier = Modifier.padding(bottom = 10.dp))
            if (mark == null || mark.attempts.isEmpty()) Text("Пока записей нет.", color = C.Muted)
            else for (a in mark.attempts.reversed()) {
                val what = when (a.kind) { PinAttempt.OK -> "Вход"; PinAttempt.DURESS -> "Вход под принуждением"; else -> "Неверный ПИН" }
                val color = when (a.kind) { PinAttempt.FAIL -> C.Bad; PinAttempt.DURESS -> C.Warn; else -> C.Good }
                CardBox(Modifier.padding(bottom = 8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(if (a.kind == PinAttempt.FAIL) "⚠" else "✓", color = color, fontWeight = FontWeight.Bold, modifier = Modifier.padding(end = 10.dp))
                        Column {
                            Text(what, fontWeight = FontWeight.SemiBold)
                            Text(fmt(a.whenTicks) + (if (a.device.isEmpty()) "" else " · " + a.device), color = C.Muted, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PinBar(title: String) {
    TopAppBar(
        title = { Text(title, fontWeight = FontWeight.SemiBold) },
        navigationIcon = { IconButton(onClick = { App.back() }) { Icon(Icons.Filled.ArrowBack, "Назад") } },
        colors = TopAppBarDefaults.topAppBarColors(containerColor = C.Bg),
    )
}

/** Диалог подтверждения ПИНом перед синхронизацией. */
@Composable
fun PinConfirmDialog(session: Session, onConfirmed: () -> Unit, onDismiss: () -> Unit) {
    var value by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Подтвердите ПИН") },
        text = {
            Column {
                Text("Введите ПИН, чтобы синхронизировать.", color = C.Muted)
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(value, { value = it.filter { c -> c.isDigit() }.take(20) }, label = { Text("ПИН") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword), modifier = Modifier.fillMaxWidth())
                if (error.isNotEmpty()) Text(error, color = C.Bad, modifier = Modifier.padding(top = 8.dp))
            }
        },
        confirmButton = { TextButton(onClick = { if (value == session.pin) onConfirmed() else error = "Неверный ПИН." }) { Text("Подтвердить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } },
        containerColor = C.Panel,
    )
}
