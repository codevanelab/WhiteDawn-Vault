// WhiteDawn Vault (Android) — окно приложения, состояние, навигация, автоблокировка.
// Скриншоты и запись экрана запрещены всегда (FLAG_SECURE), в списке недавних приложений окно скрыто.
package com.whitedawn.safe

import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Surface
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import com.whitedawn.safe.core.Entry
import com.whitedawn.safe.core.MarkCodec
import com.whitedawn.safe.core.Passwords
import com.whitedawn.safe.core.PinMark
import com.whitedawn.safe.core.Session
import com.whitedawn.safe.core.Ticks

sealed class Screen {
    data object Home : Screen()
    data class Detail(val id: String) : Screen()
    /** scan — сразу открыть сканер QR (новая запись из раздела «2FA»). */
    data class Edit(val id: String?, val scan: Boolean = false) : Screen()
    data object Sync : Screen()
    data object Journal : Screen()
    data object Settings : Screen()
    data object Trash : Screen()
    data object PinSetup : Screen()
    data object DuressSetup : Screen()
    data object Attempts : Screen()
}

object App {
    lateinit var store: LocalStore
    private lateinit var ctx: Context

    var session by mutableStateOf<Session?>(null)
    var hasVault by mutableStateOf(false)
    /** Меняется после каждой правки — экраны перечитывают данные. */
    var rev by mutableIntStateOf(0)
    val stack = mutableStateListOf<Screen>(Screen.Home)

    // первый слой: ПИН спрашивается до мастер-пароля, если на файле есть метка
    var needPin by mutableStateOf(false)
    var pinChecked by mutableStateOf(false)
    var pinMark by mutableStateOf<PinMark?>(null)
    var pinValue: String? = null
    /** Важное предупреждение после входа (например, первый слой вырезан из файла). */
    var alert by mutableStateOf<String?>(null)

    val clipSeconds: Int get() = session?.data?.clipboardSeconds ?: 20

    fun init(c: Context) {
        if (::ctx.isInitialized) return
        ctx = c
        Lang.init(c)
        store = LocalStore(c)
        hasVault = store.exists
        PinMark.deviceLabel = deviceName
        refreshNeedPin()
    }

    fun refreshNeedPin() {
        needPin = try { store.exists && MarkCodec.hasMarkIn(store.tail()) } catch (e: Exception) { false }
    }

    fun go(s: Screen) { stack.add(s) }
    fun back() { if (stack.size > 1) stack.removeAt(stack.lastIndex) }
    fun home() { stack.clear(); stack.add(Screen.Home) }
    fun toast(t: String) { Toast.makeText(ctx, Lang.tr(t), Toast.LENGTH_SHORT).show() }

    /** Идёт запись сейфа в файл — поверх экрана заставка «Сохраняю…», менять данные в это время нельзя. */
    var saving by mutableStateOf(false)
    private val saver = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private var pending = 0

    /**
     * Журнал правок + шифрование + запись в файл телефона — в фоне: сейф с медиа на 150+ МБ пишется десятки секунд,
     * и в главном потоке Android закрыл бы приложение как «не отвечающее». Записи идут строго по очереди.
     */
    fun save(): Boolean {
        val s = session ?: return false
        rev++
        pending++; saving = true
        saver.execute {
            val err = try { store.writeWith { s.commitTo(it) }; null } catch (e: Exception) { e }
            main.post {
                if (err != null) alert = "Не сохранено: " + (err.message ?: err.javaClass.simpleName)
                if (--pending == 0) saving = false
                refreshNeedPin()
                rev++
            }
        }
        return true
    }

    /** Текст заставки поверх экрана, пока идёт запись («Сохраняю сейф…» или синхронизация). */
    var busyText by mutableStateOf("Сохраняю сейф…")
    private var autoSynced = false

    /**
     * «Синхронизировать всё» — все подключённые устройства с копией этого сейфа (SyncAll). auto — само при входе, один раз
     * за сеанс и только если какое-то выбранное раньше устройство подключено; если везде всё одинаково — короткое сообщение.
     * Идёт в той же очереди, что и сохранения; заставка не даёт менять данные, пока сейф объединяется.
     */
    fun syncAll(auto: Boolean) {
        val s = session ?: return
        if (s.isDuress) { if (!auto) alert = "Устройство недоступно. Подключите флешку и повторите."; return }   // как обычная ошибка
        if (auto) {
            if (autoSynced) return
            autoSynced = true
            if (SyncAll.trees(ctx).none { Device.isAvailable(ctx, it) }) return
        }
        pending++; saving = true; busyText = "Синхронизирую устройства…"
        saver.execute {
            val res = try { SyncAll.run(ctx, s) } catch (e: Exception) { e }
            main.post {
                if (--pending == 0) { saving = false; busyText = "Сохраняю сейф…" }
                rev++
                if (s.pinAdopted) {
                    s.pinAdopted = false
                    refreshNeedPin()
                    toast("ПИН и метка с ПК перенесены на телефон")
                }
                when {
                    res is Exception -> alert = "Синхронизация не выполнена: " + (res.message ?: res.javaClass.simpleName)
                    res is SyncAll.Result && auto && res.synced > 0 && !res.changed -> toast("Устройства проверены — везде всё одинаково")
                    res is SyncAll.Result && (!auto || res.changed) ->
                        alert = if (res.synced == 0 && !res.changed) "Копий этого сейфа на подключённых устройствах нет.\n\n" + res.text +
                                    "\n\nНовую флешку выберите в «Синхронизация» → «Другое устройство»."
                                else "Синхронизация всех устройств\n\n" + res.text
                }
            }
        }
    }

    /** Черновик открытого редактора (null — сохранять нечего). Ставит экран редактирования. */
    var draft: (() -> Entry?)? = null

    /** Черновик — в сейф перед блокировкой: запись по Id заменяется или добавляется. */
    private fun saveDraft() {
        val s = session ?: return
        val r = try { draft?.invoke() } catch (e: Exception) { null } ?: return
        r.modified = Ticks.now()
        val i = s.data.entries.indexOfFirst { it.id == r.id }
        if (i >= 0) { Passwords.rememberOld(s.data.entries[i], r); s.data.entries[i] = r } else { r.created = Ticks.now(); s.data.entries.add(r) }
        save()
    }

    fun lock() {
        saveDraft()
        draft = null
        // ключи стираются после уже начатых записей (та же очередь) — запись не получит пустые ключи
        session?.let { s -> saver.execute { s.close() } }
        session = null
        autoSynced = false
        pinChecked = false
        pinMark = null
        pinValue = null
        refreshNeedPin()
        home()
    }
}

class MainActivity : ComponentActivity() {
    private var stoppedAt = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        App.init(applicationContext)
        setContent {
            WhiteDawnTheme {
                Surface(color = C.Bg, modifier = Modifier.fillMaxSize()) { Root() }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        stoppedAt = SystemClock.elapsedRealtime()
    }

    override fun onStart() {
        super.onStart()
        val s = App.session ?: return
        val m = s.data.autoLockMinutes
        if (stoppedAt > 0 && m > 0 && SystemClock.elapsedRealtime() - stoppedAt >= m * 60_000L) App.lock()
    }
}

@Composable
fun Root() {
    when {
        !App.hasVault -> WelcomeScreen()
        App.session == null && App.needPin && !App.pinChecked -> PinScreen()
        App.session == null -> UnlockScreen()
        else -> {
            BackHandler(enabled = App.stack.size > 1) { App.back() }
            when (val top = App.stack.last()) {
                Screen.Home -> HomeScreen()
                is Screen.Detail -> DetailScreen(top.id)
                is Screen.Edit -> EditScreen(top.id, top.scan)
                Screen.Sync -> SyncScreen()
                Screen.Journal -> JournalScreen()
                Screen.Settings -> SettingsScreen()
                Screen.Trash -> TrashScreen()
                Screen.PinSetup -> PinSetupScreen()
                Screen.DuressSetup -> DuressSetupScreen()
                Screen.Attempts -> AttemptsScreen()
            }
        }
    }
    if (App.session == null) {
        // до входа — переключатель языка RU / EN в правом верхнем углу (после входа — в Настройках)
        androidx.compose.foundation.layout.Box(Modifier.fillMaxSize().padding(top = 28.dp, end = 8.dp), contentAlignment = androidx.compose.ui.Alignment.TopEnd) {
            TextButton(onClick = { Lang.set(if (Lang.en) "ru" else "en") }) {
                Text(if (Lang.en) "EN" else "RU", color = C.Muted, fontSize = 13.sp, fontWeight = androidx.compose.ui.text.font.FontWeight.SemiBold)
            }
        }
    }
    if (App.saving) {
        // пока сейф пишется в файл — данные не трогаем: заставка ловит нажатия и «Назад»
        BackHandler(enabled = true) { }
        androidx.compose.foundation.layout.Box(
            Modifier.fillMaxSize()
                .background(androidx.compose.ui.graphics.Color(0xB30F1117))
                .pointerInput(Unit) { awaitPointerEventScope { while (true) awaitPointerEvent() } },
            contentAlignment = androidx.compose.ui.Alignment.Center,
        ) {
            androidx.compose.foundation.layout.Column(horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally) {
                androidx.compose.material3.CircularProgressIndicator(color = C.Accent)
                Text(App.busyText, color = C.Text, modifier = Modifier.padding(top = 14.dp))
                Text("Большой сейф пишется не сразу — не вынимайте флешку", color = C.Muted, fontSize = 12.sp)
            }
        }
    }
    App.alert?.let { text ->
        AlertDialog(
            onDismissRequest = { App.alert = null },
            title = { Text("Внимание") },
            text = { Text(text) },
            confirmButton = { TextButton(onClick = { App.alert = null }) { Text("Понятно") } },
            containerColor = C.Panel,
        )
    }
}
