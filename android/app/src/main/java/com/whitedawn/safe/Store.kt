// WhiteDawn Vault (Android) — где лежит сейф телефона и как читать/писать WhiteDawnSafe.exe на флешке.
package com.whitedawn.safe

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.OpenableColumns
import java.io.File
import java.io.IOException

/**
 * Сейф телефона — зашифрованный файл в закрытой папке приложения (то же шифрование, что на ПК).
 * Рядом — программная часть WhiteDawnSafe.exe с флешки: если файл на флешке испортится, его можно записать заново.
 */
class LocalStore(private val ctx: Context) {
    private val dir = ctx.filesDir
    private val vault = File(dir, "vault.wdv")
    private val program = File(dir, "program.bin")
    private val prefs = ctx.getSharedPreferences("whitedawn", Context.MODE_PRIVATE)

    val exists: Boolean get() = vault.exists()

    /** Сейф телефона для чтения потоком (файл целиком в память не грузится). */
    fun payload(): com.whitedawn.safe.core.Payload =
        com.whitedawn.safe.core.Payload.locate(com.whitedawn.safe.core.Source.of(vault)) ?: throw IOException("Сейф на телефоне повреждён.")

    /** Только дописанные блоки (метка, восстановление) — несколько КБ. */
    fun tail(): ByteArray = payload().tail()

    /** Пишется рядом потоком, проверяется по SHA-256 повторным чтением, потом подменяет старый — как на ПК. */
    fun writeWith(block: (java.io.OutputStream) -> Unit) {
        val tmp = File(dir, "vault.wdv.new")
        val written = try {
            java.io.FileOutputStream(tmp).use { fo -> Files.digestWrite(java.io.BufferedOutputStream(fo, 1 shl 16), block).also { fo.fd.sync() } }
        } catch (e: Exception) { tmp.delete(); throw e }
        if (!written.contentEquals(Files.digest(java.io.FileInputStream(tmp)))) { tmp.delete(); throw IOException("Проверка записанного сейфа не прошла.") }
        if (!tmp.renameTo(vault)) { vault.delete(); if (!tmp.renameTo(vault)) throw IOException("Не удалось сохранить сейф.") }
    }

    fun write(payload: ByteArray) = writeWith { it.write(payload) }

    fun saveProgram(bytes: ByteArray) { if (bytes.size > 1000) program.writeBytes(bytes) }

    /** Программная часть .exe с флешки — без чтения всего файла. */
    fun saveProgramFrom(p: com.whitedawn.safe.core.Payload) { if (p.isExe && p.start > 1000) saveProgram(p.program()) }
    fun program(): ByteArray? = if (program.exists()) program.readBytes() else null

    var sourceUri: Uri?
        get() = prefs.getString("source", null)?.let { Uri.parse(it) }
        set(v) { prefs.edit().putString("source", v?.toString()).apply() }

    var sourceName: String
        get() = prefs.getString("sourceName", "") ?: ""
        set(v) { prefs.edit().putString("sourceName", v).apply() }

    /** Выбранное устройство (флешка или папка) — на нём ищется WhiteDawn.wdsync или WhiteDawnSafe.exe. */
    var deviceUri: Uri?
        get() = prefs.getString("device", null)?.let { Uri.parse(it) }
        set(v) { prefs.edit().putString("device", v?.toString()).apply() }

    var deviceName: String
        get() = prefs.getString("deviceName", "") ?: ""
        set(v) { prefs.edit().putString("deviceName", v).apply() }

    /** Удаляет сейф с телефона (флешку не трогает). */
    fun wipe() {
        vault.delete(); program.delete(); File(dir, "vault.wdv.new").delete()
        prefs.edit().clear().apply()
    }
}

object Files {
    /** Документ (флешка, папка) как источник с произвольным доступом — читается кусками, не целиком. */
    fun source(ctx: Context, uri: Uri): com.whitedawn.safe.core.Source = object : com.whitedawn.safe.core.Source {
        override val size: Long = sizeOf(ctx, uri)
        override fun open(offset: Long): java.io.InputStream {
            val pfd = ctx.contentResolver.openFileDescriptor(uri, "r") ?: throw IOException("Файл не открывается.")
            val s = android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd)
            if (offset > 0) {
                try { s.channel.position(offset) }
                catch (_: Exception) { var left = offset; while (left > 0) { val k = s.skip(left); if (k <= 0) throw IOException("Файл обрезан."); left -= k } }
            }
            return s
        }
    }

    fun sizeOf(ctx: Context, uri: Uri): Long {
        try { ctx.contentResolver.openFileDescriptor(uri, "r")?.use { if (it.statSize >= 0) return it.statSize } } catch (_: Exception) { }
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c -> if (c.moveToFirst() && !c.isNull(0)) return c.getLong(0) }
        throw IOException("Не удалось узнать размер файла.")
    }

    /** Пишет через block и возвращает SHA-256 записанного. */
    fun digestWrite(out: java.io.OutputStream, block: (java.io.OutputStream) -> Unit): ByteArray {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        val d = java.security.DigestOutputStream(out, md)
        block(d); d.flush()
        return md.digest()
    }

    fun digest(i: java.io.InputStream): ByteArray {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        i.use { s -> val buf = ByteArray(1 shl 16); while (true) { val n = s.read(buf); if (n < 0) break; md.update(buf, 0, n) } }
        return md.digest()
    }

    /** Перезапись файла на флешке потоком и проверка повторным чтением (SHA-256). */
    /**
     * Запись на флешку с принудительным сбросом на носитель (fsync): без него Android держит данные в памяти, проверка
     * чтением берёт их оттуда же, а флешку вынимают раньше, чем они записаны, — файл нужного размера, но испорчен
     * (так случилось у владельца 2026-10-29: «данные сейфа изменены или повреждены», на флешке появилась LOST.DIR).
     */
    fun writeWith(ctx: Context, uri: Uri, block: (java.io.OutputStream) -> Unit) {
        val pfd = ctx.contentResolver.openFileDescriptor(uri, "rwt") ?: throw IOException("Файл на флешке не открывается для записи.")
        val written = pfd.use { p ->
            java.io.FileOutputStream(p.fileDescriptor).use { fo ->
                val d = digestWrite(java.io.BufferedOutputStream(fo, 1 shl 16), block)
                try { fo.fd.sync() } catch (e: java.io.SyncFailedException) { throw IOException("Флешка не подтвердила запись — не вынимайте её и повторите.") }
                d
            }
        }
        val back = digest(ctx.contentResolver.openInputStream(uri) ?: throw IOException("Файл на флешке не читается."))
        if (!back.contentEquals(written)) throw IOException("Проверка записанного файла не прошла — флешка повреждена или вынута?")
    }

    /** Первые байты файла (проверка, похоже ли на .exe). */
    fun head(ctx: Context, uri: Uri, n: Int): ByteArray =
        ctx.contentResolver.openInputStream(uri)?.use { s -> val b = ByteArray(n); var k = 0; while (k < n) { val r = s.read(b, k, n - k); if (r < 0) break; k += r }; b.copyOf(k) }
            ?: throw IOException("Файл не открывается.")

    fun name(ctx: Context, uri: Uri): String {
        try {
            ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) return c.getString(0) ?: "WhiteDawnSafe.exe"
            }
        } catch (_: Exception) { }
        return uri.lastPathSegment ?: "WhiteDawnSafe.exe"
    }

    /** Разрешение на файл сохраняется после перезапуска телефона. */
    fun keep(ctx: Context, uri: Uri) {
        try {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        } catch (_: Exception) {
            try { ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: Exception) { }
        }
    }
}

/** Устройство (флешка через OTG или папка), выбранное один раз: на нём сейф ищется сам. */
object Device {
    class Found(val uri: Uri, val name: String)

    private data class Child(val id: String, val name: String, val size: Long, val dir: Boolean)

    private fun children(ctx: Context, tree: Uri): List<Child> {
        val parent = DocumentsContract.getTreeDocumentId(tree)
        val q = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent)
        val out = mutableListOf<Child>()
        ctx.contentResolver.query(q, arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_SIZE, Document.COLUMN_MIME_TYPE),
            null, null, null)?.use { c ->
            while (c.moveToNext()) out.add(Child(c.getString(0), c.getString(1) ?: "", if (c.isNull(2)) 0 else c.getLong(2), c.getString(3) == Document.MIME_TYPE_DIR))
        }
        return out
    }

    /** Устройство сейчас подключено и читается (флешку могли вынуть — доступ к ней остаётся сохранённым). */
    fun isAvailable(ctx: Context, tree: Uri): Boolean = try {
        val doc = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        ctx.contentResolver.query(doc, arrayOf(Document.COLUMN_DOCUMENT_ID), null, null, null)?.use { it.moveToFirst() } == true
    } catch (_: Exception) { false }

    /** Название устройства: «USB-накопитель», «Documents» и т. п. */
    fun label(ctx: Context, tree: Uri): String {
        try {
            val doc = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
            ctx.contentResolver.query(doc, arrayOf(Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) return c.getString(0) ?: "Устройство"
            }
        } catch (_: Exception) { }
        return "Устройство"
    }

    /** Сначала WhiteDawn.wdsync, иначе .exe с сейфом внутри (как ищет Windows-версия). Нет — null. */
    fun find(ctx: Context, tree: Uri): Found? {
        val list = children(ctx, tree).filter { !it.dir }
        list.firstOrNull { it.name.equals(com.whitedawn.safe.core.Session.SYNC_FILE, ignoreCase = true) }?.let {
            return Found(DocumentsContract.buildDocumentUriUsingTree(tree, it.id), it.name)
        }
        for (c in list.filter { it.name.endsWith(".exe", ignoreCase = true) && it.size > 1000 }) {
            val uri = DocumentsContract.buildDocumentUriUsingTree(tree, c.id)
            // только конец и начало сейфа — файл с медиа может весить сотни МБ
            val p = try { com.whitedawn.safe.core.Payload.locate(Files.source(ctx, uri)) } catch (_: Exception) { null }
            if (p != null) return Found(uri, c.name)
        }
        return null
    }

    fun create(ctx: Context, tree: Uri): Uri {
        val parent = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        return DocumentsContract.createDocument(ctx.contentResolver, parent, "application/octet-stream", com.whitedawn.safe.core.Session.SYNC_FILE)
            ?: throw IOException("Не удалось создать файл на устройстве.")
    }
}

/** Копирование секретов: помечается как секретное (не видно в подсказках клавиатуры) и стирается через N секунд. */
object Clip {
    private val handler = Handler(Looper.getMainLooper())

    fun copy(ctx: Context, text: String, seconds: Int) {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("WhiteDawn", text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        handler.removeCallbacksAndMessages(null)
        handler.postDelayed({
            try {
                val cur = cm.primaryClip
                if (cur != null && cur.itemCount > 0 && cur.getItemAt(0).text?.toString() == text) {
                    if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            } catch (_: Exception) { }
        }, seconds * 1000L)
    }
}

val deviceName: String get() = "Телефон " + (Build.MODEL ?: "Android")
