// WhiteDawn Vault (Android) — QR-код 2FA: камера (встроенный Camera2, без библиотек) и картинка из галереи.
// Кадры не сохраняются и никуда не уходят: яркость кадра → сканер ядра (core/Qr.kt) → текст только вызывающему экрану.
package com.whitedawn.safe

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.provider.Settings
import android.util.Size
import android.view.Surface
import android.view.TextureView
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.whitedawn.safe.core.Qr
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs
import kotlin.math.max

/** QR-код на картинке (скриншот, фото): несколько масштабов — и большие фото, и мелкие скриншоты. Как Imaging.ScanQr на ПК. */
object QrImage {
    fun scan(ctx: Context, uri: Uri): String? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        ctx.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        val side = max(bounds.outWidth, bounds.outHeight)
        if (side <= 0) return null
        var sample = 1
        while (side / sample > 3200) sample *= 2
        val bmp = ctx.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample; inPreferredConfig = Bitmap.Config.ARGB_8888 })
        } ?: return null
        try { return scan(bmp) } finally { bmp.recycle() }
    }

    fun scan(src: Bitmap): String? {
        val long = max(src.width, src.height)
        for (side in intArrayOf(1600, 900, 2600)) {
            if (side == 2600 && long <= 1600) break
            val s = if (long > side) Bitmap.createScaledBitmap(src, src.width * side / long, src.height * side / long, true) else src
            val r = Qr.decode(luminance(s), s.width, s.height)
            if (s !== src) s.recycle()
            if (r != null) return r
            if (long <= side) break
        }
        // мелкий QR на маленькой картинке: увеличиваем
        if (long < 500) {
            val up = Bitmap.createScaledBitmap(src, src.width * 3, src.height * 3, false)
            try { return Qr.decode(luminance(up), up.width, up.height) } finally { up.recycle() }
        }
        return null
    }

    /** Яркость пикселей; прозрачное — белым (у QR из PNG часто прозрачный фон). */
    private fun luminance(b: Bitmap): ByteArray {
        val w = b.width; val h = b.height
        val px = IntArray(w * h)
        b.getPixels(px, 0, w, 0, 0, w, h)
        return ByteArray(px.size) { i ->
            val c = px[i]
            val a = c ushr 24
            val l = (((c shr 16) and 0xFF) * 299 + ((c shr 8) and 0xFF) * 587 + (c and 0xFF) * 114) / 1000
            ((l * a + 255 * (255 - a)) / 255).toByte()
        }
    }
}

/** Камера: превью в TextureView + кадры яркости (YUV, плоскость Y) в сканер. Работает в своём потоке, закрывается в close(). */
private class QrCamera(
    private val ctx: Context,
    private val view: TextureView,
    private val onSize: (Size) -> Unit,
    private val onText: (String) -> Unit,
    private val onError: (String) -> Unit,
) : TextureView.SurfaceTextureListener {
    private val thread = HandlerThread("wd-qr-camera").apply { start() }
    private val handler = Handler(thread.looper)
    private val main = Handler(Looper.getMainLooper())
    private val decoder = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean(false)
    @Volatile private var closed = false
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var size: Size? = null

    fun start() {
        if (view.isAvailable) handler.post { open() } else view.surfaceTextureListener = this
    }

    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) { handler.post { open() } }
    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
    override fun onSurfaceTextureDestroyed(st: SurfaceTexture) = true
    override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}

    private fun fail(text: String) { main.post { if (!closed) onError(text) } }

    @SuppressLint("MissingPermission")
    private fun open() {
        if (closed || device != null) return
        try {
            val cm = ctx.getSystemService(CameraManager::class.java)
            val id = cm.cameraIdList.firstOrNull { cm.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK }
                ?: cm.cameraIdList.firstOrNull() ?: return fail("Камера не найдена.")
            val map = cm.getCameraCharacteristics(id).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return fail("Камера не отдаёт кадры.")
            // ~1280×720: QR-код видно хорошо, а сканер успевает за кадрами
            val s = map.getOutputSizes(ImageFormat.YUV_420_888).filter { it.width <= 1920 && it.height <= 1440 }
                .minByOrNull { abs(it.width * it.height - 1280 * 720) } ?: return fail("Камера не отдаёт кадры.")
            size = s
            main.post { if (!closed) onSize(s) }
            reader = ImageReader.newInstance(s.width, s.height, ImageFormat.YUV_420_888, 2).apply {
                setOnImageAvailableListener({ frame(it) }, handler)
            }
            cm.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(d: CameraDevice) { if (closed) d.close() else { device = d; startSession(d) } }
                override fun onDisconnected(d: CameraDevice) { d.close(); device = null }
                override fun onError(d: CameraDevice, error: Int) { d.close(); device = null; fail("Камера занята или недоступна (код $error).") }
            }, handler)
        } catch (e: SecurityException) { fail("Нет доступа к камере.") }
        catch (e: Exception) { fail("Камера не открылась: " + (e.message ?: e.javaClass.simpleName)) }
    }

    @Suppress("DEPRECATION")
    private fun startSession(d: CameraDevice) {
        val st = view.surfaceTexture ?: return
        val s = size ?: return
        val r = reader ?: return
        st.setDefaultBufferSize(s.width, s.height)
        val preview = Surface(st)
        try {
            val req = d.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(preview); addTarget(r.surface)
                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
            }
            d.createCaptureSession(listOf(preview, r.surface), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(cs: CameraCaptureSession) {
                    if (closed) { cs.close(); return }
                    session = cs
                    try { cs.setRepeatingRequest(req.build(), null, handler) } catch (e: Exception) { fail("Камера остановилась.") }
                }
                override fun onConfigureFailed(cs: CameraCaptureSession) { fail("Камера не настроилась.") }
            }, handler)
        } catch (e: Exception) { fail("Камера не настроилась: " + (e.message ?: e.javaClass.simpleName)) }
    }

    /** Кадр → копия яркости → сканер в своём потоке. Пока сканер занят, новые кадры пропускаются. */
    private fun frame(r: ImageReader) {
        val img = try { r.acquireLatestImage() } catch (e: Exception) { null } ?: return
        try {
            if (closed || !busy.compareAndSet(false, true)) return
            val w = img.width; val h = img.height
            val plane = img.planes[0]
            val buf = plane.buffer
            val rs = plane.rowStride; val ps = plane.pixelStride
            val lum = ByteArray(w * h)
            if (ps == 1) for (y in 0 until h) { buf.position(y * rs); buf.get(lum, y * w, w) }
            else for (y in 0 until h) for (x in 0 until w) lum[y * w + x] = buf.get(y * rs + x * ps)
            decoder.execute {
                try {
                    val t = Qr.decode(lum, w, h, thorough = false)
                    if (t != null && !closed) { closed = true; main.post { onText(t) } }
                } catch (e: Exception) { } finally { busy.set(false) }
            }
        } finally { img.close() }
    }

    fun close() {
        closed = true
        view.surfaceTextureListener = null
        handler.post {
            try { session?.close() } catch (e: Exception) { }
            try { device?.close() } catch (e: Exception) { }
            try { reader?.close() } catch (e: Exception) { }
            session = null; device = null; reader = null
            thread.quitSafely()
        }
        decoder.shutdown()
    }
}

private fun Context.activity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) { if (c is Activity) return c; c = c.baseContext }
    return null
}

/**
 * Полноэкранный сканер QR-кода камерой. Разрешение «Камера» спрашивается только здесь.
 * На время сканирования экран — книжный (превью камеры без искажений). Рисуется внутри экрана-редактора, а не отдельным окном:
 * защита от скриншотов (FLAG_SECURE) действует и тут.
 */
@Composable
fun QrScanner(onResult: (String) -> Unit, onClose: () -> Unit) {
    val ctx = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    var asked by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var size by remember { mutableStateOf<Size?>(null) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok -> granted = ok; asked = true }
    LaunchedEffect(Unit) { if (!granted) ask.launch(Manifest.permission.CAMERA) }
    BackHandler { onClose() }
    DisposableEffect(Unit) {
        val act = ctx.activity()
        val was = act?.requestedOrientation
        act?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        onDispose { if (act != null && was != null) act.requestedOrientation = was }
    }

    Box(Modifier.fillMaxSize().background(Color.Black)) {
        if (granted && error.isEmpty()) {
            val s = size
            // кадр камеры лежит «боком» (датчик в альбомной ориентации): в книжном экране ширина кадра — его высота
            val ratio = if (s != null) s.height.toFloat() / s.width else 9f / 16f
            Box(Modifier.align(Alignment.Center).fillMaxWidth().aspectRatio(ratio).clipToBounds()) {
                var cam by remember { mutableStateOf<QrCamera?>(null) }
                AndroidView(factory = { c ->
                    TextureView(c).also { tv ->
                        cam = QrCamera(c, tv, onSize = { size = it }, onText = { onResult(it) }, onError = { error = it }).also { it.start() }
                    }
                }, modifier = Modifier.fillMaxSize())
                DisposableEffect(Unit) { onDispose { cam?.close() } }
                Box(Modifier.align(Alignment.Center).fillMaxWidth(0.68f).aspectRatio(1f).border(3.dp, C.Accent, RoundedCornerShape(18.dp)))
            }
            Text(
                "Наведите камеру на QR-код 2FA — он прочитается сам.\nДержите телефон ровно, напротив экрана.",
                color = Color.White, textAlign = TextAlign.Center, fontSize = 15.sp,
                modifier = Modifier.align(Alignment.TopCenter).fillMaxWidth().background(Color(0x99000000)).padding(top = 48.dp, bottom = 16.dp, start = 20.dp, end = 20.dp),
            )
        } else {
            Column(Modifier.align(Alignment.Center).padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(if (error.isNotEmpty()) "Камера не работает" else "Нужен доступ к камере", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                Text(
                    error.ifEmpty { "Камера нужна только чтобы прочитать QR-код. Кадры не сохраняются и никуда не отправляются." +
                        if (asked) "\n\nЕсли Android больше не спрашивает — разрешите камеру в настройках приложения." else "" },
                    color = C.Muted, textAlign = TextAlign.Center, modifier = Modifier.padding(top = 10.dp, bottom = 20.dp),
                )
                if (error.isEmpty()) {
                    Button(onClick = { ask.launch(Manifest.permission.CAMERA) }, modifier = Modifier.fillMaxWidth()) { Text("Разрешить камеру") }
                    if (asked) OutlinedButton(onClick = {
                        try {
                            ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        } catch (e: Exception) { App.toast("Настройки не открылись") }
                    }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("Открыть настройки приложения") }
                }
            }
        }
        OutlinedButton(onClick = onClose, modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 36.dp)) { Text("Отмена", color = Color.White) }
    }
}
