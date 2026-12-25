// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.hardware.Camera
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors
import kotlin.math.roundToInt

internal data class ScanRegion(val left: Int, val top: Int, val edge: Int, val scaleX: Float, val scaleY: Float)

internal fun centredScanRegion(sensorWidth: Int, sensorHeight: Int, viewWidth: Int, viewHeight: Int, rotation: Int): ScanRegion {
    require(minOf(sensorWidth, sensorHeight, viewWidth, viewHeight) > 0)
    val rotated = rotation == 90 || rotation == 270
    val orientedWidth = if (rotated) sensorHeight else sensorWidth
    val orientedHeight = if (rotated) sensorWidth else sensorHeight
    val scale = maxOf(viewWidth.toFloat() / orientedWidth, viewHeight.toFloat() / orientedHeight)
    val guide = minOf(viewWidth, viewHeight) * .66f
    val edge = (guide / scale).roundToInt().coerceIn(1, minOf(sensorWidth, sensorHeight))
    return ScanRegion((sensorWidth - edge) / 2, (sensorHeight - edge) / 2, edge,
        orientedWidth * scale / viewWidth, orientedHeight * scale / viewHeight)
}

internal object QrImages {
    fun decode(context: Context, uri: Uri): String {
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, uri)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val size = info.size
            val longSide = maxOf(size.width, size.height)
            require(longSide > 0)
            if (longSide > 2400) decoder.setTargetSize((size.width.toLong() * 2400 / longSide).toInt().coerceAtLeast(1),
                (size.height.toLong() * 2400 / longSide).toInt().coerceAtLeast(1))
        }
        return try { read(bitmap) } finally { bitmap.recycle() }
    }

    private fun read(bitmap: Bitmap): String {
        val width = bitmap.width
        val height = bitmap.height
        val pixels = IntArray(width * height)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
        val source = RGBLuminanceSource(width, height, pixels)
        pixels.fill(0)
        val reader = QRCodeReader()
        return runCatching { reader.decode(BinaryBitmap(HybridBinarizer(source))).text }
            .getOrElse { reader.decode(BinaryBitmap(HybridBinarizer(source.invert()))).text }
    }
}

@Suppress("DEPRECATION")
class ScanActivity : Activity(), TextureView.SurfaceTextureListener {
    private var camera: Camera? = null
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var preview: TextureView
    private lateinit var message: TextView
    private lateinit var flash: Button
    private var torch = false
    private var active = false
    private var delivered = false
    private var requestingPermission = false
    private var cameraOrientation = 0
    private var cameraRegion: ScanRegion? = null

    override fun attachBaseContext(base: android.content.Context) {
        super.attachBaseContext(base)
        Str.apply(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        val shell = FrameLayout(this).apply { setBackgroundColor(0xff0a1425.toInt()) }
        preview = TextureView(this).apply { surfaceTextureListener = this@ScanActivity }
        shell.addView(preview, FrameLayout.LayoutParams(-1, -1))
        val guide = object : android.view.View(this) {
            override fun onDraw(canvas: android.graphics.Canvas) {
                val stroke = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
                    color = 0xff78cef9.toInt()
                    style = android.graphics.Paint.Style.STROKE
                    strokeWidth = dp(2).toFloat()
                }
                val edge = minOf(width, height) * .33f
                canvas.drawRoundRect(width / 2f - edge, height / 2f - edge, width / 2f + edge,
                    height / 2f + edge, dp(20).toFloat(), dp(20).toFloat(), stroke)
            }
        }
        shell.addView(guide, FrameLayout.LayoutParams(-1, -1))
        val bar = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(0xe60a1425.toInt())
        }
        bar.addView(Button(this).apply { text = Str.t(R.string.cancel); setOnClickListener { finish() } })
        bar.addView(TextView(this).apply {
            text = Str.t(R.string.scan_a_setup_qr); textSize = 18f
            gravity = Gravity.CENTER
        }, LinearLayout.LayoutParams(0, -2, 1f))
        flash = Button(this).apply { text = Str.t(R.string.torch); isEnabled = false; setOnClickListener { toggleTorch() } }
        bar.addView(flash)
        shell.addView(bar, FrameLayout.LayoutParams(-1, -2, Gravity.TOP))
        message = TextView(this).apply {
            gravity = Gravity.CENTER
            text = Str.t(R.string.fit_the_qr_code_inside_the)
            setPadding(dp(20), dp(16), dp(20), dp(16))
            setBackgroundColor(0xe60a1425.toInt())
        }
        shell.addView(message, FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM))
        shell.setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() or android.view.WindowInsets.Type.displayCutout())
            (bar.layoutParams as FrameLayout.LayoutParams).apply { topMargin = bars.top; leftMargin = bars.left; rightMargin = bars.right }
            (message.layoutParams as FrameLayout.LayoutParams).apply { bottomMargin = bars.bottom; leftMargin = bars.left; rightMargin = bars.right }
            insets
        }
        setContentView(shell)
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestingPermission = true
            requestPermissions(arrayOf(Manifest.permission.CAMERA), 10)
        }
    }

    override fun onResume() {
        super.onResume()
        active = true
        preview.surfaceTexture?.let(::startCamera)
    }

    override fun onPause() {
        active = false
        releaseCamera()
        super.onPause()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations && !requestingPermission) finish()
    }

    override fun onDestroy() {
        releaseCamera()
        executor.shutdownNow()
        super.onDestroy()
    }

    override fun onRequestPermissionsResult(request: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(request, permissions, results)
        if (request != 10) return
        requestingPermission = false
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) preview.surfaceTexture?.let(::startCamera)
        else message.text = Str.t(R.string.camera_permission_is_needed_to_scan)
    }

    override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) = startCamera(surface)
    override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
        camera?.let(::updateRegion)
    }
    override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
    override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean { releaseCamera(); return true }

    private fun startCamera(surface: SurfaceTexture) {
        if (!active || camera != null || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        runCatching {
            val info = Camera.CameraInfo()
            val count = Camera.getNumberOfCameras()
            require(count > 0)
            val number = (0 until count).firstOrNull {
                Camera.getCameraInfo(it, info)
                info.facing == Camera.CameraInfo.CAMERA_FACING_BACK
            } ?: 0
            Camera.getCameraInfo(number, info)
            val opened = Camera.open(number)
            camera = opened
            val rotation = when (preview.display?.rotation) {
                Surface.ROTATION_90 -> 90
                Surface.ROTATION_180 -> 180
                Surface.ROTATION_270 -> 270
                else -> 0
            }
            val orientation = if (info.facing == Camera.CameraInfo.CAMERA_FACING_FRONT)
                (360 - (info.orientation + rotation) % 360) % 360 else (info.orientation - rotation + 360) % 360
            cameraOrientation = orientation
            opened.setDisplayOrientation(orientation)
            val parameters = opened.parameters
            if (parameters.supportedPreviewFormats?.contains(ImageFormat.NV21) == true) parameters.previewFormat = ImageFormat.NV21
            parameters.supportedPreviewSizes?.filter { it.width in 640..1920 }?.minByOrNull {
                kotlin.math.abs(it.width - 1280)
            }?.also { parameters.setPreviewSize(it.width, it.height) }
            if (parameters.supportedFocusModes?.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE) == true)
                parameters.focusMode = Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE
            opened.parameters = parameters
            opened.setPreviewTexture(surface)
            opened.startPreview()
            updateRegion(opened)
            flash.isEnabled = parameters.supportedFlashModes?.contains(Camera.Parameters.FLASH_MODE_TORCH) == true
            readFrame(opened)
        }.onFailure {
            releaseCamera()
            message.text = Str.t(R.string.the_camera_is_unavailable_try_a)
        }
    }

    private fun updateRegion(opened: Camera) {
        val size = opened.parameters.previewSize
        val width = preview.width
        val height = preview.height
        if (width <= 0 || height <= 0) return
        cameraRegion = centredScanRegion(size.width, size.height, width, height, cameraOrientation).also { region ->
            preview.setTransform(Matrix().apply { setScale(region.scaleX, region.scaleY, width / 2f, height / 2f) })
        }
    }

    private fun readFrame(opened: Camera) {
        if (!active || camera !== opened || delivered) return
        val size = opened.parameters.previewSize
        opened.setOneShotPreviewCallback { data, _ ->
            if (data == null || executor.isShutdown) return@setOneShotPreviewCallback
            val region = cameraRegion
            executor.execute {
                val result = try {
                    if (region == null || data.size < size.width * size.height) null else {
                        val source = PlanarYUVLuminanceSource(data, size.width, size.height,
                            region.left, region.top, region.edge, region.edge, false)
                        val reader = QRCodeReader()
                        runCatching { reader.decode(BinaryBitmap(HybridBinarizer(source))).text }
                            .recoverCatching { reader.decode(BinaryBitmap(HybridBinarizer(source.invert()))).text }
                            .getOrNull()
                    }
                } finally { data.fill(0) }
                runOnUiThread {
                    if (camera !== opened || !active || delivered) return@runOnUiThread
                    if (result != null) {
                        delivered = true
                        setResult(RESULT_OK, Intent().putExtra("qr", result))
                        finish()
                    } else preview.postDelayed({ runCatching { readFrame(opened) } }, 140)
                }
            }
        }
    }

    private fun toggleTorch() {
        val opened = camera ?: return
        runCatching {
            val parameters = opened.parameters
            parameters.flashMode = if (torch) Camera.Parameters.FLASH_MODE_OFF else Camera.Parameters.FLASH_MODE_TORCH
            opened.parameters = parameters
            torch = !torch
            flash.text = if (torch) Str.t(R.string.torch_on) else Str.t(R.string.torch)
        }
    }

    private fun releaseCamera() {
        val opened = camera ?: return
        camera = null
        cameraRegion = null
        torch = false
        runCatching { opened.setOneShotPreviewCallback(null); opened.stopPreview() }
        runCatching { opened.release() }
    }
}
