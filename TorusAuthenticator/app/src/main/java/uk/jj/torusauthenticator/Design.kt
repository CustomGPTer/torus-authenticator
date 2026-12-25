// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.TextView
import kotlin.math.min

internal data class Palette(
    val background: Int,
    val card: Int,
    val raised: Int,
    val border: Int,
    val ink: Int,
    val muted: Int,
    val accent: Int,
    val onAccent: Int,
    val warning: Int
) {
    companion object {
        private fun hex(value: String) = Color.parseColor("#" + value)
        val dark = Palette(hex("0A1425"), hex("111F34"), hex("192B43"), hex("29415C"),
            hex("EAF3FF"), hex("A7BED6"), hex("78CEF9"), hex("082038"), hex("FFD593"))
        val light = Palette(hex("ECF3FB"), hex("FFFFFF"), hex("DEEAF8"), hex("B3C8DE"),
            hex("12283E"), hex("485F77"), hex("095891"), hex("FFFFFF"), hex("8D4C10"))
    }
}

internal fun Context.dp(value: Int): Int = (value * resources.displayMetrics.density + .5f).toInt()

internal fun rounded(fill: Int, radius: Int, edge: Int? = null): GradientDrawable =
    GradientDrawable().apply {
        setColor(fill)
        cornerRadius = radius.toFloat()
        if (edge != null) setStroke(1, edge)
    }

internal class Ring(context: Context, private val palette: Palette) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val bounds = RectF()
    private var seconds = 0
    private var period = 30

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
    }

    fun update(value: Int, total: Int) {
        if (seconds == value && period == total) return
        seconds = value
        period = total
        contentDescription = if (period == 0) Str.t(R.string.counter_based_code) else Str.q(R.plurals.seconds_left, seconds, seconds)
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val centreX = width / 2f
        val centreY = height / 2f
        val radius = min(centreX, centreY) - context.dp(4)
        if (radius <= 0) return
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = context.dp(2).toFloat()
        paint.strokeCap = Paint.Cap.ROUND
        paint.color = palette.border
        canvas.drawCircle(centreX, centreY, radius, paint)
        paint.color = if (period > 0 && seconds <= 5) palette.warning else palette.accent
        if (period > 0) {
            bounds.set(centreX - radius, centreY - radius, centreX + radius, centreY + radius)
            canvas.drawArc(bounds, -90f, seconds * 360f / period, false, paint)
        }
        paint.style = Paint.Style.FILL
        paint.textAlign = Paint.Align.CENTER
        paint.textSize = context.dp(12).toFloat()
        paint.typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        canvas.drawText(if (period == 0) "#" else seconds.toString(), centreX,
            centreY - (paint.descent() + paint.ascent()) / 2, paint)
    }
}

internal object SiteIcons {
    private data class Mark(val key: String, val text: String, val color: String)
    private val marks = listOf(
        Mark("google", "G", "365AB9"), Mark("github", "GH", "3A4967"), Mark("gitlab", "GL", "B34923"),
        Mark("microsoft", "MS", "1B628F"), Mark("apple", "A", "3A4967"), Mark("amazon", "a", "82501F"),
        Mark("discord", "D", "4D52AE"), Mark("steam", "S", "145B89"), Mark("reddit", "R", "A94320"),
        Mark("instagram", "IG", "A63371"), Mark("facebook", "f", "2754AE"), Mark("dropbox", "DB", "285DB6"),
        Mark("proton", "P", "674AC3"), Mark("cloudflare", "CF", "A24B28"), Mark("bitwarden", "BW", "1D59A3"),
        Mark("paypal", "PP", "24538A"), Mark("twitch", "T", "6444AB"), Mark("linkedin", "in", "21658A"),
        Mark("slack", "Sl", "78447D"), Mark("notion", "N", "3A4967"), Mark("stripe", "S", "535ABC"),
        Mark("shopify", "Sh", "376842"), Mark("samsung", "SS", "3754A9"), Mark("roblox", "Rb", "3A4967"),
        Mark("wordpress", "W", "1B5C78"), Mark("epic games", "EP", "3A4967"), Mark("xbox", "X", "236343")
    )

    fun view(context: Context, label: String): TextView {
        val normal = label.lowercase().trim()
        val mark = marks.firstOrNull { normal == it.key || normal.startsWith(it.key + " ") ||
            normal.startsWith(it.key + ".") || normal.startsWith("www." + it.key + ".") }
        val letters = mark?.text ?: label.trim().split(Regex("\\s+")).take(2)
            .joinToString("") { it.firstOrNull()?.uppercase().orEmpty() }.ifEmpty { "•" }
        val color = mark?.color ?: listOf("2E6082", "4A547D", "55558B", "316A67", "6E506F")
            .let { it[Math.floorMod(normal.hashCode(), it.size)] }
        return TextView(context).apply {
            text = letters
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            background = rounded(Color.parseColor("#" + color), context.dp(13))
        }
    }
}
