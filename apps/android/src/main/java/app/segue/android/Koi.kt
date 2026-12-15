package app.segue.android

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import kotlin.math.*

// Each section follows the same spine, including the two lobes of the tail. The
// stroke travels from head to tail instead of rotating a rigid image around its eye.
internal class Koi {
    private val spine = Array(85) { Offset.Zero }
    private val normal = Array(85) { Offset.Zero }
    private val ribbon = Path()
    private val glyph =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            textSize = 5.6f
            textAlign = Paint.Align.CENTER
        }
    private val marks = "#%x+.:@/-"

    private fun at(i: Int, v: Float) = spine[i] + normal[i] * v

    // Test the last painted pose in pond coordinates, with a little room for a fingertip.
    fun hit(point: Offset): Boolean {
        val scale = normal[0].getDistance()
        if (scale == 0f) return false
        return (0..57 step 3).any { i -> (point - spine[i]).getDistance() <= width(i) * scale + 8f }
    }

    private fun band(start: Int, end: Int, edge: (Int, Float) -> Float): Path {
        ribbon.rewind()
        val first = at(start, edge(start, -1f))
        ribbon.moveTo(first.x, first.y)
        fun append(i: Int, side: Float) {
            val p = at(i, edge(i, side))
            ribbon.lineTo(p.x, p.y)
        }
        for (i in start + 1..end) append(i, -1f)
        for (i in end downTo start) append(i, 1f)
        ribbon.close()
        return ribbon
    }

    private fun width(i: Int): Float {
        val t = i / 57f
        return 1.5f +
            26f * sqrt(1 - (1 - 4 * t).coerceAtLeast(0f).pow(2)) * (1 - t).pow(1.16f) +
            3 * t
    }

    fun draw(
        scope: DrawScope,
        entry: Float,
        pair: Float,
        touch: Float,
        side: Float,
        jump: Float,
        dive: Float,
        dark: Boolean,
        night: Boolean,
    ) =
        with(scope) {
            val pi = PI.toFloat()
            val lift = sin(pi * ((jump - .1f) / .36f).coerceIn(0f, 1f)).coerceAtLeast(0f)
            val dart = sin(pi * touch).pow(2)
            val remaining = (1 - entry).pow(2)
            val depth = if (dark) (entry * 3).coerceAtMost(1f) else 1f
            val length =
                (1f - .18f * pair - .18f * remaining + .12f * lift - .23f * dive) *
                    (if (dark) .88f else 1f)
            val head =
                Offset(
                    100f + 17 * pair - 190 * remaining + side * (65 - 29 * pair) * dart + 47 * dive,
                    -74f + 9 * pair + 143 * remaining - 26 * lift - 17 * dart + 65 * dive * dive,
                )
            var p = head
            for (i in spine.indices) {
                val t = i / 84f
                val beat = (1 - entry) * sin(17 * entry - 7 * t) + dart * sin(12 * touch - 7 * t)
                val theta =
                    -.7f - .65f * sin(6.6f * t - .9f) +
                        (.17f + .67f * t) * beat +
                        dive * (1.13f - 1.45f * t + .36f * sin(9 * dive - 5 * t)) +
                        side * dart * .4f * cos(4 * t) +
                        lift * .48f * cos(6 * t)
                spine[i] = p
                normal[i] = Offset(-sin(theta), cos(theta)) * length
                p -= Offset(cos(theta), sin(theta)) * (3.06f * length)
            }
            val paper = Color(0xfffff7e4)
            val ink = Color(0xff142e35)
            val red = if (night) Color(0xffff6030) else Color(0xffeb4319)
            val pigment = if (dark) ink else red
            val finColor = if (dark && night) Color(0xff88c3c7) else pigment
            val contrast = if (dark) red else ink
            fun Color.fade(amount: Float = 1f) = copy(alpha = depth * amount)
            translate(5f, 10f + 26 * lift) {
                drawPath(band(0, 57) { i, s -> s * (width(i) + 3f) }, ink.fade(.13f))
            }
            for (sign in listOf(-1f, 1f)) {
                val flare =
                    1 + .16f * (dart * sin(touch * 12 - 2) + (1 - entry) * sin(entry * 17 - 2))
                // Transparent fan with individually inked rays.
                fun fin(i: Int, s: Float): Float {
                    val t = (i - 13) / 19f
                    return sign * (13 + 24 * t + sin(pi * t) * (6 + s * 10) * flare)
                }
                drawPath(band(13, 32, ::fin), finColor.fade(.47f))
                for (i in 18..32 step 2) drawLine(
                    finColor.fade(.8f),
                    at(13, sign * 14),
                    at(i, fin(i, 1f)),
                    .88f,
                )
                fun tail(i: Int, s: Float): Float {
                    val t = (i - 54) / 30f
                    return sign * (2f + 32 * t.pow(1.6f) + s * (2.7f * (1 - t) + 9 * sin(pi * t)))
                }
                drawPath(band(54, 84, ::tail), finColor.fade(.68f))
                ribbon.rewind()
                for (n in -3..3) {
                    for (i in 54..83) {
                        val ray = at(i, tail(i, n / 3f))
                        if (i == 54) ribbon.moveTo(ray.x, ray.y) else ribbon.lineTo(ray.x, ray.y)
                    }
                }
                drawPath(ribbon, finColor.fade(.72f), style = Stroke(.74f))
            }
            val body = band(0, 57) { i, s -> s * width(i) }
            drawPath(body, paper.fade())
            drawPath(body, ink.fade(.52f), style = Stroke(1f))
            // Irregular islands of colour, with a second layer of monospaced scales.
            fun patch(from: Int, to: Int, center: Float, radius: Float, color: Color) {
                drawPath(
                    band(from, to) { i, s ->
                        val u = (i - from).toFloat() / (to - from)
                        val edge =
                            sin(pi * u).coerceAtLeast(0f).pow(.45f) *
                                (radius + .13f * sin(i * 1.27f + s))
                        width(i) * (center + .13f * cos(i * .54f) + edge * s).coerceIn(-1f, 1f)
                    },
                    color.fade(),
                )
            }
            patch(1, 15, 0f, .95f, pigment)
            patch(12, 24, -.5f, .62f, contrast)
            patch(17, 35, .25f, .95f, pigment)
            patch(30, 39, .52f, .45f, contrast)
            patch(34, 48, -.35f, .86f, pigment)
            patch(44, 57, .15f, 1.22f, pigment)
            for (i in 3..56 step 2) {
                val w = width(i)
                for (j in -5..5) {
                    val v = 4.85f * j + (i / 2 % 2) * 2.4f
                    if (abs(v) > w) continue
                    val n = (i * 17 + j * 23 + i * j * 11).mod(31)
                    val q = at(i, v)
                    glyph.color =
                        if (n % 4 == 0) ink.fade(.4f).toArgb() else paper.fade(.46f).toArgb()
                    val idx = n % marks.length
                    drawContext.canvas.nativeCanvas.drawText(
                        marks,
                        idx,
                        idx + 1,
                        q.x,
                        q.y + 1.8f,
                        glyph,
                    )
                }
            }
            for (s in listOf(-1f, 1f)) {
                val eye = at(5, s * width(5) * .85f)
                drawCircle(paper.fade(), 3.7f * length, eye)
                drawCircle(ink.fade(), 2.65f * length, eye)
                drawCircle(Color.White.fade(), .8f * length, eye - Offset(.8f, .8f))
                drawLine(ink.fade(.7f), at(1, s * 6), at(2, s * 16), .76f)
            }
        }
}
