package app.segue.android

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.toArgb
import androidx.core.graphics.createBitmap
import androidx.core.graphics.withSave
import kotlin.math.*
import kotlin.random.Random

internal const val PI_F = 3.1415927f

internal fun span(a: Float, b: Float, x: Float) = ((x - a) / (b - a)).coerceIn(0f, 1f)

internal fun smooth(a: Float, b: Float, x: Float): Float {
    val t = span(a, b, x)
    return t * t * (3 - 2 * t)
}

// Artwork coordinates stay in the same 390 × 534 space for painting, motion and hit testing.
internal class Pool(val w: Float, val h: Float, val large: Boolean) {
    private val low = h < 700
    val cy =
        (h -
            when {
                large -> 270
                low -> 148
                else -> 183
            }) / 2
    val unit =
        minOf(
            w / 390,
            max(
                .23f,
                (h -
                    when {
                        large -> 360
                        low -> 222
                        else -> 297
                    }) / 540,
            ),
            max(.2f, (cy - if (low) 84 else 95) / 211),
        )
    val origin = Offset(w / 2 - 195 * unit, cy - 267 * unit)

    fun local(p: Offset) = (p - origin) / unit
}

internal val noise = run {
    var seed = 1
    FloatArray(65536) {
        seed = seed * 1664525 + 1013904223
        seed.toUInt().toFloat() / 4294967296f
    }
}

internal fun grain(x: Float, y: Float): Float {
    val u = floor(x).toInt()
    val v = floor(y).toInt()
    val i = u + 256 * v
    val dx = smooth(0f, 1f, x - u)
    val dy = smooth(0f, 1f, y - v)
    fun row(k: Int) = noise[k and 65535] * (1 - dx) + noise[(k + 1) and 65535] * dx
    return row(i) * (1 - dy) + row(i + 256) * dy
}

// Render once off the UI thread. The pigment field needs far fewer pixels than the veins and
// glints.
internal class Waterbed(private val pool: Pool, private val night: Boolean) {
    private val rng = Random(2361)

    private fun rnd() = rng.nextFloat()

    private val light = if (night) 0xffcefff0.toInt() else -1
    private val ink = if (night) 0xff0a343e.toInt() else 0xff155c62.toInt()
    private val paint =
        Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG).apply {
            strokeCap = Paint.Cap.ROUND
        }

    private fun tint(color: Int, opacity: Float, stroke: Float = 0f): Paint =
        paint.apply {
            shader = null
            this.color = color
            alpha = (opacity * 255).roundToInt().coerceIn(0, 255)
            style = if (stroke > 0) Paint.Style.STROKE else Paint.Style.FILL
            strokeWidth = stroke
        }

    fun render(density: Float): Bitmap =
        with(pool) {
            val scale = minOf(2f, density, 1800f / max(w, h))
            val bitmap =
                createBitmap(
                    (w * scale).roundToInt().coerceAtLeast(1),
                    (h * scale).roundToInt().coerceAtLeast(1),
                )
            val canvas = Canvas(bitmap)
            canvas.scale(scale, scale)
            val field = pigment()
            canvas.drawBitmap(field, null, RectF(0f, 0f, w, h), paint)
            field.recycle()
            canvas.translate(origin.x, origin.y)
            canvas.scale(unit, unit)
            val margin = max(0f, w / (2 * unit) - 195)
            with(canvas) {
                wash(24 - margin, 299f, 232f, 125f, 0x00333e, if (night) .57f else .36f, -28f)
                wash(121f, 138f, 238f, 62f, if (night) 0x4d9990 else 0xfffee1, .57f, -41f)
                if (!night) wash(46f, 180f, 143f, 86f, 0xfffce2, .44f, -31f)
                wash(318f, 350f, 183f, 64f, if (night) 0x47a9a0 else 0xcdf9e4, .42f, -44f)
                wash(
                    187f,
                    283f,
                    162f,
                    119f,
                    if (night) 0x006f78 else 0x278d93,
                    if (night) .34f else .15f,
                    -46f,
                )
                currents()
                reflection(139f, 251f, 79f, .53f)
                reflection(139f, 251f, 31f, .74f)
                reflection(278f, 306f, 28f, .39f)
                translate(margin + 20, 98 * span(.77f, .38f, unit) - 11)
                wash(372f, 124f, 151f, 83f, 0x0b3841, if (night) .52f else .26f, -20f)
                reflection(361f, 103f, 115f, .66f)
                pad(315f, 85f, 28f, -29f, 2.6f, 1)
                pad(392f, 101f, 63f, -12f, 2.5f, 0)
                pad(334f, 135f, 35f, -25f, 2.17f, 1)
                pad(280f, 117f, 11f, -28f, 2.4f, 2)
            }
            bitmap
        }

    private fun pigment(): Bitmap =
        with(pool) {
            val palette =
                if (night) intArrayOf(0x0d2025, 0x0e2e34, 0x0f484f, 0x116669, 0x288a86, 0x76b79f)
                else intArrayOf(0xf9f8ee, 0xe5f2e4, 0xb5e0d3, 0x75c2b9, 0x3d9d9d, 0x126572)
            val ramp =
                IntArray(1281) { i ->
                    val m = min(i / 256, 4)
                    lerp(
                            Color(palette[m] or -0x1000000),
                            Color(palette[m + 1] or -0x1000000),
                            i / 256f - m,
                        )
                        .toArgb()
                }
            val width = ceil(w / 1.9f).toInt()
            val height = ceil(h / 1.9f).toInt()
            val pixels = IntArray(width * height)
            val bottom = h - if (large) 236 else if (h < 700) 139 else 197
            for (j in 0 until height) {
                val screenY = j * h / height
                val y = (screenY - origin.y) / unit
                val band =
                    smooth(72f, if (h < 700) 163f else 208f, screenY) *
                        smooth(bottom, bottom - if (large) 70 else 148, screenY) *
                        (.19f + .81f * smooth(-83f, 105f, y) * smooth(540f, 370f, y))
                for (i in 0 until width) {
                    val x = (i * w / width - origin.x) / unit
                    val value = if (band == 0f) 0f else pigmentAt(x, y) * band
                    pixels[j * width + i] = ramp[(value * 256).roundToInt().coerceIn(0, 1280)]
                }
            }
            Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888)
        }

    private fun pigmentAt(x: Float, y: Float): Float {
        val f = grain(x / 77 + 4, y / 72 + 9)
        val g = grain(x / 34 + 75, y / 28 + 5)
        val s = grain(x / 11, y / 8)
        val l = grain(x / 3.4f, y / 2.2f)
        val u = x + 45 * f + 9 * g + 3 * s
        val v = y + 50 * f + 21 * g + 6 * s + 2 * l
        val swirl = grain(u / 115 + 2, v / 89 + 57)
        val blot = grain(u / 43, v / 23)
        val depth = sin((v + u * .43f + 60 * sin(u * .012f + v * .008f) - 40) * .013f)
        val pool = smooth(-72f, 213f, y) * smooth(560f, 300f, y)
        val diag = (.5f - x / 390) * cos((y - 110) / 102)
        val caustic =
            abs(
                sin((u + v * .81f) * .025f + f * 1.27f) +
                    .6f * cos(u * .035f - v * .018f + g) +
                    .44f * sin(v * .053f + g * 1.8f)
            )
        val sun =
            smooth(.14f, .84f, grain(x / 98 + 11, y / 62)) *
                smooth(18f, 161f, y) *
                smooth(494f, 325f, y)
        return .65f +
            1.78f * pool +
            (.36f + pool * .72f) *
                (.68f * depth +
                    1.25f * (swirl - .5f) +
                    .5f * (blot - .5f) +
                    .23f * (grain(u / 25, v / 5) - .5f) +
                    .06f * (l - .5f)) - .98f * diag +
            .18f * smooth(.48f, .55f, swirl) +
            .11f * smooth(.38f, .45f, blot) +
            pool * (.21f + .29f * diag) +
            (if (night) .88f else -.91f) *
                sun *
                (.44f * smooth(.46f, .05f, caustic) + .31f * smooth(.09f, .01f, caustic))
    }

    private fun Canvas.wash(
        x: Float,
        y: Float,
        r: Float,
        h: Float,
        rgb: Int,
        opacity: Float,
        tilt: Float,
    ) = withSave {
        translate(x, y)
        rotate(tilt)
        scale(r, h)
        val color = rgb or -0x1000000
        tint(color, opacity).shader = RadialGradient(0f, 0f, 1f, color, rgb, Shader.TileMode.CLAMP)
        drawCircle(0f, 0f, 1f, paint)
    }

    private fun Canvas.currents() {
        val path = Path()
        paint.textSize = 6.4f
        repeat(80) { j ->
            val base = 21 + j * 6.3f
            val taper = smooth(0f, 120f, base) * smooth(542f, 433f, base)
            path.rewind()
            for (i in -25..155) {
                val x = i * 3f
                val y =
                    base +
                        taper *
                            (25 * sin(.015f * x + .014f * base) +
                                12 * cos(.017f * base - .019f * x) +
                                (.5f - x / 390) * 76 +
                                2.7f * grain(x / 19, base / 14))
                if (i == -25) path.moveTo(x, y) else path.lineTo(x, y)
                val z = taper * smooth(.48f, .86f, grain(x / 50 + 12, y / 38))
                if (rnd() < .24f * z) {
                    tint(
                        if (rnd() < .35f) ink else light,
                        (.16f + rnd() * .7f) * z * smooth(486f, 366f, y),
                    )
                    if (rnd() < .28f)
                        drawText(":.=·+/-".random(rng).toString(), x, y + rnd() * 4, paint)
                    else
                        drawLine(
                            x,
                            y,
                            x + 1 + rnd().pow(3) * 10,
                            y,
                            paint.apply { strokeWidth = .45f + rnd() * .84f },
                        )
                }
            }
            val shades =
                IntArray(11) { k ->
                    ((2 + grain(k * .62f, base / 70).pow(3) * 114).toInt() shl 24) or
                        ((if (j % 4 == 0) ink else light) and 0xffffff)
                }
            tint(ink, taper * .56f, if (j % 4 == 1) .95f else .65f).shader =
                LinearGradient(-50f, 0f, 435f, 0f, shades, null, Shader.TileMode.CLAMP)
            drawPath(path, paint)
        }
        repeat(1150) { i ->
            val x = rnd() * 500 - 55
            val y = rnd() * 526
            drawCircle(
                x,
                y,
                .13f + .97f * rnd().pow(3),
                tint(
                    if (i % 5 == 1) ink else light,
                    (.1f + .78f * rnd()) * smooth(-10f, 155f, y) * smooth(526f, 409f, y),
                ),
            )
        }
        for (p in
            listOf(
                Offset(52f, 196f),
                Offset(155f, 232f),
                Offset(310f, 357f),
                Offset(63f, 336f),
                Offset(258f, 118f),
                Offset(196f, 456f),
            )) {
            drawLine(p.x - 4, p.y, p.x + 4, p.y, tint(light, .92f, .85f))
            drawLine(p.x, p.y - 2, p.x, p.y + 2, paint)
        }
    }

    private fun Canvas.reflection(x: Float, y: Float, r: Float, a: Float) = withSave {
        translate(x, y)
        rotate(-6.3f)
        repeat(5) { i ->
            val w = r * (.56f + i.toFloat().pow(1.53f) * .12f)
            val h = w * .39f
            drawOval(-w, -h, w, h, tint(if (night) light else ink, a * (.32f - i * .05f), .73f))
            if (i < 3) {
                drawArc(
                    -w,
                    1 - h,
                    w,
                    1 + h,
                    26f,
                    141f,
                    false,
                    tint(0xff053d49.toInt(), a * (.24f - i * .056f), 2.4f),
                )
                drawArc(
                    -w,
                    -1 - h,
                    w,
                    h - 1,
                    41f,
                    116f,
                    false,
                    tint(light, a * (.78f - i * .21f), 1.25f),
                )
            }
            repeat(9) { q ->
                drawArc(
                    -w,
                    -h - 1,
                    w,
                    h - 1,
                    rnd() * 360,
                    4 + rnd() * 52,
                    false,
                    tint(
                        if (q % 5 == 0) ink else light,
                        a * (.74f - i * .103f) * rnd(),
                        .45f + rnd() * if (i < 2) 1.65f else .85f,
                    ),
                )
            }
        }
    }

    private fun Canvas.pad(x: Float, y: Float, r: Float, tilt: Float, slot: Float, kind: Int) =
        withSave {
            wash(x + 12, y + 24, r * 1.5f, r * .97f, 0x00363d, .68f, -22f)
            wash(x - 1, y + 5, r * 1.25f, r * .86f, 0x002e34, .8f, -22f)
            translate(x, y)
            rotate(tilt)
            scale(r, r * .78f)
            val colors =
                if (night)
                    arrayOf(
                        intArrayOf(0x28615b, 0x16433f, 0x071f2a),
                        intArrayOf(0x629484, 0x2a6661, 0x092935),
                        intArrayOf(0x92ae74, 0x3b7058, 0x0f3a3a),
                    )
                else
                    arrayOf(
                        intArrayOf(0x5e9c86, 0x236c66, 0x10424a),
                        intArrayOf(0xa7c391, 0x649d82, 0x246964),
                        intArrayOf(0xd5db84, 0x99ba68, 0x46836a),
                    )
            fun point(t: Float, d: Float = 1f) =
                Offset(cos(t), sin(t)) *
                    (d *
                        (1 +
                            .028f * sin(5 * t + slot) +
                            .015f * cos(11 * t) +
                            .024f * sin(3 * t) +
                            .009f * cos(27 * t) +
                            .013f * grain(21 * t, slot)))
            val leaf = Path()
            leaf.moveTo(.09f * cos(slot), .09f * sin(slot))
            for (i in 0..240) point(slot + .13f + (2 * PI_F - .26f) * i / 240).let {
                leaf.lineTo(it.x, it.y)
            }
            leaf.close()
            withSave {
                translate(.04f, .14f)
                drawPath(leaf, tint(ink, .55f))
            }
            tint(light, 1f).shader =
                LinearGradient(
                    -.54f,
                    -.75f,
                    .54f,
                    .75f,
                    colors[kind].map { it or -0x1000000 }.toIntArray(),
                    null,
                    Shader.TileMode.CLAMP,
                )
            drawPath(leaf, paint)
            drawPath(leaf, tint(0xffe6edb9.toInt(), .69f, .013f))
            clipPath(leaf)
            repeat(36) { k ->
                val t = slot + .14f + k * (2 * PI_F - .27f) / 36
                val edge = point(t)
                val next = point(t + .05f + rnd() * .18f)
                val p = Path()
                p.moveTo(0f, 0f)
                p.lineTo(edge.x, edge.y)
                p.lineTo(next.x, next.y)
                drawPath(
                    p,
                    tint(if (k % 3 == 0) 0xfffeffb6.toInt() else ink, .015f + rnd() * .115f),
                )
                p.rewind()
                p.moveTo(0f, 0f)
                val mid = point(t + .067f, .54f)
                p.quadTo(mid.x, mid.y, edge.x, edge.y)
                repeat(10) { j ->
                    val length = .26f + j * .063f
                    val a = point(t + .033f, length)
                    val b =
                        point(
                            t + .03f + (if (j % 2 == 0) -1 else 1) * (.09f + rnd() * .05f),
                            length + .13f,
                        )
                    p.moveTo(a.x, a.y)
                    p.lineTo(b.x, b.y)
                }
                drawPath(
                    p,
                    tint(
                        0xffe9edab.toInt(),
                        if (k % 2 == 0) .32f else .21f,
                        if (k % 2 == 0) .009f else .005f,
                    ),
                )
            }
            repeat((r * 30).toInt()) { i ->
                val p = point(rnd() * 2 * PI_F, sqrt(rnd()))
                drawCircle(
                    p.x,
                    p.y,
                    (.11f + rnd() * .71f) / r,
                    tint(if (i % 2 == 0) ink else light, rnd() * .27f),
                )
            }
            drawCircle(0f, 0f, .035f, tint(0xffd7dba4.toInt(), .81f))
            repeat(ceil(r / 7).toInt()) { i ->
                val p = point(slot + .42f + rnd() * 5, .16f + rnd() * .69f)
                val radius = if (i == 0) .088f else .012f + .03f * rnd()
                drawCircle(p.x, p.y, radius, tint(ink, .63f))
                drawCircle(p.x, p.y, radius, tint(light, .81f, .015f))
                drawCircle(p.x - radius * .35f, p.y - radius * .38f, radius * .26f, tint(-1, 1f))
            }
        }
}
