package app.segue.android

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.lerp
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import kotlin.math.*

internal const val TAKEOFF = 390f
internal const val LAND = 1550f
internal const val REST = 3200f

private fun bend(ms: Float) =
    if (ms >= 900f) 0f
    else
        smooth(0f, 110f, ms) - 1.8f * smooth(110f, 400f, ms) + 1.2f * smooth(400f, 620f, ms) -
            .4f * smooth(620f, 900f, ms)

private fun blend(a: Float, b: Float, t: Float) = a + (b - a) * t

// The turn runs down the spine after the head starts moving. The cast shadow stays
// on the water plane until the nose reaches a different point on that plane.
internal class Koi(val black: Boolean) {
    val spring = if (black) Offset(105f, 291f) else Offset(293f, 240f)
    var landing = Offset.Zero
        private set

    private val spine = Array(101) { Offset.Zero }
    private val normal = Array(101) { Offset.Zero }
    private val widths =
        FloatArray(101) { i ->
            (1.5f +
                sqrt(1 - max(0f, 1 - i / 16f).pow(2)) *
                    (26.7f - 23.6f * smooth(16f, 61f, i.toFloat())) +
                .6f * sin(i * .16f)) * (1 - smooth(56f, 63f, i.toFloat()))
        }
    private var pivot = 22
    private var side = 1f
    private var scale = 1f
    private var beat = 0f
    private var flutter = 0f
    private var height = 0f
    private var lift = 0f
    private val head
        get() = spine[5]

    val middle
        get() = spine[32]

    private fun at(i: Int, v: Float = 0f) = spine[i] + normal[i] * v

    fun hit(p: Offset, pad: Float = 0f) =
        (0..100 step 2).any { i ->
            if (i < 62) {
                val radius = widths[i] + if (i in 17..30) 10 else 0
                (p - spine[i]).getDistance() <= radius * scale + 8 + pad
            } else {
                // Test each ribbon, not the empty water between the two tips.
                val center = lobe(i, 0f)
                val reach = (lobe(i, 1f) - center) * scale + 6 + pad
                signs.any { (p - at(i, it * center)).getDistance() <= reach }
            }
        }

    fun touch(p: Offset) {
        val i = (0..62).minBy { (p - spine[it]).getDistanceSquared() }
        val delta = p - spine[i]
        side = if (delta.x * normal[i].x + delta.y * normal[i].y < 0) -1f else 1f
        pivot = i.coerceIn(10, 46)
    }

    fun pose(emerge: Float, depth: Float, ms: Float, current: Float, strength: Float, wake: Float) {
        val p = span(TAKEOFF, LAND, ms)
        val back = span(2090f, REST, ms)
        height = 4 * p * (1 - p)
        val lat = side * 19 * smooth(0f, 285f, ms) * (1 - smooth(300f, 500f, ms))
        val forward =
            -10 * smooth(110f, 370f, ms) - 28 * smooth(1850f, 2050f, ms) +
                38 * (1 - (1 - back).pow(3))
        val flight = smooth(150f, TAKEOFF, ms) * (1 - smooth(1990f, 2090f, ms))
        val turn = smooth(245f, 820f, ms) * (1 - smooth(1990f, 2090f, ms))
        val entry = 1 - (1 - span(LAND, 1990f, ms)).pow(2)
        val kick = .5f * smooth(1950f, 2300f, ms) * (1 - smooth(2450f, REST, ms))
        val phase = 2 * PI_F * 2.3f * (ms - 2090) / 1000
        val remaining = 1 - smooth(0f, 1f, emerge)
        // A thin membrane trails the stroke, then opens before touching the water.
        flutter =
            remaining * sin(16 * emerge - 1.4f) +
                kick * sin(phase - 1.2f) +
                bend(ms - 245) +
                height * sin(p * 2 * PI_F - 1.2f)
        beat =
            remaining * sin(16 * emerge) +
                kick * sin(phase) +
                .7f * bend(ms - 160) +
                .9f * height * sin(p * 2 * PI_F)
        val spin = (if (black) PI_F + .07f else 0f) - .23f * remaining - .37f * depth
        val base = (if (black) .9f else 1f) * (1 - .46f * remaining - .19f * depth)
        scale = base * (1 + .21f * height) * (1 - .22f * deep(ms))
        val pitch = smooth(.025f, .5f, p)
        val noseDown = smooth(.48f, 1f, p)
        lift = (if (black) 140 else 115) * height
        val turning = 4 * turn * (1 - turn)
        val tuck =
            (if (black) .47f else .07f) * turning +
                height * (if (black) .13f else .26f) +
                .18f * turn * noseDown
        val flow = strength * sin(current)
        val drift = 36 + 40 * sin(PI_F * remaining) - 22 * remaining + 12 * flow
        val turnIn = -104 + 60 * depth + 147 * remaining + 7 * strength * sin(2 * current)
        val flick = if (wake < 1f) sin(PI_F * wake) * sin(2 * PI_F * wake) else 0f
        val nose =
            Offset(
                195 + cos(spin) * drift - sin(spin) * turnIn,
                272 + sin(spin) * drift + cos(spin) * turnIn,
            )
        var anchor = nose
        var axis = 0f
        var point = Offset.Zero
        // At rest use the same pivot for every fish, independent of its last touch.
        val index = if (ms >= REST) 22 else pivot
        val tp = index / 100f
        for (i in spine.indices) {
            val t = i / 100f
            val curl =
                2.05f * smooth(-5f, 70f, i.toFloat()) - 1.23f * smooth(68f, 105f, i.toFloat())
            val wave =
                (1 - emerge) * sin(19 * emerge - 8 * t) +
                    depth * .46f * sin(7 * depth - 6 * t) +
                    .42f * flow * cos(current - 6 * t) +
                    flick * smooth(.42f, 1f, t) * .51f
            val rest =
                spin +
                    .39f +
                    curl +
                    (if (black) .24f * sin(8 * t + 1) else 0f) +
                    wave * (.18f + .62f * t)
            if (i < index) anchor += Offset(cos(rest), sin(rest)) * (base * 3.04f)
            if (i == index) axis = rest
            val d = t - tp
            val u = -d / tp
            val hinge =
                if (d < 0) -(.2f + .3f * tp) * u * (2 - u) else .54f * d / (1 - tp) * (1 + .3f * t)
            val arch = -1.16f + 2.71f * smooth(-.1f, .75f, t)
            val climb = .61f + 1.28f * smooth(.12f, .65f, t)
            val plunge = -1.34f + .81f * smooth(.06f, .73f, t)
            val whip = (.82f * sin(7.8f * p - 3.2f * t) - .76f) * smooth(.57f, 1f, t)
            val air = blend(blend(climb, arch, pitch), plunge, noseDown) + whip
            val swim =
                rest - side * bend(ms - 220 * t) * hinge +
                    kick * sin(phase - 5.5f * t) * (.1f + .55f * t)
            val a = blend(swim, if (black) PI_F - air else air, turn)
            spine[i] = point
            normal[i] = Offset(-sin(a), cos(a)) * scale
            val length =
                scale *
                    3.04f *
                    (1 -
                        .21f * height -
                        .1f * turning -
                        .21f * turn * noseDown -
                        tuck * smooth(.34f, .68f, t))
            point += Offset(cos(a), sin(a)) * length
        }
        val dir = nose - anchor
        val swim =
            anchor + dir * (forward / dir.getDistance()) + Offset(sin(axis), -cos(axis)) * lat -
                spine[index]
        val target = if (black) Offset(164f, 365f) else Offset(207f, 227f)
        val jump =
            lerp(spring, target, p) +
                Offset(
                    (if (black) 19 else -8) * height + (if (black) 8 else -8) * entry,
                    74 * entry,
                )
        val origin = lerp(swim, jump - spine[27], flight) - Offset(0f, lift)
        for (i in spine.indices) spine[i] += origin
        if (ms < LAND) landing = Offset.Zero
        else if (landing == Offset.Zero) landing = head + Offset(0f, 6f)
    }

    private val body = Path()
    private val brush = Path()
    private val rays = Path()
    private val tails = Array(2) { Path() }
    private val signs = floatArrayOf(-1f, 1f)

    private inline fun band(
        start: Int,
        end: Int,
        path: Path = brush,
        edge: (Int, Float) -> Float,
    ): Path {
        path.rewind()
        for (i in start..end) {
            val p = at(i, edge(i, 1f))
            if (i == start) path.moveTo(p.x, p.y) else path.lineTo(p.x, p.y)
        }
        for (i in end downTo start) {
            val p = at(i, edge(i, -1f))
            path.lineTo(p.x, p.y)
        }
        path.close()
        return path
    }

    private fun lobe(i: Int, v: Float): Float {
        val t = (i - 56) / 44f
        return 1.6f +
            32 * t * t +
            5 * sin(4 * t) +
            4 * beat * t +
            6 * flutter * t * t +
            (13 * max(0f, sin(PI_F * t)).pow(.78f) + 2.7f * (1 - t)) * v
    }

    private class Patch(
        val start: Int,
        val end: Int,
        val offset: Float,
        val radius: Float,
        val red: Boolean = false,
    ) {
        fun edge(i: Int, v: Float): Float {
            val t = (i - start).toFloat() / (end - start)
            val k = max(0f, sin(PI_F * t)).pow(.42f)
            return offset +
                .12f * cos(i * .53f + offset) +
                k * v * (radius + .12f * sin(i * 1.34f + v) + .22f * (noise[i + start * 101] - .5f))
        }
    }

    private val coat =
        if (black)
            listOf(
                Patch(1, 27, .23f, .99f),
                Patch(20, 46, -.39f, .86f),
                Patch(31, 38, .74f, .6f, true),
                Patch(36, 57, .3f, .95f),
                Patch(51, 63, -.45f, .83f),
                Patch(7, 13, -.1f, .41f, true),
            )
        else
            listOf(
                Patch(2, 16, -.09f, .85f, true),
                Patch(14, 21, -.66f, .54f),
                Patch(18, 34, .31f, .94f, true),
                Patch(28, 42, -.51f, .8f, true),
                Patch(33, 39, .47f, .53f),
                Patch(41, 48, -.34f, .85f),
                Patch(46, 62, .22f, 1.23f, true),
            )
    private val ink = Color(0xff0a2631)
    private val glyph =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            textAlign = Paint.Align.CENTER
        }

    private class Mark(
        val i: Int,
        val v: Float,
        val char: String,
        val tone: Color,
        val opacity: Float,
        val lit: Boolean = false,
    )

    // Tone and character never change with the pose. The same marks travel out of the key.
    private val marks = buildList {
        val ramp = listOf(".·`", ":'", "-~", "=+", "+*/", "xo%", "#%&", "@#")
        for (row in 0..32) {
            val i = (4.6f + row * 1.72f).roundToInt()
            for (j in -7..7) {
                val v = 5.2f * (j + row % 2 * .5f)
                if (abs(v) > widths[i] - 1.6f) continue
                val vn = v / widths[i]
                val q = noise[row * 37 + j * 11 + 4096 + if (black) 503 else 0]
                val patch =
                    coat.lastOrNull {
                        i in it.start..it.end && vn in it.edge(i, -1f)..it.edge(i, 1f)
                    }
                val form =
                    (.12f +
                            .6f * abs(vn).pow(1.8f) +
                            .16f * vn +
                            .3f * (grain(i * .19f, v * .16f + 3) - .5f) +
                            .16f * (q - .5f) +
                            if (row % 2 == 1) .04f else -.04f)
                        .coerceIn(0f, 1f)
                val lit = form < .38f && q > .51f
                val chars = ramp[((if (lit) .14f + q * .4f else form) * 7.99f).toInt()]
                val ch =
                    chars[
                        (noise[row * 53 + j * 29 + 12288] * chars.length)
                            .toInt()
                            .coerceAtMost(chars.lastIndex)]
                val tone =
                    when (patch?.red) {
                        true -> if (lit) Color(0xffffdfb5) else Color(0xff851d0c)
                        false -> if (lit) Color(0xffc3e1dc) else Color(0xff648b96)
                        null -> if (lit) Color.White else Color(0xff729589)
                    }
                val opacity =
                    if (lit) .31f + .88f * (.38f - form)
                    else if (patch?.red == false) .18f + .36f * (1 - form) else .23f + .54f * form
                add(Mark(i, v, ch.toString(), tone, smooth(4f, 10f, i.toFloat()) * opacity, lit))
            }
        }
        for (sign in signs) for (j in -2..2) for (i in 62..96 step 3) {
            val q = noise[8192 + i * 29 + j * 13]
            if (q > .3f)
                add(
                    Mark(
                        i,
                        sign * (4 + j * .41f),
                        ":.'·"[(i + j * 2) and 3].toString(),
                        Color(0xfffff3d8),
                        .16f + .4f * q,
                    )
                )
        }
    }

    private fun position(mark: Mark) =
        if (mark.i < 62) at(mark.i, mark.v)
        else at(mark.i, sign(mark.v) * lobe(mark.i, abs(mark.v) - 4))

    fun draw(scope: DrawScope, night: Boolean, ms: Float, submerged: Boolean) =
        with(scope) {
            val pearl = if (night) Color(0xfffff7da) else Color(0xfffff8e2)
            val red = if (night) Color(0xffff542a) else Color(0xffea3c19)
            val fin =
                if (!black) Color(0xffff582b)
                else if (night) Color(0xffb8e6d3) else Color(0xff214952)
            band(0, 63, body) { i, v -> widths[i] * v }
            signs.forEachIndexed { j, sign ->
                band(56, 100, tails[j]) { i, v -> sign * lobe(i, v) }
            }
            // The moving silhouette has no cast shadow, raised scales or surface highlights.
            if (submerged) {
                val water = if (night) Color(0xffa7e5d2) else Color(0xff0b5962)
                drawPath(body, water, .32f)
                drawPath(body, water, .07f, style = Stroke(6f))
                for (tail in tails) drawPath(tail, water, .22f)
                for (q in signs) {
                    band(15, 34) { i, v ->
                        val t = (i - 15) / 19f
                        q * (22 + 17 * t + (10 + 9 * v) * sin(PI_F * t))
                    }
                    drawPath(brush, water, .19f)
                }
                return@with
            }
            val shade = if (night) Color(0xff00181e) else Color(0xff073b44)
            val cast = spine[27] + Offset(6f, 13f + lift)
            if (height > 0)
                scale(1f, .4f, cast) {
                    drawCircle(
                        Brush.radialGradient(
                            listOf(Color(0xffebfff0).copy(.42f * height), Color.Transparent),
                            cast,
                            133f,
                        ),
                        133f,
                        cast,
                    )
                }
            translate(8f, 15f + lift) {
                scale(1 - .15f * height, 1 - .42f * height, spine[27]) {
                    drawPath(body, shade.copy((if (night) .25f else .14f) + .17f * height))
                    for (spread in 1..3) {
                        drawPath(
                            body,
                            shade.copy(.046f + .024f * height),
                            style = Stroke(spread * (5 + 5 * height)),
                        )
                    }
                    for (tail in tails) drawPath(tail, shade.copy(.035f + .13f * height))
                }
            }
            if (height > 0)
                repeat(13) { j ->
                    val q = noise[217 + j]
                    val dx = (q - .5f) * 143
                    val a = cast + Offset(dx, -14 + noise[56 + j] * 31)
                    drawLine(
                        pearl.copy(.33f * height),
                        a,
                        a + Offset(3 + 19 * noise[83 + j], -1.5f),
                        .8f,
                    )
                    val t = span(.08f + .42f * q, .48f + .42f * q, span(TAKEOFF, LAND, ms))
                    if (t > 0 && t < 1) {
                        val p =
                            cast +
                                Offset(
                                    (if (black) -1 else 1) * (dx * .65f + t * 29),
                                    -(1 - t * t) * (lift - 21 - 18 * noise[56 + j]),
                                )
                        val r = (.8f + 1.8f * noise[143 + j]) * sin(PI_F * t)
                        scale(1f, 1.2f + t, p) {
                            drawCircle(Color.White.copy(.93f), r, p)
                            drawCircle(shade.copy(.47f), r * .76f, p + Offset(0f, r * .8f))
                        }
                    }
                }
            val silk =
                Brush.linearGradient(
                    listOf(
                        if (black) ink else red,
                        if (black) Color(0xff85aea2) else Color(0xffff8550),
                        Color(0x60fff4ce),
                    ),
                    at(56),
                    at(99),
                )
            signs.forEachIndexed { j, sign ->
                drawPath(tails[j], silk, .67f)
                for (k in -11..11) {
                    rays.rewind()
                    for (i in 56..(100 - (noise[k + 78].pow(2) * 9).toInt()) step 2) {
                        val q = at(i, sign * lobe(i, k / 11f))
                        if (i == 56) rays.moveTo(q.x, q.y) else rays.lineTo(q.x, q.y)
                    }
                    drawPath(
                        rays,
                        if (k % 3 == 0) pearl else fin,
                        .19f + noise[k + 25] * .53f,
                        style =
                            Stroke((.34f + noise[k + 100] * .64f) * scale, cap = StrokeCap.Round),
                    )
                }
                for (small in listOf(false, true)) {
                    val start = if (small) 36 else 14
                    val end = if (small) 52 else 35
                    val root = if (small) 13f else 20f
                    val tip = (if (small) 24f else 40f) - 8 * height + 5 * flutter * sign
                    fun ray(i: Int, v: Float): Float {
                        val t = (i - start).toFloat() / (end - start)
                        val bow = max(0f, sin(PI_F * t)).pow(.78f)
                        val breadth = (if (small) 6f else 11f) * (1 - .34f * height)
                        val arc = (if (small) 7 else 11) + 3 * beat - 2 * flutter * t
                        return sign * (blend(root, tip, t) + bow * (arc + breadth * v))
                    }
                    val fan = band(start, end, edge = ::ray)
                    val membrane =
                        Brush.linearGradient(
                            listOf(fin.copy(.78f), pearl.copy(.5f), fin.copy(.13f)),
                            at(start, sign * root),
                            at(end, sign * tip),
                        )
                    drawPath(fan, membrane)
                    drawPath(fan, pearl, .55f, style = Stroke(.7f))
                    for (k in -5..5) {
                        rays.rewind()
                        val length = end - (abs(k) * .55f + noise[k + 211] * 2).toInt()
                        for (i in start..length) {
                            val point = at(i, ray(i, k / 5f))
                            if (i == start) rays.moveTo(point.x, point.y)
                            else rays.lineTo(point.x, point.y)
                        }
                        drawPath(
                            rays,
                            if (k % 2 == 0) fin else pearl,
                            .31f + .35f * noise[k + 65],
                            style = Stroke(.82f * scale),
                        )
                    }
                }
            }
            drawPath(
                body,
                Brush.linearGradient(
                    listOf(
                        Color(0xff8ba59b),
                        pearl,
                        Color(0xfffffef1),
                        Color(0xfff9e9cc),
                        Color(0xffccd2ba),
                    ),
                    at(13, 34f),
                    at(13, -38f),
                ),
            )
            clipPath(body) {
                for (patch in coat) {
                    val color = if (patch.red) red else ink
                    band(patch.start, patch.end) { i, v -> widths[i] * patch.edge(i, v) }
                    drawPath(brush, color)
                    drawPath(brush, color, .19f, style = Stroke(3f))
                    for (i in patch.start + 1 until patch.end) for (k in 0..3) {
                        val q = noise[i * 5 + k]
                        val v = widths[i] * patch.edge(i, if (k % 2 == 0) -1f else 1f)
                        drawCircle(color.copy(.6f), .6f + q, at(i, v + (q - .5f) * 7))
                    }
                }
                // Reflected light follows the shoulder instead of sliding across the coat.
                drawPath(
                    body,
                    Brush.radialGradient(
                        listOf(
                            Color(0xfffff5cd).copy(.24f + height * .12f),
                            Color.Transparent,
                            shade.copy(.09f),
                        ),
                        at(17, -9f),
                        66 * scale,
                    ),
                )
                for (q in signs) {
                    band(6, 57) { i, v -> widths[i] * q * (.86f + .19f * v) }
                    drawPath(brush, shade, if (q > 0) .12f else .06f)
                }
                if (height > 0) {
                    rays.rewind()
                    for (i in 9..45) {
                        val p = at(i, -.34f * widths[i])
                        if (i == 9) rays.moveTo(p.x, p.y) else rays.lineTo(p.x, p.y)
                    }
                    drawPath(rays, Color.White, .5f * height, style = Stroke(2.2f))
                }
            }
            for (mark in marks) {
                val p = position(mark)
                glyph.textSize = (if (mark.i < 62) 7.2f else 5.6f) * scale
                glyph.color =
                    mark.tone
                        .copy((mark.opacity + if (mark.lit) .29f * height else 0f).coerceAtMost(1f))
                        .toArgb()
                drawContext.canvas.nativeCanvas.drawText(
                    mark.char,
                    p.x,
                    p.y + glyph.textSize * .33f,
                    glyph,
                )
            }
            drawPath(body, pearl, .77f, style = Stroke(.73f))
            for (q in signs) {
                val eye = at(6, q * widths[6] * .89f)
                drawCircle(pearl, 3.9f * scale, eye)
                drawCircle(ink, 2.72f * scale, eye)
                drawCircle(Color.White, 1.04f * scale, eye - Offset(.76f, .94f))
                val a = at(1, q * 7)
                val b = at(0, q * 16)
                val c = at(3, q * 21)
                rays.rewind()
                rays.moveTo(a.x, a.y)
                rays.quadraticTo(b.x, b.y, c.x, c.y)
                drawPath(rays, if (black) pearl else ink, .86f, style = Stroke(.95f))
            }
            band(19, 48) { i, v ->
                sin((i - 19) * PI_F / 29) * (2.1f + v * 2.4f + 1.48f * cos(i * .46f))
            }
            drawPath(brush, pearl, .36f)
            drawPath(brush, pearl, .75f, style = Stroke(.7f))
            if (ms > LAND && ms < 1990) {
                val entry = 1 - (1 - span(LAND, 1990f, ms)).pow(2)
                val y = spine[0].y - (if (black) 170 else 190) * entry.pow(1.6f)
                drawRect(
                    Brush.verticalGradient(
                        listOf(Color.Transparent, Color.Black.copy(.73f)),
                        y - 7,
                        y + 24,
                    ),
                    blendMode = BlendMode.DstOut,
                )
            }
        }

    fun lettering(scope: DrawScope, night: Boolean, age: Float, leaving: Boolean, key: Crest) =
        with(scope) {
            if (!black && !leaving && age < 315) return@with
            val tone = if (night) Color(0xffacdfd7) else Color(0xff12555b)
            glyph.textSize = 9f
            marks.forEachIndexed { i, mark ->
                if (i % 3 == 1) return@forEachIndexed
                val f = noise[i + 227]
                val g = noise[i + 307]
                val lane = i % 3 - 1
                val dest = position(mark)
                val opacity: Float
                val pos: Offset
                if (leaving || black) {
                    val k =
                        if (leaving) span(0f, 989f, age - 70 * f - mark.i * 2.2f)
                        else span(0f, 710f, age - mark.i * 3.7f - 60 * f)
                    val d =
                        if (leaving) (1 - (1 - k).pow(1.8f)) * (18 + 83 * g)
                        else (1 - k).pow(2) * (20 + 103 * g)
                    pos =
                        dest +
                            Offset(cos(f * 2 * PI_F) * d, sin(f * 2 * PI_F) * d * .58f) +
                            if (leaving)
                                Offset(
                                    (if (black) 1 else -1) * k * 38,
                                    -19 * k - 11 * sin(k * 4 + mark.i * .04f) * k,
                                )
                            else Offset.Zero
                    opacity =
                        if (leaving) sin(PI_F * k.pow(.74f)) * (1 - .35f * k) else sin(PI_F * k)
                } else {
                    val launch = 386 + 152 * f + mark.i * 2.35f
                    val k = span(launch, launch + 752 + 193 * g, age)
                    val slot = (i * 11 % 31) / 30f
                    val fan = sin(PI_F * k)
                    val t = smooth(0f, 1f, k)
                    val ms = min(age, launch)
                    val source = key.center(ms)
                    val size = key.scale(ms)
                    val ox = (slot - .5f) * 25 * size
                    val oy = (lane * 6.25f + 26.25f * slot * (1 - slot) * (2 * slot - 1)) * size
                    pos =
                        Offset(
                            blend(source.x + ox * (1 - t), dest.x, t) +
                                fan * (56 * sin(5.85f * k + .96f) + lane * 20),
                            blend(source.y + oy, dest.y, k) + fan * (g - .5f) * 16,
                        )
                    opacity =
                        smooth(315 + 82 * g, 580 + 130 * f, age) *
                            (1 - smooth(.78f, 1f, k)) *
                            (.27f + .57f * g)
                }
                if (opacity > 0) {
                    glyph.color =
                        (if (i % 7 == 2) Color(0xfffff6dc) else tone).copy(opacity).toArgb()
                    drawContext.canvas.nativeCanvas.drawText(mark.char, pos.x, pos.y + 3, glyph)
                }
            }
        }
}

internal fun deep(ms: Float) = smooth(LAND + 90, 1990f, ms) * (1 - smooth(2090f, 2850f, ms))
