package app.segue.android

import android.animation.ValueAnimator
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.isSpecified
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.input.pointer.pointerInput
import kotlin.math.*
import kotlin.random.Random

private val Jade = Color(0xff488189)
private val Vermilion = Color(0xffed502b)

// Only water receives touches. No gesture here can change the VPN lifecycle.
@Composable
internal fun Pond(phase: Phase, night: Boolean, reduce: Boolean = !ValueAnimator.areAnimatorsEnabled()) {
    val count = when (phase) {
        Phase.Off, Phase.Stopping, Phase.Held -> 0
        Phase.Starting, Phase.Recovering -> 1
        Phase.Up -> 2
    }
    val red = remember { Animatable(if (count > 0) 1f else 0f) }
    val ink = remember { Animatable(if (count > 1) 1f else 0f) }
    val ripple = remember { Animatable(1f) }
    var touch by remember { mutableStateOf(Offset.Unspecified) }
    var taps by remember { mutableIntStateOf(0) }
    LaunchedEffect(count, reduce) { red.animateTo(if (count > 0) 1f else 0f, tween(if (reduce) 0 else 980)) }
    LaunchedEffect(count, reduce) { ink.animateTo(if (count > 1) 1f else 0f, tween(if (reduce) 0 else 1200)) }
    LaunchedEffect(taps, reduce) {
        if (!reduce) { ripple.snapTo(0f); ripple.animateTo(1f, tween(1750)) }
    }
    val hue = if (night) Color(0xff88beb8) else Jade
    val dots = remember {
        val random = Random(21)
        List(740) { Offset(random.nextFloat() * 420, random.nextFloat() * 236) }
    }
    Canvas(Modifier.fillMaxWidth().aspectRatio(1.78f).clipToBounds().pointerInput(reduce) {
        if (!reduce) detectTapGestures { touch = it; taps++ }
    }) {
        val unit = size.width / 420
        val t = if (reduce) 1f else ripple.value
        val a = if (reduce) min(count, 1).toFloat() else red.value
        val b = if (reduce) max(count - 1, 0).toFloat() else ink.value
        val point = if (touch.isSpecified) touch / unit else Offset(190f, 115f)
        val flick = sin(t * PI.toFloat())
        drawRect(Brush.verticalGradient(listOf(Color.Transparent, hue.copy(.10f), hue.copy(.15f), hue.copy(.07f), Color.Transparent)))
        scale(unit, unit, Offset.Zero) {
            dots.forEachIndexed { i, p ->
                val strength = sin(p.y / 236 * PI.toFloat()).coerceIn(0f, 1f)
                drawCircle(hue.copy(strength * (.1f + (i % 5) * .047f)), if (i%7 == 0) 1f else .48f, p)
            }
            for (line in 0..31) {
                val y = 32f + 5.2f * line
                val wave = Path().apply {
                    moveTo(-10f, y)
                    cubicTo(108f, y - 70 + line * 3, 178f, y + 110 - line * 5, 301f, y - 22 + line)
                    quadraticTo(371f, y - 52 + line * 2, 430f, y - 10)
                }
                drawPath(wave, hue.copy(.13f * sin(line / 31f * PI.toFloat()).coerceAtLeast(0f)), style = Stroke(.6f))
            }
            fun rings(p: Offset, radius: Float, alpha: Float) {
                repeat(4) { i ->
                    val r = radius * (1 + i * .48f)
                    drawOval(hue.copy(alpha * (1 - i * .24f)), p - Offset(r, r * .52f),
                        androidx.compose.ui.geometry.Size(2*r, 1.04f*r), style = Stroke(.9f))
                }
            }
            rings(Offset(113f, 103f), 31f + 6*flick, .46f)
            rings(Offset(313f, 153f), 24f, .4f)
            if (t < 1f) rings(point, 4f + t * 56, (1-t)*.62f)
            listOf(Offset(114f,91f), Offset(134f,74f), Offset(100f,109f), Offset(307f,147f), Offset(327f,131f), Offset(253f,60f)).forEachIndexed { i, p ->
                val r = listOf(11f, 5f, 3.4f, 7.5f, 3.6f, 2.8f)[i]
                val q = p - Offset(0f, (i%3+1)*flick*3)
                drawCircle(hue.copy(.12f), r, q)
                drawCircle(hue.copy(.62f), r, q, style = Stroke(.94f))
                drawCircle(Color.White.copy(.85f), r*.28f, q - Offset(r*.38f, r*.4f))
            }
            val dark = if (night) Color(0xffbddedb) else Color(0xff1b3741)
            if (a > 0f) koi(Offset(179f + 20*flick - 92*(1-a), 107f - 15*b + 28*(1-a)), -21f,
                Vermilion, dark, a, flick + sin(a*PI.toFloat()))
            if (b > 0f) koi(Offset(243f - 23*flick + 90*(1-b), 155f), 163f, dark, Vermilion, b, -flick)
        }
    }
}

// A tapered spine, two fins and a forked tail made of the desktop pond's stippled marks.
private fun DrawScope.koi(head: Offset, angle: Float, color: Color, accent: Color, depth: Float, turn: Float) {
    translate(head.x, head.y) {
        rotate(angle, Offset.Zero) {
            val s = .65f + depth * .55f
            scale(s, s, Offset.Zero) {
                for (i in 0..58) {
                    val u = i / 58f
                    val x = -2f * i
                    val arc = 16f * sin(u * 5f) + turn * u * sin(9*u) * 18f
                    val radius = if (i < 38) (2f + 15f * (1-u*1.5f) * min(1f, sqrt(i / 7f))) else 3f+(i-38)*.87f
                    for (j in -10..10) {
                        val v = abs(j)*2f
                        val fin = i in 10..20 && v > 8 && v < 10 + 10*sin((i-10)*.31f) && v > i-5
                        if (!fin && (v > radius || v < (i-46)*1.22f)) continue
                        val k = (i*37 + j*17 + i*j*13).mod(19)
                        val stripe = (i+j*.4f).toInt().mod(16)
                        val c = when {
                            fin || i >= 38 -> color.copy(.64f)
                            stripe in 4..10 || i <= 3 -> color
                            stripe in 11..13 && j > -2 -> accent
                            else -> color.copy(.35f)
                        }
                        val p = Offset(x, arc + 2*j)
                        drawCircle(c.copy(alpha = depth*c.alpha), .56f + k*.036f, p)
                    }
                }
                for (side in listOf(-1,1)) drawCircle(accent.copy(depth), 1.65f, Offset(-10f, 6.7f + side*7))
            }
        }
    }
}
