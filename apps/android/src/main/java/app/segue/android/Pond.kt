package app.segue.android

import android.animation.ValueAnimator
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import kotlin.math.*
import kotlin.random.Random
import kotlinx.coroutines.delay

private val Jade = Color(0xff226d71)
private val Moon = Color(0xff92e0d6)
private val Red = Color(0xffed461c)
private const val PI_F = 3.1415927f

@Composable
internal fun pondMotionEnabled(): Boolean {
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    return lifecycle == Lifecycle.State.RESUMED && ValueAnimator.areAnimatorsEnabled()
}

// No pointer handler on the overlay: the button remains the only connection control.
@Composable
internal fun ConnectWave(press: PressInteraction.Press?, night: Boolean, modifier: Modifier) {
    if (press == null) return
    var origin by remember { mutableStateOf(Offset.Zero) }
    val wave = remember { Animatable(1f) }
    LaunchedEffect(press) {
        wave.snapTo(0f)
        wave.animateTo(1f, tween(1280, easing = LinearEasing))
    }
    Canvas(modifier.onGloballyPositioned { origin = it.positionInRoot() }) {
        repeat(3) { i ->
            val t = (wave.value - i * .105f) / .79f
            if (t in 0f..1f) {
                val radius = size.height * .86f * (1 - (1 - t).pow(1.5f))
                drawCircle(
                    (if (night) Moon else Jade).copy(.44f * (1 - t)),
                    radius,
                    press.pressPosition - origin,
                    style = Stroke((1.8f - t).dp.toPx()),
                )
            }
        }
    }
}

@Composable
internal fun Pond(phase: Phase, night: Boolean, motion: Boolean, modifier: Modifier) {
    val show =
        phase == Phase.Starting ||
            phase == Phase.Up ||
            phase == Phase.Recovering ||
            phase == Phase.Waiting
    val red = remember { Animatable(if (show) 1f else 0f) }
    val ink = remember { Animatable(if (phase == Phase.Up) 1f else 0f) }
    val depth =
        when {
            phase == Phase.Waiting -> .48f
            show -> 0f
            else -> 1f
        }
    val dive = remember { Animatable(depth) }
    val bubble = remember { Animatable(1f) }
    val ripple = remember { Animatable(1f) }
    val swim = remember { Animatable(1f) }
    var side by remember { mutableFloatStateOf(1f) }
    var point by remember { mutableStateOf(Offset.Zero) }
    var taps by remember(motion, show) { mutableIntStateOf(0) }
    var strokes by remember(motion) { mutableIntStateOf(0) }
    LaunchedEffect(show, motion) {
        if (!motion) red.snapTo(if (show) 1f else 0f)
        else if (show && red.value < 1f) red.animateTo(1f, tween(2520, easing = LinearEasing))
    }
    // A network handoff changes depth without restarting the entry stroke.
    LaunchedEffect(depth, motion) {
        if (!motion || red.value == 0f || dive.value == depth) dive.snapTo(depth)
        else dive.animateTo(depth, tween(1080))
        if (!show) {
            red.snapTo(0f)
            strokes = 0
        }
    }
    LaunchedEffect(phase, motion) {
        bubble.snapTo(1f)
        val target = if (phase == Phase.Up) 1f else 0f
        if (!motion || ink.value == target) ink.snapTo(target)
        else ink.animateTo(target, tween(if (target == 1f) 1960 else 820, easing = LinearEasing))
        if (motion && phase == Phase.Off) {
            // A pair of breaths, then no frame requests until the next touch or state change.
            repeat(2) {
                delay(if (it == 0) 380 else 6700)
                bubble.snapTo(0f)
                bubble.animateTo(1f, tween(2100, easing = LinearEasing))
            }
        }
    }
    LaunchedEffect(taps, motion) {
        if (motion && taps > 0) {
            ripple.snapTo(0f)
            ripple.animateTo(1f, tween(2100, easing = LinearEasing))
        } else ripple.snapTo(1f)
    }
    LaunchedEffect(strokes, motion) {
        if (motion && strokes > 0) {
            swim.snapTo(0f)
            swim.animateTo(1f, tween(1680, easing = LinearEasing))
        } else swim.snapTo(1f)
    }
    val hue = if (night) Moon else Jade
    val fish = remember { Koi() }
    val companion = remember { Koi() }
    Box(modifier.fillMaxWidth().clipToBounds()) {
        Canvas(Modifier.matchParentSize().graphicsLayer()) { surface(night, hue) }
        Canvas(
            Modifier.matchParentSize().graphicsLayer {
                alpha = (red.value * 3).coerceAtMost(1f) * (1 - dive.value)
            }
        ) {
            if (red.value == 0f || size.minDimension <= 0) return@Canvas
            val unit = min(size.width / 380f, size.height / 252f)
            translate(center.x, center.y) {
                scale(unit, unit, Offset.Zero) {
                    val pair = ink.value
                    val jump = if (strokes > 0 && strokes % 3 == 0) swim.value else 1f
                    fish.draw(
                        this,
                        red.value,
                        pair,
                        swim.value,
                        side,
                        jump,
                        dive.value,
                        false,
                        night,
                    )
                    if (phase == Phase.Up && pair > 0) {
                        rotate(180f, Offset.Zero) {
                            companion.draw(this, pair, 1f, swim.value, -side, 1f, 0f, true, night)
                        }
                    }
                    if (jump < 1f) splash(hue, jump)
                }
            }
        }
        Canvas(
            Modifier.matchParentSize().graphicsLayer().pointerInput(motion, phase) {
                if (motion)
                    detectTapGestures {
                        point = it
                        taps++
                        if (!show || red.value == 0f || swim.value < 1f) return@detectTapGestures
                        val unit = min(size.width / 380f, size.height / 252f)
                        val p = (it - Offset(size.width * .5f, size.height * .5f)) / unit
                        if (
                            fish.hit(p) ||
                                (phase == Phase.Up && ink.value > 0f && companion.hit(-p))
                        ) {
                            side = if (p.x > 0) -1f else 1f
                            strokes++
                        }
                    }
            }
        ) {
            if (size.minDimension <= 0) return@Canvas
            val unit = min(size.width / 380f, size.height / 252f)
            val tap = (point - center) / unit
            translate(center.x, center.y) {
                scale(unit, unit, Offset.Zero) {
                    val air = if (show) 1 - red.value else max(1 - red.value, dive.value)
                    val touch = ripple.value
                    if (air > 0f) bubbles(hue, bubble.value, air)
                    if (touch < 1f) rings(tap, hue, touch, 144f)
                }
            }
        }
    }
}

// Static display list. Draw the currents as broken contours, leaving the middle open for the koi.
private fun DrawScope.surface(night: Boolean, hue: Color) {
    if (size.minDimension <= 0) return
    val rng = Random(225)
    val deep = if (night) Color(0xff176064) else Color(0xff81c3bb)
    val light = if (night) Moon else Color.White
    drawRect(
        Brush.verticalGradient(
            0f to deep.copy(0f),
            .25f to deep.copy(.33f),
            .56f to deep.copy(.62f),
            .78f to deep.copy(.32f),
            1f to deep.copy(0f),
        )
    )
    scale(size.width / 380, size.height / 360, Offset.Zero) {
        repeat(32) { line ->
            val y = line * 8.8f + 47
            val band = sin(PI_F * line / 32)
            val path = Path()
            for (i in 0..130) {
                val x = i * 3f
                val delta =
                    (26 * sin(x * .014f + line * .087f) + 9 * sin(x * .029f - line * .106f) -
                        .19f * (x - 190)) * band
                val p = Offset(x, y + delta)
                if (i == 0) path.moveTo(p.x, p.y) else path.lineTo(p.x, p.y)
                val shine =
                    (.5f + .5f * cos(.039f * x + line * .51f)) * band * (.2f + abs(x - 190) / 240)
                if (rng.nextFloat() < .37f * shine) {
                    val tint =
                        when (rng.nextInt(30)) {
                            0 -> Red
                            in 1..12 -> hue
                            else -> light
                        }
                    val q = p + Offset(0f, rng.nextFloat() * 6)
                    drawLine(
                        tint.copy(.72f * shine),
                        q,
                        q + Offset(1 + rng.nextFloat() * 3, -.55f),
                        .9f,
                        StrokeCap.Round,
                    )
                }
            }
            drawPath(
                path,
                (if (line % 4 == 0) light else hue).copy(
                    (if (line % 4 == 0) .22f else .08f) * band
                ),
                style = Stroke(.62f),
            )
        }
        repeat(550) {
            val p = Offset(rng.nextFloat() * 380, rng.nextFloat() * 360)
            val a = sin(PI_F * p.y / 360).pow(2) * rng.nextFloat() * .7f
            drawCircle(
                if (it % 3 == 0) hue.copy(.36f * a) else light.copy(.84f * a),
                .26f + rng.nextFloat() * .78f,
                p,
            )
        }
        for (i in 0..4) {
            val r = 28f + 23 * i + i * i * 4f
            val p = Offset(191f, 183f)
            val strength = .57f - i * .105f
            val path = Path()
            for (k in 0..240) {
                val a = k * PI_F / 120
                val f = r * (1 + .025f * sin(5 * a + i * .65f) + .013f * cos(9 * a - i * .48f))
                val q = p + Offset(cos(a) * f, sin(a) * f * .54f)
                if (k == 0 || sin(6 * a + i * 2) < -.8f) path.moveTo(q.x, q.y)
                else path.lineTo(q.x, q.y)
                if (rng.nextFloat() < .22f)
                    drawCircle(hue.copy(.63f * strength), .72f, q + Offset(0f, 3f))
            }
            drawPath(path, hue.copy(.52f * strength), style = Stroke(1.12f))
            translate(0f, -2f) { drawPath(path, light.copy(.86f * strength), style = Stroke(1.5f)) }
        }
    }
}

private fun DrawScope.rings(p: Offset, hue: Color, age: Float, reach: Float) {
    for (n in 0..2) {
        val t = (age - n * .12f) / .76f
        if (t !in 0f..1f) continue
        val r = (1 - (1 - t).pow(2)) * reach + 2f
        val v = Offset(r, r * .59f)
        drawOval(
            hue.copy(.78f * (1 - t)),
            p - v,
            Size(2 * v.x, 2 * v.y),
            style = Stroke(1.4f - t * .8f),
        )
        drawOval(
            Color.White.copy(.66f * (1 - t)),
            p - v - Offset(0f, 2f),
            Size(2 * v.x, 2 * v.y),
            style = Stroke(1f),
        )
    }
}

private fun DrawScope.bubbles(hue: Color, age: Float, alpha: Float) {
    fun bead(x: Float, y: Float, r: Float, opacity: Float = alpha) {
        val p = Offset(x, y)
        drawCircle(Color.White.copy(.13f * opacity), r, p)
        drawCircle(hue.copy(.53f * opacity), r, p, style = Stroke(.78f))
        drawArc(
            Color.White.copy(.64f * opacity),
            196f,
            62f,
            false,
            p - Offset(r * .78f, r * .78f),
            Size(1.56f * r, 1.56f * r),
            style = Stroke(max(.8f, r * .15f), cap = StrokeCap.Round),
        )
    }
    bead(-31f, 14f, 4f)
    bead(30f, -22f, 5.8f)
    bead(38f, -33f, 2.3f)
    bead(-96f, 52f, 2.4f)
    if (age < 1f) {
        for (i in 0..2) {
            val t = (age - i * .17f) / .66f
            if (t !in 0f..1f) continue
            val rise = sin(PI_F * t).coerceAtLeast(0f)
            bead(
                -9f + 14 * i - 7 * rise,
                16f - (57 - i * 12) * t,
                (8 - i * 2) * rise + .2f,
                alpha * rise,
            )
        }
        rings(Offset(-9f, 10f), hue, age, 72f)
    }
}

private fun DrawScope.splash(hue: Color, t: Float) {
    val p = Offset(28f, 5f)
    rings(p, hue, (t - .43f) * 1.8f, 124f)
    val k = (t - .4f) * 2.8f
    if (k !in 0f..1f) return
    repeat(22) { n ->
        val a = n * 2.4f
        val distance = 44f + (n * 13) % 60
        val q =
            p +
                Offset(
                    cos(a) * distance * k,
                    sin(a) * distance * k * .6f - 4 * k * (1 - k) * (15 + n * 2),
                )
        drawCircle((if (n % 3 == 0) Color.White else hue).copy(1 - k), 2.5f - k * 2, q)
    }
}
