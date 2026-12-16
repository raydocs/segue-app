package app.segue.android

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.withInfiniteAnimationFrameMillis
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.zIndex
import kotlin.math.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal class Crest(private val pool: Pool, private val start: Offset, private val radius: Float) {
    fun center(ms: Float): Offset {
        val u = span(0f, 619f, ms)
        val t = smooth(0f, 1f, u)
        val distance = if (pool.large) 77f else (radius + 89) / pool.unit
        return start + Offset(15 * sin(PI_F * u) - 18 * t, -distance * (.32f * u + .68f * t))
    }

    fun scale(ms: Float): Float {
        val t = smooth(0f, 619f, ms)
        return (1 - t) * (if (pool.large) 1f else 1 / pool.unit) + 2.31f * t
    }

    fun draw(scope: DrawScope, ms: Float, night: Boolean) =
        with(scope) {
            if (ms >= 660) return@with
            val p = center(ms)
            val s = scale(ms)
            val color =
                lerp(
                    if (night) Color(0xffa2e4d5) else Color(0xff164f50),
                    if (night) Color(0xffdefaea) else Color(0xff328786),
                    smooth(220f, 470f, ms),
                )
            val path = Path()
            for (i in -1..1) {
                val y = i * 6.25f
                path.moveTo(-12.5f, y)
                path.cubicTo(-3.75f, y - 8.75f, 3.75f, y + 8.75f, 12.5f, y)
            }
            translate(p.x, p.y) {
                scale(s, s, Offset.Zero) {
                    drawPath(
                        path,
                        color,
                        1 - smooth(361f, 654f, ms),
                        style = Stroke(1.9f - .6f * smooth(170f, 590f, ms), cap = StrokeCap.Round),
                    )
                }
            }
        }
}

private class Swimmer(black: Boolean) {
    val fish = Koi(black)
    val arrival = Animatable(2400f)
    val departure = Animatable(1290f)
    val reaction = Animatable(REST)
    val lean = Animatable(1100f)
    var shift = Offset.Zero
    var away = Offset.Zero
    var touched by mutableIntStateOf(0)
    var missed by mutableIntStateOf(0)
    var visible by mutableStateOf(false)
    var lastAlpha = 0f
    var from = 0f

    fun alpha() =
        if (!visible) from * (1 - smooth(0f, 495f, departure.value))
        else if (fish.black) smooth(185f, 1120f, arrival.value)
        else smooth(685f, 1570f, arrival.value)

    fun shove(p: Offset) {
        if (lean.value < 1100 || reaction.value < REST || lastAlpha < .36f) return
        val delta = fish.middle - p
        away = delta / max(1f, delta.getDistance())
        missed++
    }
}

private class Ripple(val p: Offset, val hit: Boolean) {
    val age = Animatable(0f)
}

// Only a visible pending connection needs a continuous clock. Idle and confirmed poses settle.
internal class PondStage(initialNight: Boolean) {
    var night by mutableStateOf(initialNight)
        private set

    private val pulse = Animatable(790f)
    private val fish = listOf(Swimmer(false), Swimmer(true))

    private companion object {
        // Activity recreation must not replay the long first connection of this process.
        var introduced = false
    }

    val cancelAlpha
        get() = smooth(180f, 340f, fish.first().arrival.value)

    private val waves = mutableStateListOf<Ripple>()
    var button by mutableStateOf(Offset.Zero)
    var radius by mutableFloatStateOf(54f)
    var presses by mutableIntStateOf(0)
    private var top by mutableIntStateOf(0)

    fun tap(pool: Pool, phase: Phase, dp: Offset): Boolean {
        val bottom = if (button == Offset.Zero) pool.h * .58f else button.y - radius - 8
        if (dp.y < 78 || dp.y > bottom) return false
        val p = pool.local(dp)
        val active = phase == Phase.Starting || phase == Phase.Recovering || phase == Phase.Up
        fun within(s: Swimmer, pad: Float) =
            active && s.visible && s.lastAlpha > .36f && s.fish.hit(p - s.shift, pad)
        val hit = fish[top].takeIf { within(it, 0f) } ?: fish[1 - top].takeIf { within(it, 0f) }
        val leap = phase == Phase.Up && hit != null && hit.reaction.value >= 3050
        if (hit != null) {
            if (leap) {
                hit.fish.touch(p - hit.shift)
                top = fish.indexOf(hit)
                hit.touched++
            } else if (phase != Phase.Up) hit.shove(p - hit.shift)
        } else fish.filter { within(it, 22f) }.forEach { it.shove(p) }
        if (waves.size >= 4) waves.removeAt(0)
        waves.add(Ripple(dp, hit != null))
        return leap
    }

    @Composable
    fun Draw(
        pool: Pool,
        phase: Phase,
        requestedNight: Boolean,
        motion: Boolean,
        modifier: Modifier,
    ) {
        val density = LocalDensity.current.density
        val image by
            produceState<ImageBitmap?>(null, pool, requestedNight, density) {
                if (pool.w <= 0 || pool.h <= 0) return@produceState
                // Swap the controls and the water together so light text never sits on a light
                // pool.
                value =
                    withContext(Dispatchers.Default) {
                        Waterbed(pool, requestedNight).render(density).asImageBitmap()
                    }
                night = requestedNight
            }
        val crest =
            remember(button, radius, pool) {
                Crest(pool, pool.local(button - Offset(0f, 14f)), radius)
            }
        val show =
            phase == Phase.Starting ||
                phase == Phase.Up ||
                phase == Phase.Recovering ||
                phase == Phase.Waiting
        val cold = remember { Animatable(4080f) }
        val depth = remember { Animatable(0f) }
        val pending = phase == Phase.Starting || phase == Phase.Recovering
        var swim by remember { mutableFloatStateOf(0f) }
        LaunchedEffect(pending, motion) {
            if (!motion) swim = 0f
            if (!pending || !motion) return@LaunchedEffect
            var last = 0L
            while (true) withInfiniteAnimationFrameMillis { now ->
                if (now - last >= 48) {
                    if (last != 0L) swim += (now - last).coerceAtMost(100) * .0014f
                    last = now
                }
            }
        }
        val wake = remember { Animatable(1f) }
        var resting by remember { mutableStateOf(false) }
        LaunchedEffect(phase, motion) {
            val returning = resting && motion && phase == Phase.Up
            resting = !motion && phase == Phase.Up
            if (returning) {
                wake.snapTo(0f)
                wake.animateTo(1f, tween(1040, easing = LinearEasing))
            } else wake.snapTo(1f)
        }
        val hue = if (night) Color(0xffa2e4d5) else Color(0xff155c62)
        val text = remember {
            android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
                textSize = 9f
                typeface = android.graphics.Typeface.MONOSPACE
            }
        }
        var played by remember(phase) { mutableStateOf(false) }
        val ready = image != null
        LaunchedEffect(motion, phase, ready) {
            waves.clear()
            if (phase == Phase.Off && ready && motion && !played) {
                played = true
                cold.snapTo(0f)
                cold.animateTo(4080f, tween(4080, easing = LinearEasing))
            } else cold.snapTo(4080f)
        }
        LaunchedEffect(presses, motion) {
            if (!motion) presses = 0
            if (presses > 0 && motion && !pool.large) {
                pulse.snapTo(0f)
                pulse.animateTo(790f, tween(790, easing = LinearEasing))
            } else pulse.snapTo(790f)
        }
        LaunchedEffect(phase, motion) {
            val target = if (phase == Phase.Waiting) 1f else 0f
            if (!motion || !show || depth.value == target) depth.snapTo(target)
            else depth.animateTo(target, tween(650))
        }
        for (w in waves) key(w) {
            LaunchedEffect(w) {
                w.age.animateTo(1f, tween(if (w.hit) 1190 else 1710, easing = LinearEasing))
                waves.remove(w)
            }
        }
        Box(modifier) {
            val layer = Modifier.matchParentSize().graphicsLayer()
            Canvas(layer) {
                image?.let {
                    drawImage(it, dstSize = IntSize(size.width.toInt(), size.height.toInt()))
                }
            }
            Canvas(layer) {
                world(pool) {
                    val age = cold.value
                    if (age < 4080) {
                        bubble(139f, 251f, 11f, (age - 120) / 1790, hue)
                        bubble(158f, 268f, 5.6f, (age - 480) / 1420, hue)
                        bubble(278f, 306f, 8.4f, (age - 2160) / 1840, hue)
                    }
                    for (s in fish) {
                        val ms = s.reaction.value
                        val arrival = s.arrival.value
                        if (s.visible && arrival < 1750) {
                            val p = if (s.fish.black) Offset(139f, 251f) else Offset(278f, 306f)
                            val begin = if (s.fish.black) 0f else 380f
                            wave(p, hue, (arrival - begin) / (1750 - begin), 103f, .65f, .44f)
                        }
                        if (ms in TAKEOFF..REST)
                            wave(s.fish.spring, hue, (ms - TAKEOFF) / 1430, 91f, .9f, .43f)
                    }
                }
            }
            fish.forEachIndexed { i, s ->
                val other = fish[1 - i]
                val dest = if (s.fish.black) phase == Phase.Up else show
                val reactive = motion && dest && (pending || phase == Phase.Up)
                LaunchedEffect(dest, phase == Phase.Up, motion) {
                    val entering = dest && !s.visible
                    s.from = s.lastAlpha
                    s.visible = dest
                    if (!motion || s.fish.black && !dest) {
                        s.arrival.snapTo(2400f)
                        s.departure.snapTo(1290f)
                    } else if (dest && !entering) {
                        if (s.arrival.value < 2350) s.arrival.animateTo(2350f, tween(450))
                    } else if (dest) {
                        s.departure.snapTo(1290f)
                        if (!s.fish.black && phase != Phase.Starting) s.arrival.snapTo(2400f)
                        else {
                            s.arrival.snapTo(0f)
                            val duration = if (s.fish.black || introduced) 740 else 2350
                            if (!s.fish.black) introduced = true
                            s.arrival.animateTo(
                                if (s.fish.black) 1750f else 2350f,
                                tween(duration, easing = LinearEasing),
                            )
                        }
                    } else {
                        s.arrival.snapTo(2400f)
                        if (s.from > .002f) {
                            s.departure.snapTo(0f)
                            s.departure.animateTo(1290f, tween(1290, easing = LinearEasing))
                        }
                    }
                }
                LaunchedEffect(reactive, phase == Phase.Up, s.touched) {
                    if (!reactive || phase != Phase.Up) {
                        s.touched = 0
                        s.reaction.snapTo(REST)
                    } else if (s.touched > 0) {
                        s.reaction.snapTo(0f)
                        var landed = false
                        s.reaction.animateTo(REST, tween(REST.toInt(), easing = LinearEasing)) {
                            if (!landed && value >= LAND + 140) {
                                landed = true
                                other.shove(s.fish.landing)
                            }
                        }
                    }
                }
                LaunchedEffect(reactive, s.missed) {
                    if (!reactive) {
                        s.missed = 0
                        s.lean.snapTo(1100f)
                    } else if (s.missed > 0) {
                        s.lean.snapTo(0f)
                        s.lean.animateTo(1100f, tween(1100, easing = LinearEasing))
                    }
                }
                // Translate the neighbour's display list without repainting its scales.
                Canvas(
                    Modifier.matchParentSize().zIndex(if (top == i) 2f else 1f).graphicsLayer {
                        val age = s.lean.value
                        val ms = other.reaction.value
                        val lean = 10 * smooth(0f, 300f, age) * (1 - smooth(400f, 1100f, age))
                        val sway =
                            smooth(TAKEOFF, 915f, ms) *
                                (1 - smooth(1540f, 2520f, ms)) *
                                smooth(0f, 390f, s.reaction.value)
                        s.shift =
                            s.away * lean +
                                (if (i == 1) Offset(-31f, 28f) else Offset(21f, -8f)) * sway
                        translationX = s.shift.x * pool.unit * density
                        translationY = s.shift.y * pool.unit * density
                    }
                ) {
                    val leaving = !dest && s.departure.value < 1290
                    if (!dest && !leaving) {
                        s.lastAlpha = 0f
                        return@Canvas
                    }
                    val ms = s.reaction.value
                    val arrival = s.arrival.value
                    val entry =
                        if (i == 0) span(520f, 2350f, arrival) else span(110f, 1750f, arrival)
                    val under = phase != Phase.Up
                    val rise = if (under) 0f else smooth(0f, 980f, fish.last().arrival.value)
                    val submerged = deep(ms)
                    val opacity = s.alpha() * (1 - .86f * depth.value) * (1 - submerged)
                    s.lastAlpha = opacity
                    world(pool) {
                        if (!leaving)
                            s.fish.pose(entry, depth.value, ms, swim, 1 - rise, wake.value)
                        // Carry the colour under the surface between the splash and the return.
                        if (submerged > 0 && !under) {
                            val t = smooth(LAND + 100, 2600f, ms)
                            val p = s.fish.landing * (1 - t) + s.fish.spring * t
                            val tint = if (s.fish.black) Color(0xff092632) else Color(0xffe54e23)
                            rotate(if (s.fish.black) 27f else -32f, p) {
                                scale(.45f, 1f, p) {
                                    drawCircle(
                                        Brush.radialGradient(
                                            listOf(tint.copy(.41f * submerged), tint.copy(0f)),
                                            p,
                                            103f,
                                        ),
                                        103f,
                                        p,
                                    )
                                }
                            }
                        }
                        if (opacity > .002f) {
                            if (!under && rise < 1f && i == 0 && opacity == 1f)
                                s.fish.draw(this, night, ms, true)
                            val alpha = if (under || i == 1) opacity else opacity * rise
                            val canvas = drawContext.canvas.nativeCanvas
                            val isolate = alpha < 1 || ms in LAND..1990f
                            if (isolate)
                                canvas.saveLayerAlpha(
                                    -20f,
                                    -20f,
                                    410f,
                                    554f,
                                    (alpha * 255).roundToInt(),
                                )
                            s.fish.draw(this, night, ms, under)
                            if (isolate) canvas.restore()
                        }
                        if (leaving || arrival < (if (i == 0) 1830 else 1150))
                            s.fish.lettering(
                                this,
                                night,
                                if (leaving) s.departure.value else arrival,
                                leaving,
                                crest,
                            )
                    }
                }
            }
            Canvas(layer.zIndex(3f)) {
                world(pool) {
                    for (s in fish) {
                        val ms = s.reaction.value
                        if (ms in TAKEOFF..REST)
                            splash(s.fish.spring, hue, (ms - TAKEOFF) / 995, .79f, false)
                        if (ms in LAND..REST)
                            splash(s.fish.landing, hue, (ms - LAND) / 1500, 1.17f, true)
                    }
                }
                scale(density, density, Offset.Zero) {
                    for (w in waves) {
                        val t = w.age.value
                        val spread = if (w.hit) 68f else min(126f, pool.w * .34f)
                        wave(w.p, hue, t, spread, if (w.hit) .56f else .83f, .53f)
                        if (t < .26f) {
                            val light = 1 - t / .26f
                            drawCircle(Color.White.copy(.72f * light), 2f + 5f * light, w.p)
                            if (!w.hit) splash(w.p, hue, t * 3, .35f, false)
                        }
                        if (!w.hit)
                            repeat(44) { i ->
                                val a = i * 2.4f
                                val r = spread * (1 - (1 - t).pow(2)) * (.9f + .2f * noise[i + 82])
                                val j = i % 6
                                text.color =
                                    hue.copy(
                                            (noise[i + 6] * sin(PI_F * sqrt(t)) * .85f)
                                                .coerceAtLeast(0f)
                                        )
                                        .toArgb()
                                drawContext.canvas.nativeCanvas.drawText(
                                    "~.¸:-°",
                                    j,
                                    j + 1,
                                    w.p.x + cos(a) * r,
                                    w.p.y + sin(a) * r * .54f - cos(a) * r * .07f,
                                    text,
                                )
                            }
                    }
                }
            }
        }
    }

    @Composable
    fun Lift(pool: Pool, phase: Phase, modifier: Modifier) {
        val crest =
            remember(button, radius, pool) {
                Crest(pool, pool.local(button - Offset(0f, 14f)), radius)
            }
        Canvas(modifier.graphicsLayer()) {
            if (pulse.value < 790)
                scale(density, density, Offset.Zero) {
                    wave(
                        button,
                        if (night) Color(0xffa2e4d5) else Color(0xff155c62),
                        pulse.value / 790,
                        radius * 1.62f,
                        .52f,
                        1f,
                    )
                }
            if (phase == Phase.Starting)
                world(pool) { crest.draw(this, fish.first().arrival.value, night) }
        }
    }
}

private inline fun DrawScope.world(pool: Pool, block: DrawScope.() -> Unit) {
    translate(pool.origin.x * density, pool.origin.y * density) {
        scale(pool.unit * density, pool.unit * density, Offset.Zero, block)
    }
}

private fun DrawScope.wave(
    p: Offset,
    hue: Color,
    t: Float,
    radius: Float,
    opacity: Float,
    ratio: Float,
) {
    if (t <= 0 || t >= 1) return
    rotate(-4.6f, p) {
        for (i in 0..2) {
            val u = (t - i * .13f) / .74f
            if (u <= 0 || u >= 1) continue
            val r = 2 + radius * (1 - (1 - u).pow(2))
            val v = Offset(r, r * ratio)
            val size = Size(r * 2, v.y * 2)
            val a = (1 - u) * opacity
            drawOval(hue.copy(.64f * a), p - v, size, style = Stroke(1.7f - u))
            drawOval(
                Color.White.copy(.48f * a),
                p - v - Offset(0f, 2f),
                size,
                style = Stroke(1.25f),
            )
            // Broken crests catch light on the near and far banks at different angles.
            for (j in 0..5) {
                val angle = 22f + 58 * j + 17 * noise[i * 6 + j] + u * 12
                drawArc(
                    Color.White.copy(.8f * a),
                    angle,
                    15 + 31 * noise[70 + j],
                    false,
                    p - v - Offset(0f, if (j < 3) 3f else 1f),
                    size,
                    style =
                        Stroke((if (j < 3) 2.3f else 1.2f) * (1 - .7f * u), cap = StrokeCap.Round),
                )
            }
        }
    }
}

private fun DrawScope.bubble(x: Float, y: Float, r: Float, t: Float, hue: Color) {
    if (t <= 0 || t >= 1) return
    if (t >= .52f) {
        val burst = (t - .52f) / .48f
        wave(Offset(x, y), hue, burst, 7 * r, .92f, .47f)
        if (burst < .42f) splash(Offset(x, y), hue, burst * 2, r * .026f, false)
        return
    }
    val age = t / .52f
    val p = Offset(x + 5 * sin(age * 6) * (1 - age), y + 36 * (1 - age))
    val radius = r * smooth(0f, .46f, age) * (1 - .15f * smooth(.83f, 1f, age))
    if (radius < .04f) return
    val shadow = p + Offset(radius * .24f, radius * .81f)
    scale(1f, .35f, shadow) { drawCircle(hue.copy(.28f), radius, shadow) }
    drawCircle(
        Brush.radialGradient(
            listOf(Color(0x1ce1fffe), Color(0x55338185), Color(0xd8ffffff)),
            p,
            radius,
        ),
        radius,
        p,
    )
    drawCircle(hue.copy(.8f), radius, p, style = Stroke(.89f))
    val v = radius * .73f
    drawArc(
        Color.White,
        197f,
        62f,
        false,
        p - Offset(v, v),
        Size(2 * v, 2 * v),
        style = Stroke(radius * .18f),
    )
    drawCircle(Color.White, radius * .12f, p + Offset(.46f, .46f) * radius)
}

private fun DrawScope.splash(p: Offset, hue: Color, t: Float, power: Float, rings: Boolean) {
    if (t <= 0 || t >= 1) return
    if (rings) wave(p, hue, t, 117 * power, .94f, .47f)
    val u = t * 2.6f
    if (u < 1) {
        val path = Path()
        val lift = sin(PI_F * u) * power
        repeat(26) { i ->
            val a = (i + noise[90 + i]) * 2 * PI_F / 26
            val dx = cos(a)
            val dy = sin(a) * .42f
            val h = lift * (4 + noise[50 + i].pow(2) * 22)
            val r = (16 + 44 * u) * power * (.83f + .31f * noise[i + 46])
            val x = p.x + dx * r
            val y = p.y + dy * r - dx * r * .08f
            path.moveTo(x - 8 * dy, y + 3 * dx)
            path.quadraticTo(x + dx * 4, y - h * .42f, x + dx * h * .76f, y - h)
            path.quadraticTo(x + dx * 6, y - 2, x + 15 * dy, y - 5 * dx)
            drawCircle(
                Color.White.copy(.8f * lift),
                1.4f * lift * noise[900 + i],
                Offset(x + dx * h * .76f, y - h),
            )
        }
        drawPath(path, Color(0xffd6fffb), .45f * lift)
        drawPath(path, Color.White, .44f * lift, style = Stroke(.86f))
    }
    for (i in 0..38) {
        val age = t * (1.65f + noise[i])
        if (age >= 1) continue
        val a = i * 2.4f
        val d = (29 + noise[i + 80] * 66) * age * power
        val pos =
            p +
                Offset(
                    cos(a) * d,
                    sin(a) * d * .54f - 4 * age * (1 - age) * (8 + noise[i + 32] * 53) * power,
                )
        val r = (1 - age) * (1 + noise[i + 156] * 2.7f) * sqrt(power)
        drawCircle(hue.copy(.51f), r, pos + Offset(0f, 1f))
        drawCircle(Color.White.copy(.87f), r, pos)
    }
}
