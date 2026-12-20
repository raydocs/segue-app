"""Small Cairo rendition of Segue's shallow pond."""

from math import cos, pi, sin
from random import Random

import cairo


def koi(cr, x, y, angle, phase, red):
    cr.save()
    cr.translate(x, y)
    cr.rotate(angle)
    ink = (0.09, 0.22, 0.25)
    vermilion = (0.93, 0.29, 0.14)
    body, patch = (vermilion, ink) if red else (ink, vermilion)
    rng = Random(22 if red else 8)
    for i in range(42):
        t = i / 41
        bend = sin(phase - t * 5) * 15 * t ** 2
        radius = 16 * sin(min(1, t * 1.32) ** .58 * pi) ** .8 + t
        for j in range(-8, 9):
            width = abs(j) * 2
            tail = t > .74 and width < (t - .74) * 63 and width > (t - .8) * 40
            fin = .2 < t < .43 and radius < width < 17 and width < 8 + (t - .2) * 50
            if width > radius and not (tail or fin):
                continue
            color = patch if sin(i * .44 + j * .32) + cos(j * .6) > 1.05 else body
            cr.set_source_rgba(*color, (.42 if tail or fin else .95) * rng.uniform(.55, 1))
            cr.arc(43 - 2.25 * i, j * 2 + bend, rng.uniform(.55, 1.3), 0, 2 * pi)
            cr.fill()
    for side in (-1, 1):
        cr.set_source_rgb(1, .99, .95)
        cr.arc(35, side * 7, 2, 0, 2 * pi)
        cr.fill()
        cr.set_source_rgb(*ink)
        cr.arc(35, side * 7, 1.1, 0, 2 * pi)
        cr.fill()
    cr.restore()


def draw(cr, width, state, now):
    cr.translate(width / 2, 69)
    cr.scale(width / 352, 1)
    water = cairo.RadialGradient(0, 0, 0, 0, 0, 172)
    water.add_color_stop_rgba(0, .53, .8, .78, .35)
    water.add_color_stop_rgba(1, .53, .8, .78, 0)
    cr.save()
    cr.scale(1, .4)
    cr.set_source(water)
    cr.paint()
    cr.restore()
    rng = Random(17)
    for _ in range(320):
        a, r = rng.random() * 2 * pi, rng.random() ** .5
        cr.set_source_rgba(.23, .47, .5, rng.uniform(.08, .46))
        cr.arc(164 * r * cos(a), 65 * r * sin(a), rng.uniform(.35, 1), 0, 2 * pi)
        cr.fill()
    clock = now if state in ('online', 'checking', 'starting', 'retrying') else 0
    for x, y, r in [(-95, -26, 39), (88, 24, 52), (10, -9, 80)]:
        cr.save()
        cr.translate(x, y)
        cr.scale(1, .43)
        for i in range(3):
            cr.set_source_rgba(.23, .47, .5, .27 - .06 * i)
            cr.arc(0, 0, r + i * 9 + 3 * sin(clock + i), .22 * i, 2 * pi - .25 * i)
            cr.stroke()
        cr.restore()
    if state == 'online':
        koi(cr, -54 + 10 * sin(clock), 15, -.46, clock * 2, True)
        koi(cr, 60 - 9 * sin(clock), -16, pi - .4, clock * 2 + pi, False)
    else:
        cr.push_group()
        koi(cr, 16 * sin(clock), 0, -.3, clock * 2, False)
        cr.pop_group_to_source()
        cr.paint_with_alpha(.53 if clock else .32)
