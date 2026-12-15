import AppKit
import CoreText

private let pi = Double.pi
func clamp(_ v: Double) -> Double { min(1, max(0, v)) }
func smooth(_ x: Double) -> Double {
    let t = clamp(x)
    return t * t * (3 - 2 * t)
}
func point(_ x: Double, _ y: Double) -> CGPoint { .init(x: x, y: y) }
private func color(_ hex: Int, _ alpha: Double = 1) -> NSColor {
    NSColor(
        srgbRed: Double((hex >> 16) & 255) / 255, green: Double((hex >> 8) & 255) / 255, blue: Double(hex & 255) / 255,
        alpha: alpha)
}
private let ink = 0x172E35
private let paper = 0xFFFDF7
private let cinnabar = 0xEC4924
private let jade = 0x488189
private let water = color(jade).cgColor
private func dot(_ c: CGContext, _ p: CGPoint, _ r: Double, _ hue: Int, _ alpha: Double = 1) {
    c.setFillColor(color(hue, alpha).cgColor)
    dot(c, p, r)
}
private func dot(_ c: CGContext, _ p: CGPoint, _ r: Double) {
    c.fillEllipse(in: CGRect(x: p.x - r, y: p.y - r, width: 2 * r, height: 2 * r))
}
private struct Seed {
    var seed: UInt64
    mutating func draw() -> Double {
        seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
        return Double(seed >> 33) / 2_147_483_648
    }
    mutating func glyph(_ s: String) -> Int {
        let letters = Array(s.utf8)
        return Int(letters[Int(draw() * Double(letters.count))])
    }
}
// Each koi turns back inside its own half of the pool. Distance along the
// curve also drives the fins, pointer hit testing and wake.
struct Orbit {
    var spine: [CGPoint] = []
    init() {
        var prev = point(-140, 0)
        var length = 0.0
        for i in 0...4096 {
            let a = Double(i) * 2 * pi / 4096
            let p = point(-94 - 46 * cos(a) + 9 * sin(a), -42 * sin(a) + 7 * sin(2 * a))
            length += hypot(p.x - prev.x, p.y - prev.y)
            while Double(spine.count) <= length * 4 { spine.append(p) }
            prev = p
        }
    }
    func sample(_ s: Double) -> CGPoint {
        let i = Int(s * 4) % spine.count
        return spine[i < 0 ? i + spine.count : i]
    }
}
let orbit = Orbit()
func world(_ distance: Double) -> CGPoint {
    let p = orbit.sample(distance)
    return point(174 + p.x, 103 + p.y)
}

private struct Pixel {
    let v: Double, shade: Int, slot: Int
}
// Build a deterministic cross section of glyphs once. At draw time each
// section bends along the orbit and Core Text draws one batch per shade.
private struct Koi {
    let font: CTFont
    let chars: [[CGGlyph]]
    let palette: [CGColor]
    let fish: [[Pixel]]
    init(dark: Bool, night: Bool) {
        font = CTFontCreateWithName("Menlo-Bold" as CFString, dark ? 3.8 : 4.1, nil)
        var ids = [CGGlyph](repeating: 0, count: 128)
        let ascii = (0..<128).map { UniChar($0) }
        CTFontGetGlyphsForCharacters(font, ascii, &ids, 128)
        let ink = night ? 0xBBDCD9 : 0x1B3741
        let red = night ? 0xFF6C40 : 0xF24118
        let hot = dark ? ink : red
        let base = dark ? red : ink
        palette = [
            color(hot), color(hot, 0.82), color(hot, 0.53), color(base, 0.84), color(ink, 0.41), color(ink, 0.23),
            color(ink, 0.9), color(ink, 0.62),
        ].map { $0.cgColor }
        var rng = Seed(seed: dark ? 131 : 421)
        var slices = [[Pixel]]()
        var batches = [[CGGlyph]](repeating: [], count: palette.count)
        let profile = [
            1.8, 5.0, 7.6, 9, 10.2, 10.9, 11.6, 11.8, 11.6, 11.3, 11, 10.6, 10.3, 9.9, 9.6, 9.2, 8.7, 8.3, 7.9, 7.4,
            6.9, 6.5, 6, 5.6, 5.2, 4.9, 4.6, 4.1, 3.8, 3.45, 3.1, 2.85, 2.55, 2.2, 2.15, 2.35,
        ]
        for i in 0..<56 {
            let u = Double(i) * 1.83
            var slice = [Pixel]()
            for j in -10...10 {
                let v = Double(j) * 2.04
                let a = abs(v)
                let r = rng.draw()
                var code = 0
                var shade = 0
                if i < profile.count && a <= profile[i] + 0.1 {
                    let edge = a >= profile[i] - 1.85 || i < 2
                    let mark =
                        (pow((u - 12) / 8.8, 2) + pow((v + 1.6) / 6.9, 2) < 1 + 0.13 * sin(v))
                        || (u > 23 + 2.6 * sin(v * 0.5) && u < 38 + 5 * cos(v * 0.5) && v < 4 + 2 * sin(u * 0.6))
                        || (u > 45 && u < 55 + 3 * sin(v) && v > -2) || i > 32
                    if mark {
                        code = rng.glyph("@##88")
                        shade = r > 0.2 ? 0 : 1
                    } else if u > 31 && u < 46 && v > 3 || u > 17 && u < 23 && v < -4 {
                        code = rng.glyph("#@8")
                        shade = 3
                    } else if edge {
                        code = rng.glyph("=-")
                        shade = i < 3 ? 6 : 7
                    } else if i.isMultiple(of: 2) {
                        code = rng.glyph("<>")
                        shade = a < 4 ? 4 : 5
                    }
                } else if (21...42).contains(u) && a > 8 && a < 11 + 9 * pow(sin((u - 21) / 21 * pi), 0.7)
                    && a > Double(i) * 1.08 - 6
                {
                    code = rng.glyph(v > 0 ? "/=" : "\\=")
                    shade = r > 0.25 ? 1 : 2
                } else if i >= 35 {
                    let t = (u - 64) / 37
                    let outer = 3.1 + 13 * pow(max(0, t), 0.89)
                    let inner = max(0, 20 * (t - 0.38))
                    if a >= inner && a < outer && !(v < 0 && t > 0.9) {
                        code = Int(v > 0 ? UInt8(ascii: "/") : UInt8(ascii: "\\"))
                        shade = a > outer - 2 ? 0 : 2
                    }
                }
                if code > 0 {
                    slice.append(.init(v: v, shade: shade, slot: batches[shade].count))
                    batches[shade].append(ids[code])
                }
            }
            slices.append(slice)
        }
        fish = slices
        chars = batches
    }
    func draw(
        _ c: CGContext, head: Double, phase: Double, power: Double, scale: Double, alpha: Double, turn: Double,
        lift: Double, lean: Double
    ) {
        guard alpha > 0 else { return }
        c.saveGState()
        c.setAlpha(alpha)
        c.textMatrix = .identity
        c.saveGState()
        c.scaleBy(x: 1, y: -1)
        var positions = chars.map { [CGPoint](repeating: .zero, count: $0.count) }
        let finMotion = power * 0.13 * sin(phase - 0.8)
        let tailMotion = 0.55 * sin(phase * 0.52)
        func bound(_ x: Double, _ y: Double) -> CGPoint {
            let low = 44.0
            let high = 165 - 3 * smooth((74 - abs(x - 174)) / 20)
            let bounded = y < low ? low - 10 * tanh((low - y) / 10) : y > high ? high + 6 * tanh((y - high) / 6) : y
            return point(x, bounded)
        }
        var eyes: [CGPoint] = []
        for (i, slice) in fish.enumerated() {
            let u = Double(i) * 1.83
            let q = head - u * scale
            let a = orbit.sample(q + 10)
            let b = orbit.sample(q - 10)
            let p = orbit.sample(q)
            let theta = atan2(a.y - b.y, a.x - b.x)
            let dx = cos(theta)
            let dy = sin(theta)
            let w = u / 101
            let flick = power * (1.05 + 9.6 * w * w) * sin(phase - 6.4 * w + tailMotion)
            let bend = 4.4 * sin(5.4 * w - 1.1) + flick + turn * pow(1 - w, 3) + lean * sin(w * 3.6)
            let x = 174 + p.x - dy * bend + lift * 0.45
            // Shorten the leap near the top edge before placing the fins.
            // Clamping individual glyphs alone flattens the whole silhouette.
            let depth = 103 + p.y + dx * bend
            let rise = lift * (1 + 0.19 * sin(4 * w + phase * 0.3))
            let y = depth - min(rise, max(0, depth - 47))
            for part in slice {
                let flare = 1 + finMotion * smooth((abs(part.v) - 8) / 8)
                let v = part.v * scale * flare * (1 + lift * 0.009)
                let pos = bound(x - dy * v - 1.03, y + dx * v + 1.22)
                positions[part.shade][part.slot] = point(pos.x, -pos.y)
            }
            if i == 5 {
                for sign in [-1.0, 1.0] { eyes.append(bound(x - dy * sign * 9.3 * scale, y + dx * sign * 9.3 * scale)) }
            }
        }
        for i in chars.indices where !chars[i].isEmpty {
            c.setFillColor(palette[i])
            CTFontDrawGlyphs(font, chars[i], positions[i], chars[i].count, c)
        }
        c.restoreGState()
        for eye in eyes {
            dot(c, eye, 1.65, paper)
            dot(c, eye, 1.25, ink)
            dot(c, point(eye.x - 0.3, eye.y - 0.4), 0.38, 0xFFFFFF)
        }
        c.restoreGState()
    }
}
private let dayFish = [Koi(dark: false, night: false), Koi(dark: true, night: false)]
private let nightFish = [Koi(dark: false, night: true), Koi(dark: true, night: true)]
private func wave(
    _ c: CGContext, _ center: CGPoint, _ rx: Double, _ ry: Double, _ strength: Double, _ seed: Double = 0
) {
    guard strength > 0 else { return }
    let n = max(22, Int(1.62 * rx))
    c.saveGState()
    defer { c.restoreGState() }
    c.setFillColor(water)
    c.setStrokeColor(water)
    c.setLineCap(.round)
    c.setLineWidth(0.8)
    for i in 0..<n {
        let a = Double(i) / Double(n) * pi * 2
        let opacity = strength * (0.63 + 0.26 * cos(a * 4.0 + seed) + 0.11 * sin(a * 9 + seed))
        if opacity < 0.08 || sin(29.7 * Double(i) + 1.98 * seed) > 0.95 { continue }
        let x = center.x + rx * cos(a)
        let y = center.y + ry * sin(a) + 0.8 * sin(a * 4 + seed)
        c.setAlpha(opacity)
        if i % 5 < 2 {
            dot(c, point(x, y), 0.63)
        } else {
            let w = 0.72 * sin(a)
            let h = 0.43 * cos(a)
            c.move(to: point(x - w, y + h))
            c.addLine(to: point(x + w, y - h))
            c.strokePath()
        }
    }
}
extension Pond {
    func drawFish(
        _ c: CGContext, night: Bool, index: Int, head: Double, age: Double, fade: Double, shy: Double, leap: Double
    ) {
        let fish = (night ? nightFish : dayFish)[index]
        let size = index == 0 ? 0.92 : 0.78
        let charge = smooth(leap / 0.26) * (1 - smooth((leap - 0.26) / 0.2))
        let lift = sin(pi * clamp((leap - 0.26) / 0.72))
        let pause = index == 0 ? 1.1 : 1.9
        let coast = smooth((age - pause) / 0.5) - smooth((age - pause - 0.75) / 0.6)
        let depth = (index == 0 ? 0.24 : 0.38) * coast
        let swim = (1 - 0.88 * coast) * (1 - smooth((age - pause - 1.5) / 1.3))
        let energy = max(swim, 1 - smooth((shy - 1.15) / 0.85), 1 - smooth((leap - 0.9) / 1.1))
        let phase = min((index == 0 ? 7.8 : 5.7) * age, 10 * shy, 9 * leap, 32) + Double(index) * 2
        wakeTrail(c, head, phase, size, energy * fade * 0.55)
        if age < 1.1 { ripple(c, world(head - 26), age, 45) }
        if leap < 2.1 {
            let p = world(head - 28)
            ripple(c, p, leap - 0.98, 54)
            ripple(c, world(head - 52), leap - 0.26, 32)
            if lift > 0 {
                c.saveGState()
                c.setShadow(offset: .zero, blur: 8, color: color(ink, lift * 0.32).cgColor)
                c.setFillColor(color(ink, lift * 0.11).cgColor)
                c.fillEllipse(in: CGRect(x: p.x - 29, y: p.y - 4, width: 58, height: 9))
                c.restoreGState()
            }
            for pulse in [leap - 0.3, leap - 0.98] where pulse > 0 && pulse < 0.62 {
                let k = pulse / 0.62
                for n in 0..<19 {
                    let theta = Double(n) * 2.4
                    let length = 16 + Double((n * 7) % 27)
                    let x = p.x + cos(theta) * k * length
                    let y = p.y + sin(theta) * k * length * 0.4 - 4 * k * (1 - k) * (12 + length * 0.45)
                    dot(c, point(x, y), (1 - k) * 1.9 + 0.35, n % 5 == 0 ? cinnabar : jade, 0.86 * (1 - k * k))
                }
            }
        }
        let flinch = sin(pi * clamp(shy / 0.6))
        let lean = 12 * flinch - 6 * sin(pi * clamp((shy - 0.55) / 1.25)) - 10 * charge + lift * 7
        fish.draw(
            c, head: head, phase: phase, power: energy, scale: size * (0.7 + 0.3 * fade - depth * 0.35), alpha: fade * (1 - depth),
            turn: 6 * charge - 8 * flinch, lift: lift * 22 - 4 * charge - 10 * (1 - fade), lean: lean)
    }

    func ripple(_ c: CGContext, _ p: CGPoint, _ time: Double, _ size: Double) {
        for age in [time, time - 0.15] where age > 0 && age < 0.92 {
            let k = 1 - pow(1 - age / 0.92, 1.6)
            wave(c, p, 4 + size * k, 3 + size * k * 0.44, 0.95 * (1 - k))
        }
    }

    func contactRipple(_ c: CGContext, _ p: CGPoint, _ age: Double) {
        ripple(c, p, age, 32)
        guard age < 0.48 else { return }
        let k = age / 0.48
        c.saveGState()
        c.setStrokeColor(water)
        c.setAlpha(0.85 * (1 - k))
        c.setLineWidth(1.5 - k)
        let r = 5 + 22 * k
        c.strokeEllipse(in: CGRect(x: p.x - r, y: p.y - r * 0.53, width: 2 * r, height: r * 1.06))
        c.restoreGState()
    }

    static func surface(_ c: CGContext) {
        let screen = point(174, 102)
        var r = Seed(seed: 317)
        c.setLineCap(.round)
        for band in 0..<7 {
            let y0 = Double(band - 3) * 14.4
            let side = band % 3 == 0 ? 1.0 : -1.0
            for i in 0..<104 {
                let x = (Double(i) - 52) * 2.84
                let y = y0 + 4.6 * sin(x / 26.7 + Double(band) * 1.84) + 2 * sin(x / 11 + Double(band))
                let z = pow(x / 147, 2) + pow(y / 53, 2)
                if z > 1 || hypot(x / 1.52, y) < 29 || r.draw() < 0.27 { continue }
                let shine = clamp(0.48 + 0.54 * cos(0.061 * x + Double(band) * 3.5))
                if shine < 0.15 { continue }
                let pt = point(screen.x + x, screen.y + y)
                let hue = r.draw() > 0.96 ? 0xE38056 : jade
                let alpha = (0.30 + 0.64 * r.draw()) * shine * (1 - z * 0.62)
                if r.draw() > 0.51 {
                    dot(c, pt, 0.42 + 0.3 * r.draw(), hue, alpha)
                } else {
                    c.setStrokeColor(color(hue, alpha).cgColor)
                    c.setLineWidth(0.65)
                    c.move(to: pt)
                    c.addLine(to: point(pt.x + 1.1 + r.draw() * 1.45, pt.y + 0.38 * side))
                    c.strokePath()
                }
            }
        }
        for i in 0...1 {
            let u = Double(i)
            for j in 0..<146 {
                let a = Double(j) * 2 * pi / 146
                let r = 1 + 0.14 * sin(4 * a + u) + 0.04 * cos(7 * a)
                let o = (0.73 + 0.27 * sin(a * 13)) * clamp(0.23 + 0.85 * sin(a * 3 + 1.2 + 2.8 * u))
                if o < 0.12 { continue }
                dot(
                    c, point(screen.x + (49 + 35 * u) * cos(a) * r, screen.y + (28 + 9 * u) * sin(a) * r), 0.63, jade,
                    o * 0.76)
            }
        }
        for i in 0...29 {
            let a = r.draw() * 2 * pi
            let rad = r.draw() * 0.51 + 0.55
            let p = point(screen.x + 130 * rad * cos(a), screen.y + 46 * rad * sin(a))
            if i % 7 == 0 {
                c.setStrokeColor(color(0xDF9772).cgColor)
                c.strokeLineSegments(between: [
                    point(p.x - 1.5, p.y), point(p.x + 1.5, p.y), point(p.x, p.y - 1.5), point(p.x, p.y + 1.5),
                ])
            } else {
                dot(c, p, 0.38 + r.draw() * 0.71, i % 4 == 0 ? cinnabar : jade, 0.33 + r.draw() * 0.33)
            }
        }
    }
    func opening(_ c: CGContext, _ age: Double) {
        bubble(c, age - 0.09, 85, 99, 7.1, 1.06, -4)
        bubble(c, age - 0.47, 102, 112, 4.05, 0.94, 2.5)
        bubble(c, age - 0.82, 254, 90, 5.75, 1.17, 4.4)
    }
    func bubble(
        _ c: CGContext, _ age: Double, _ x: Double, _ y: Double, _ radius: Double, _ seconds: Double, _ drift: Double
    ) {
        if age < 0 || age > seconds + 1.08 { return }
        let t = clamp(age / seconds)
        let da = age - seconds
        let mid = point(x + drift * (1 - t) * sin(t * 5.3), y + 23 * (1 - t * t))
        if da < 0 {
            let r = radius * (0.27 + 0.73 * sqrt(t)) * (1 + 0.13 * smooth((t - 0.8) / 0.2))
            c.saveGState()
            c.setAlpha(smooth(t / 0.25))
            dot(c, mid, r, 0xE0F2EE, 0.75)
            c.setStrokeColor(color(jade, 0.84).cgColor)
            c.setLineWidth(0.85)
            c.strokeEllipse(in: CGRect(x: mid.x - r, y: mid.y - r, width: 2 * r, height: 2 * r))
            c.setLineWidth(1.15)
            c.setStrokeColor(color(0xFFFFFF).cgColor)
            c.addArc(center: mid, radius: r * 0.69, startAngle: 3.4, endAngle: 4.6, clockwise: false)
            c.strokePath()
            dot(c, point(mid.x + r * 0.4, mid.y + r * 0.36), 0.82, jade, 0.63)
            c.restoreGState()
        } else {
            let k = clamp(da / 0.38)
            for j in 0...6 {
                let a = Double(j) * 2.4
                let r = radius * (1.2 + 1.1 * k)
                dot(
                    c, point(x + cos(a) * r, y + sin(a) * r * 0.45 - 9 * k * (1 - k) * 4), 0.28 + (1 - k) * 0.97,
                    j == 3 ? cinnabar : jade, 1 - k)
            }
            let h = clamp(da / 0.94)
            let r = radius + 32 * (1 - pow(1 - h, 1.8))
            wave(c, mid, r, r * 0.42, 1 - h, 0.4)
            if h > 0.18 { wave(c, mid, r - 8, (r - 8) * 0.38, (1 - h) * 0.54) }
        }
    }
    func wakeTrail(_ c: CGContext, _ head: Double, _ phase: Double, _ size: Double, _ energy: Double) {
        guard energy > 0.01 else { return }
        c.saveGState()
        defer { c.restoreGState() }
        c.setFillColor(water)
        for i in 0..<26 {
            let k = Double(i) / 25
            let s = head - size * (86 + 54 * k)
            let p = world(s)
            let q = world(s - 4)
            let angle: Double = atan2(p.y - q.y, p.x - q.x)
            let w = sin(phase - 5.8 - 4.2 * k) * (7 - 4 * k) * energy
            let v = 0.67 + 0.28 * sin(phase + Double(i) * 1.7)
            c.setAlpha(energy * (1 - k) * v)
            for side in [-1.0, 1.0] {
                let a = w + side * (8 + 9 * k)
                let x = Double(p.x) - sin(angle) * a
                let y = Double(p.y) + cos(angle) * a
                if y < 161 && y > 43 { dot(c, point(x, y), 0.77 + 0.34 * v) }
            }
        }
    }
}
