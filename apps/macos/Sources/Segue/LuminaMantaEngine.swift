import AppKit
import CoreGraphics
import Foundation

struct MantaPoint3D: Sendable {
    let x: Double
    let y: Double
    let z: Double
}

struct MantaProjectedVertex: Sendable {
    let x: Double
    let y: Double
    let z: Double
    let sx: Double
    let sy: Double
    let u: Double
    let v: Double
    let a: Double
}

struct MantaCameraConfig: Sendable {
    let cx: Double
    let cy: Double
    let scale: Double
    let yaw: Double
    let pitch: Double
    let roll: Double
    let elev: Double
}

enum LuminaMantaEngine {
    static func mix(_ a: Double, _ b: Double, _ t: Double) -> Double {
        a + (b - a) * t
    }

    /// Samples one vertex on the parametric 3D manta surface `P(u, v)` where
    /// `u` runs head -> trailing edge `[0, 1]` and `v` runs left -> right tip `[-1, 1]`.
    static func samplePoint(
        u: Double,
        v: Double,
        t: Double,
        speed: Double,
        spread: Double,
        rollTwist: Double
    ) -> MantaPoint3D {
        let a = abs(v)
        let sgn = v < 0 ? -1.0 : 1.0

        // Swept falcon pectoral leading edge + softly rounded forward cephalic lobes.
        let ceph = 0.19 * exp(-pow((a - 0.11) / 0.060, 2.0))
        let xLead = 0.43 - 0.77 * pow(a, 1.44) + ceph
        let tLinear = -0.58 * (1.0 - a) - 0.34 * a
        let scoop = 0.175 * sin(pow(a, 0.72) * .pi) * (1.0 - a * 0.36)
        let xBase = mix(xLead, tLinear + scoop, u)

        // Radial + chordwise underwater traveling silk wave.
        let wavePhase = t * speed - a * 2.42 - u * 0.88
        let rawWave = sin(wavePhase)
        let waveAmp = pow(a, 1.26) * 0.43 * spread
        let bankFlex = sgn * rollTwist * pow(a, 1.2) * 0.15

        // Conservation-of-length subtle span pull-in at peak deflection.
        let spanPull = 1.0 - 0.14 * pow(rawWave * a, 2.0)
        let zLocal = sgn * 1.18 * pow(a, 0.90) * spread * spanPull

        let torsoEnv = exp(-pow(a / 0.25, 2.0)) * pow(max(0, sin(u * .pi)), 0.74)
        let dorsalDome = 0.115 * torsoEnv
        let cephCurl = -0.048 * exp(-pow((a - 0.11) / 0.056, 2.0)) * max(0.0, 1.0 - u * 4.2)
        let spineUndulate = 0.040 * sin(t * speed + 0.55 - u * 1.12) * (1.0 - a * 0.5)
        let yLocal = dorsalDome + cephCurl + spineUndulate + rawWave * waveAmp + bankFlex

        return MantaPoint3D(x: xBase, y: yLocal, z: zLocal)
    }

    static func project(_ pt: MantaPoint3D, config: MantaCameraConfig) -> MantaProjectedVertex {
        let cr = cos(config.roll)
        let sr = sin(config.roll)
        let y1 = pt.y * cr - pt.z * sr
        let z1 = pt.y * sr + pt.z * cr

        let cp = cos(config.pitch)
        let sp = sin(config.pitch)
        let x2 = pt.x * cp - y1 * sp
        let y2 = pt.x * sp + y1 * cp

        let cy = cos(config.yaw)
        let sy = sin(config.yaw)
        let x3 = x2 * cy + z1 * sy
        let z3 = -x2 * sy + z1 * cy

        let ce = cos(config.elev)
        let se = sin(config.elev)
        let y4 = y2 * ce - z3 * se
        let z4 = y2 * se + z3 * ce

        let camDist = 4.6
        let persp = camDist / (camDist - z4)
        return MantaProjectedVertex(
            x: x3,
            y: y4,
            z: z4,
            sx: config.cx + x3 * config.scale * persp,
            sy: config.cy - y4 * config.scale * persp,
            u: 0,
            v: 0,
            a: 0
        )
    }

    /// Renders the 3/4 sculpted manta silhouette as a native macOS template `NSImage`
    /// (`isTemplate = true`) so it adapts automatically to light/dark menu bars.
    @MainActor
    static func renderMenuBarTemplateImage(state: MantaVisualState, phase: Double) -> NSImage {
        let size = NSSize(width: 24, height: 18)
        let image = NSImage(size: size, flipped: true) { rect in
            guard let cg = NSGraphicsContext.current?.cgContext else {
                return false
            }
            let w = Double(rect.width)
            let h = Double(rect.height)
            let resting = state == .off
            let guarding = state == .guarding
            let isError = state == .error
            let tucked = resting || guarding || isError
            let speed = state == .connecting ? 4.8 : (guarding ? 3.1 : 2.35)
            let spread: Double = resting ? 0.64 : ((guarding || isError) ? 0.72 : 1.0)
            let cfg = MantaCameraConfig(
                cx: w * 0.50,
                cy: h * 0.49,
                scale: h * 0.36,
                yaw: 0.48,
                pitch: tucked ? -0.02 : (state == .connecting ? 0.14 : 0.06),
                roll: tucked ? 0.06 : 0.16,
                elev: 0.42
            )

            // Guard mode subtle dashed arc behind the tucked manta.
            if guarding {
                cg.saveGState()
                cg.setStrokeColor(NSColor.black.withAlphaComponent(0.50).cgColor)
                cg.setLineWidth(1.0)
                cg.setLineDash(phase: 0, lengths: [3.2, 2.2])
                cg.strokeEllipse(in: CGRect(x: w * 0.14, y: h * 0.10, width: w * 0.68, height: h * 0.80))
                cg.restoreGState()
            }

            // Draw the tail + 5x14 mesh at full black inside an isolated transparency layer
            // so adjacent quads never double-blend seams in the resting semi-transparent state.
            let inkAlpha: CGFloat = resting ? 0.56 : 0.96
            cg.saveGState()
            cg.setAlpha(inkAlpha)
            cg.beginTransparencyLayer(auxiliaryInfo: nil)
            cg.setFillColor(NSColor.black.cgColor)
            cg.setStrokeColor(NSColor.black.cgColor)
            cg.setLineCap(.round)
            cg.setLineJoin(.round)

            // Tapered 3D whip tail.
            let tailSegs = 8
            for k in 0..<tailSegs {
                let f0 = Double(k) / Double(tailSegs)
                let f1 = Double(k + 1) / Double(tailSegs)
                let p0 = project(
                    MantaPoint3D(
                        x: -0.56 - f0 * 0.98,
                        y: sin(phase * speed - 1.15 - f0 * 3.1) * (0.03 + f0 * 0.12) * (tucked ? 0.2 : 1.0),
                        z: 0
                    ),
                    config: cfg
                )
                let p1 = project(
                    MantaPoint3D(
                        x: -0.56 - f1 * 0.98,
                        y: sin(phase * speed - 1.15 - f1 * 3.1) * (0.03 + f1 * 0.12) * (tucked ? 0.2 : 1.0),
                        z: 0
                    ),
                    config: cfg
                )
                cg.setLineWidth(CGFloat(1.3 * (1.0 - f0 * 0.72)))
                cg.beginPath()
                cg.move(to: CGPoint(x: p0.sx, y: p0.sy))
                cg.addLine(to: CGPoint(x: p1.sx, y: p1.sy))
                cg.strokePath()
            }

            // 5x14 monochrome sculpted silhouette.
            let nu = 5
            let nv = 14
            var grid: [[MantaProjectedVertex]] = []
            for i in 0...nu {
                let u = Double(i) / Double(nu)
                var row: [MantaProjectedVertex] = []
                for j in 0...nv {
                    let v = (Double(j) / Double(nv)) * 2.0 - 1.0
                    let pt = samplePoint(u: u, v: v, t: phase, speed: speed, spread: spread, rollTwist: cfg.roll)
                    row.append(project(pt, config: cfg))
                }
                grid.append(row)
            }

            cg.setLineWidth(0.55)
            for i in 0..<nu {
                for j in 0..<nv {
                    let a = grid[i][j]
                    let b = grid[i + 1][j]
                    let c = grid[i + 1][j + 1]
                    let d = grid[i][j + 1]
                    cg.beginPath()
                    cg.move(to: CGPoint(x: a.sx, y: a.sy))
                    cg.addLine(to: CGPoint(x: b.sx, y: b.sy))
                    cg.addLine(to: CGPoint(x: c.sx, y: c.sy))
                    cg.addLine(to: CGPoint(x: d.sx, y: d.sy))
                    cg.closePath()
                    cg.drawPath(using: .fillStroke)
                }
            }
            cg.endTransparencyLayer()
            cg.restoreGState()

            // Distinct status indicator in top-right corner:
            // - `.error`: crisp miniature `!` mark (unmistakable vs connected)
            // - `.connected` / `.connecting` / `.guarding`: crisp 3pt status dot
            cg.setFillColor(NSColor.black.withAlphaComponent(0.96).cgColor)
            cg.setStrokeColor(NSColor.black.withAlphaComponent(0.96).cgColor)
            if isError {
                cg.setLineCap(.round)
                cg.setLineWidth(1.5)
                cg.beginPath()
                cg.move(to: CGPoint(x: w - 2.6, y: 1.8))
                cg.addLine(to: CGPoint(x: w - 2.6, y: 5.2))
                cg.strokePath()
                cg.fillEllipse(in: CGRect(x: w - 3.45, y: 6.7, width: 1.7, height: 1.7))
            } else if state != .off {
                let dotRect = CGRect(x: w - 4.0, y: 1.5, width: 3.0, height: 3.0)
                cg.fillEllipse(in: dotRect)
            }

            return true
        }
        image.isTemplate = true
        return image
    }
}
