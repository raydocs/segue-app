import AppKit
import SwiftUI

/// The water has no reference to the helper or the switch. Even a click on
/// a moving fish can only change its pose, never the user's connection.
struct ShallowPond: NSViewRepresentable {
    let state: MantaVisualState
    @Environment(\.accessibilityReduceMotion) var reduced
    @Environment(\.colorScheme) var scheme

    func makeNSView(context: Context) -> Pond { Pond(frame: .zero) }

    func updateNSView(_ view: Pond, context: Context) {
        view.update(state, reduced: reduced, night: scheme == .dark)
    }

    static func dismantleNSView(_ view: Pond, coordinator: ()) { view.stop() }
}

final class Pond: NSView {
    static let surfaceImage = NSImage(size: NSSize(width: 348, height: 144), flipped: true) { _ in
        guard let c = NSGraphicsContext.current?.cgContext else { return false }
        c.translateBy(x: 0, y: -30)
        Pond.surface(c)
        return true
    }

    private var state: MantaVisualState?
    private var reduced = false
    private var night = false
    private var timer: Timer?
    private var visible = false
    private var now: Double { ProcessInfo.processInfo.systemUptime }
    private var started = -Double.infinity
    private var redSurfaced = -Double.infinity
    private let rest = [84.0, 207.0]
    private var origin = [0.0, 0.0]
    private var reopened = -Double.infinity
    private var diving = 0
    private var offsets = [0.0, 0.0]
    private var touched = 0
    private var shy = -Double.infinity
    private var leap = -Double.infinity
    private var skim = -Double.infinity
    private var contact = CGPoint.zero
    private var ready = true

    override var isFlipped: Bool { true }

    override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        setAccessibilityElement(false)
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.activeAlways, .inVisibleRect, .mouseMoved, .mouseEnteredAndExited], owner: self))
    }

    required init?(coder: NSCoder) { nil }

    override func viewDidMoveToWindow() {
        let center = NotificationCenter.default
        center.removeObserver(self, name: NSWindow.didChangeOcclusionStateNotification, object: nil)
        if let window {
            center.addObserver(self, selector: #selector(visibilityChanged), name: NSWindow.didChangeOcclusionStateNotification, object: window)
        }
        visibilityChanged()
    }

    override func viewDidHide() {
        super.viewDidHide()
        visibilityChanged()
    }

    override func viewDidUnhide() {
        super.viewDidUnhide()
        visibilityChanged()
    }

    @objc private func visibilityChanged() {
        let showing = !isHiddenOrHasHiddenAncestor && window?.occlusionState.contains(.visible) == true && window?.isVisible == true
        guard showing != visible else { return }
        visible = showing
        stop()
        if showing {
            if !reduced && state == .off { started = now }
            if !reduced && state == .connected { reopened = now }
            wake()
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        started = -.infinity
        redSurfaced = -.infinity
        shy = -.infinity
        leap = -.infinity
        skim = -.infinity
        offsets = [0, 0]
        ready = true
        diving = 0
        origin = rest
        reopened = -.infinity
    }

    func update(_ next: MantaVisualState, reduced: Bool, night: Bool) {
        if self.night != night {
            self.night = night
            needsDisplay = true
        }
        guard state != next || self.reduced != reduced else { return }
        let previous = state
        let t = now
        let surfaced = redSurfaced
        let positions = [head(0, at: t), head(1, at: t)]
        stop()
        state = next
        self.reduced = reduced
        // Attach to an existing connection at rest. Only a new read-back
        // while visible can start a transition into the connected pose.
        if visible && !reduced && previous == nil && next == .connected { reopened = t }
        if visible && !reduced && previous != next && (previous != nil || next == .off) {
            started = t
            let emerging = previous == .off || previous == .error
            redSurfaced = emerging ? t : surfaced
            switch next {
            case .connecting, .guarding, .verifying:
                origin[0] = emerging ? -36 : positions[0]
            case .connected:
                origin[0] = emerging ? -36 : positions[0]
                origin[1] = rest[1] - 137
            case .off:
                if previous != nil && previous != .error {
                    diving = previous == .connected ? 2 : 1
                    origin = positions
                }
            case .error:
                started = -.infinity
            }
        }
        wake()
    }

    private func active(_ t: Double) -> Bool {
        let duration = state == .off ? (diving > 0 ? 1.25 : 3.1) : state == .connected ? 5.3 : 4
        return t - started < duration || t - reopened < 1.08 || t - shy < 2 || t - leap < 2.1 || t - skim < 1.08
    }

    private func wake() {
        guard visible else { return }
        needsDisplay = true
        guard !reduced, active(now), timer == nil else { return }
        let clock = Timer(timeInterval: 1.0 / 24, target: self, selector: #selector(frameTick), userInfo: nil, repeats: true)
        timer = clock
        RunLoop.main.add(clock, forMode: .common)
    }

    @objc private func frameTick() {
        needsDisplay = true
        if !active(now) {
            timer?.invalidate()
            timer = nil
        }
    }

    private func head(_ index: Int, at t: Double) -> Double {
        let age = t - started
        let start = origin[index]
        if diving > 0 { return start + 34 * smooth(age / 0.95) }
        let travel = index == 0
            ? 0.64 * smooth(age / 1.6) + 0.36 * smooth((age - 1.95) / 1.95)
            : 0.43 * smooth((age - 0.48) / 2.25) + 0.57 * smooth((age - 3.1) / 2.1)
        return start + (rest[index] - start) * travel + offset(index, at: t)
    }

    private func offset(_ index: Int, at t: Double) -> Double {
        guard touched == index else { return offsets[index] }
        let age = t - leap
        let jump = leap.isFinite ? -9 * smooth(age / 0.25) + 84 * smooth((age - 0.23) / 0.81) + 17 * smooth((age - 0.86) / 0.68) : 0
        let reaction = t - shy
        let dart = -6 * smooth(reaction / 0.22) + 67 * smooth((reaction - 0.21) / 0.94) + 19 * smooth((reaction - 1) / 0.95)
        return offsets[index] + jump + (shy.isFinite ? dart : 0)
    }

    private func nearest(_ event: NSEvent, at t: Double) -> (index: Int, distance: Double)? {
        guard visible, !reduced, state == .connected, t - leap > 2.1 else { return nil }
        let location = convert(event.locationInWindow, from: nil)
        var closest = (0, Double.infinity)
        for index in 0...1 {
            let s = head(index, at: t)
            let x = index == 0 ? location.x : bounds.width - location.x
            for k in stride(from: 0, to: 96, by: 5) {
                let p = world(s - Double(k) * (index == 0 ? 0.92 : 0.78))
                let d = hypot(p.x - x, p.y - 30 - location.y)
                if d < closest.1 { closest = (index, d) }
            }
        }
        return closest
    }

    override func mouseExited(with event: NSEvent) { ready = true }

    override func mouseMoved(with event: NSEvent) {
        let t = now
        if state == .off {
            skimWater(event, at: t)
            return
        }
        guard let hit = nearest(event, at: t) else { return }
        if hit.distance > 40 { ready = true }
        guard ready, hit.distance < 24, t - shy > 2 else { return }
        skimWater(event, at: t)
        react(to: hit.index, at: t, jumping: false)
    }

    override func mouseDown(with event: NSEvent) {
        guard state == .off || state == .connected else { return }
        let t = now
        skimWater(event, at: t)
        if let hit = nearest(event, at: t), hit.distance < 23 {
            react(to: hit.index, at: t, jumping: true)
        }
    }

    private func skimWater(_ event: NSEvent, at t: Double) {
        guard visible, !reduced, event.type == .leftMouseDown || t - skim > 1.08 else { return }
        let p = convert(event.locationInWindow, from: nil)
        let x = p.x - bounds.midX, y = p.y - bounds.midY
        guard hypot(x / 146, y / 53) < 1, hypot(x, y) > 36 else { return }
        contact = point(p.x, p.y + 30)
        skim = t
        wake()
    }

    private func react(to index: Int, at t: Double, jumping: Bool) {
        offsets[touched] = offset(touched, at: t)
        touched = index
        shy = jumping ? -.infinity : t
        leap = jumping ? t : -.infinity
        ready = false
        wake()
    }

    override var wantsUpdateLayer: Bool { true }

    override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        if visible { needsDisplay = true }
    }

    override func updateLayer() {
        guard visible, let state, let layer else { return }
        // Only the moving foreground changes. Match the display to avoid
        // converting a full sRGB bitmap on every Core Animation commit.
        let scale = layer.contentsScale
        let width = Int(ceil(bounds.width * scale)), height = Int(ceil(bounds.height * scale))
        let display = window?.screen?.colorSpace
        let space = display?.colorSpaceModel == .rgb ? display?.cgColorSpace : nil
        guard width > 0, height > 0 else { return }
        guard let c = CGContext(
            data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
            space: space ?? CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
        else { return }
        defer { layer.contents = c.makeImage() }
        c.translateBy(x: 0, y: CGFloat(height))
        c.scaleBy(x: scale, y: -scale)
        c.translateBy(x: 0, y: -30)
        let t = now
        let age = t - started
        if t - skim < 1.08 { contactRipple(c, contact, t - skim) }
        if state == .off && diving == 0 && age < 3.1 { opening(c, age) }
        if state == .error || (state == .off && (diving == 0 || age > 1.25)) { return }
        let count = diving > 0 ? diving : state == .connected ? 2 : 1
        for i in 0..<count {
            if i == 1 {
                c.translateBy(x: bounds.width, y: 0)
                c.scaleBy(x: -1, y: 1)
            }
            let s = head(i, at: t)
            let surfaced = i == 0 ? t - redSurfaced : age - 0.48
            let fade = diving > 0 ? 1 - smooth(age / 0.9) : smooth(surfaced / 0.78)
            if i == 0 && t - reopened < 1.08 { ripple(c, world(s - 30), t - reopened, 34) }
            drawFish(c, night: night, index: i, head: s, age: i == 0 ? age : max(0, age - 0.48), fade: fade,
                     shy: i == touched ? t - shy : .infinity, leap: i == touched ? t - leap : .infinity)
        }
    }
}
