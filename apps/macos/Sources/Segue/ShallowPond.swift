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
    private var state: MantaVisualState?
    private var reduced = false
    private var night = false
    private var timer: Timer?
    private var surfaceImage: NSImage?
    private var visible = false
    private var now: Double { ProcessInfo.processInfo.systemUptime }
    private var started = -Double.infinity
    private var redSurfaced = -Double.infinity
    private var origin = 78.0
    private var target = 78.0
    private var diving = 0
    private var offsets = [0.0, 0.0]
    private var touched = 0
    private var shy = -Double.infinity
    private var leap = -Double.infinity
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

    @objc private func visibilityChanged() {
        let showing = window?.occlusionState.contains(.visible) == true && window?.isVisible == true
        guard showing != visible else { return }
        visible = showing
        stop()
        if showing {
            if state == .off && !reduced { started = now }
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
        offsets = [0, 0]
        ready = true
        diving = 0
        origin = 78
        target = 78
    }

    func update(_ next: MantaVisualState, reduced: Bool, night: Bool) {
        if self.night != night {
            self.night = night
            needsDisplay = true
        }
        guard state != next || self.reduced != reduced else { return }
        let previous = state
        let t = now
        let currentHead = head(at: t)
        let surfaced = redSurfaced
        let positions = [offset(0, at: t), offset(1, at: t)]
        stop()
        state = next
        self.reduced = reduced
        // Attach to an existing connection at rest. Only a new read-back
        // while visible can start a transition into the connected pose.
        if visible && !reduced && previous != next && (previous != nil || next == .off) {
            started = t
            redSurfaced = previous == .off ? t : surfaced
            switch next {
            case .connecting, .guarding:
                origin = previous == .off ? 18 : currentHead + positions[0]
                target = origin + 185
            case .connected:
                origin = previous == .off ? 18 : currentHead
                while target - origin < 225 { target += orbit.lap }
            case .off:
                if previous != nil {
                    diving = previous == .connected ? 2 : 1
                    offsets = positions
                    origin = currentHead
                    target = origin + 56
                }
            case .error:
                started = -.infinity
            }
        }
        wake()
    }

    private func active(_ t: Double) -> Bool {
        let duration = state == .off ? (diving > 0 ? 1.25 : 3.1) : 3.7
        return t - started < duration || t - shy < 1.45 || t - leap < 2.1
    }

    private func wake() {
        guard visible else { return }
        needsDisplay = true
        guard !reduced, active(now), timer == nil else { return }
        let clock = Timer(timeInterval: 1.0 / 20, target: self, selector: #selector(frameTick), userInfo: nil, repeats: true)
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

    private func head(at t: Double) -> Double {
        let u = clamp((t - started) / (diving > 0 ? 0.95 : 3.65))
        let ease = 0.66 * u + 1.68 * u * u - 1.34 * u * u * u
        return origin + (target - origin) * ease + 10 * sin(22 * u) * pow(sin(.pi * u), 2)
    }

    private func offset(_ index: Int, at t: Double) -> Double {
        guard touched == index else { return offsets[index] }
        let age = t - leap
        let jump = leap.isFinite ? -9 * smooth(age / 0.25) + 84 * smooth((age - 0.23) / 0.81) + 17 * smooth((age - 0.86) / 0.68) : 0
        return offsets[index] + jump + (shy.isFinite ? 25 * smooth((t - shy) / 0.86) : 0)
    }

    private func nearest(_ event: NSEvent, at t: Double) -> (index: Int, distance: Double)? {
        guard visible, !reduced, state == .connected, t - leap > 2.1 else { return nil }
        let location = convert(event.locationInWindow, from: nil)
        var closest = (0, Double.infinity)
        for index in 0...1 {
            let s = head(at: t) + offset(index, at: t) + Double(index) * orbit.lap / 2
            for k in stride(from: 0, to: 96, by: 5) {
                let p = world(s - Double(k) * (index == 0 ? 1 : 0.83))
                let d = hypot(p.x - location.x, p.y - 30 - location.y)
                if d < closest.1 { closest = (index, d) }
            }
        }
        return closest
    }

    override func mouseExited(with event: NSEvent) { ready = true }

    override func mouseMoved(with event: NSEvent) {
        let t = now
        guard let hit = nearest(event, at: t) else { return }
        if hit.distance > 40 { ready = true }
        guard ready, hit.distance < 17, t - shy > 1.45 else { return }
        react(to: hit.index, at: t, jumping: false)
    }

    override func mouseDown(with event: NSEvent) {
        let t = now
        guard let hit = nearest(event, at: t), hit.distance < 23 else { return }
        react(to: hit.index, at: t, jumping: true)
    }

    private func react(to index: Int, at t: Double, jumping: Bool) {
        offsets[touched] = offset(touched, at: t)
        touched = index
        shy = jumping ? -.infinity : t
        leap = jumping ? t : -.infinity
        ready = false
        wake()
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let c = NSGraphicsContext.current?.cgContext, let state else { return }
        if surfaceImage == nil {
            surfaceImage = NSImage(size: bounds.size, flipped: true) { _ in
                guard let c = NSGraphicsContext.current?.cgContext else { return false }
                c.translateBy(x: 0, y: -30)
                Self.surface(c)
                return true
            }
        }
        surfaceImage?.draw(in: bounds, from: .zero, operation: .copy, fraction: 1, respectFlipped: true, hints: nil)
        c.translateBy(x: 0, y: -30)
        let t = now
        let age = t - started
        if state == .off && diving == 0 && age < 3.1 { opening(c, age) }
        if state == .error || (state == .off && (diving == 0 || age > 1.25)) { return }
        let count = diving > 0 ? diving : state == .connected ? 2 : 1
        for i in 0..<count {
            let s = head(at: t) + offset(i, at: t) + Double(i) * orbit.lap / 2
            let surfaced = i == 0 ? t - redSurfaced : age - 0.12
            let fade = diving > 0 ? 1 - smooth(age / 0.9) : smooth(surfaced / 0.78)
            drawFish(c, night: night, index: i, head: s, age: age, fade: fade,
                     shy: i == touched ? t - shy : .infinity, leap: i == touched ? t - leap : .infinity)
        }
    }
}
