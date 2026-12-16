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
    private let rest = [84.0, 207.0]
    private var origin = [0.0, 0.0]
    private var reopened = -Double.infinity
    private var dwell: Task<Void, Never>?
    private var waiting: Bool { state == .connecting || state == .guarding || state == .verifying }
    private var away = 1.0
    private var touched = 0
    private var look = -Double.infinity
    private var dart = -Double.infinity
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

    private var isShowing: Bool {
        !isHiddenOrHasHiddenAncestor && window?.isVisible == true && window?.occlusionState.contains(.visible) == true
    }

    @objc private func visibilityChanged() {
        let showing = isShowing
        guard showing != visible else { return }
        visible = showing
        stop()
        if showing {
            if !reduced && (state == .off || waiting) { started = now }
            if !reduced && state == .connected { reopened = now }
            wake()
        } else {
            layer?.contents = nil
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        started = -.infinity
        dwell?.cancel()
        dwell = nil
        look = -.infinity
        dart = -.infinity
        skim = -.infinity
        ready = true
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
        let first = head(0, at: t)
        stop()
        state = next
        self.reduced = reduced
        // Attach to an existing connection at rest. Only a new read-back
        // while visible can start a transition into the connected pose.
        if visible && !reduced && previous == nil && next == .connected { reopened = t }
        if visible && !reduced && waiting {
            started = t
        } else if visible && !reduced && previous != next {
            if next == .off && previous == nil { started = t }
            if next == .connected && previous != nil {
                started = t
                origin[0] = previous == .off || previous == .error ? -36 : first
                origin[1] = rest[1] - 137
            }
        }
        wake()
    }

    private func active(_ t: Double) -> Bool {
        let duration = state == .off ? 3.1 : 5.3
        return waiting || t - started < duration || t - reopened < 1.08 || t - look < 1.45 || t - dart < 3.2 || t - skim < 0.48
    }

    private func wake() {
        guard visible else { return }
        needsDisplay = true
        guard !reduced, active(now), timer == nil else { return }
        let clock = Timer(timeInterval: 1.0 / (waiting ? 12 : 24), target: self, selector: #selector(frameTick), userInfo: nil, repeats: true)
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
        if waiting && age.isFinite {
            let lap = Double(orbit.spine.count) / 4
            return rest[0] - (lap - (age * 19).truncatingRemainder(dividingBy: lap))
        }
        let travel = index == 0
            ? 0.64 * smooth(age / 1.6) + 0.36 * smooth((age - 1.95) / 1.95)
            : 0.43 * smooth((age - 0.48) / 2.25) + 0.57 * smooth((age - 3.1) / 2.1)
        return start + (rest[index] - start) * travel + offset(index, at: t)
    }

    private func offset(_ index: Int, at t: Double) -> Double {
        guard touched == index else { return 0 }
        let age = t - dart
        guard age < 3.2 else { return 0 }
        // One strong tail beat, then coast the rest of the way around the pond.
        let lap = Double(orbit.spine.count) / 4
        return 74 * smooth((age - 0.07) / 0.63) + (lap - 74) * smooth((age - 0.25) / 2.95)
    }

    private func nearest(_ event: NSEvent, at t: Double) -> (index: Int, distance: Double, away: Double)? {
        guard visible, !reduced, state == .connected, t - dart >= 3.2 else { return nil }
        let location = convert(event.locationInWindow, from: nil)
        var closest = (0, Double.infinity, 1.0)
        for index in 0...1 {
            let s = head(index, at: t)
            let x = index == 0 ? location.x : bounds.width - location.x
            for k in stride(from: 0, to: 96, by: 5) {
                let q = s - Double(k) * (index == 0 ? 0.92 : 0.78)
                let p = world(q)
                let d = hypot(p.x - x, p.y - 30 - location.y)
                if d < closest.1 {
                    let ahead = world(q + 4)
                    let side = (ahead.x - p.x) * (location.y + 30 - p.y) - (ahead.y - p.y) * (x - p.x)
                    closest = (index, d, side > 0 ? -1 : 1)
                }
            }
        }
        return closest
    }

    override func mouseExited(with event: NSEvent) {
        dwell?.cancel()
        ready = true
    }

    override func mouseMoved(with event: NSEvent) {
        dwell?.cancel()
        guard let hit = nearest(event, at: now) else { return }
        if hit.distance > 40 { ready = true }
        guard ready, hit.distance < 24 else { return }
        dwell = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 150_000_000)
            guard !Task.isCancelled, let self else { return }
            self.touched = hit.index
            self.away = hit.away
            self.look = self.now
            self.ready = false
            self.wake()
        }
    }

    override func mouseDown(with event: NSEvent) {
        guard visible, !reduced, state == .off || state == .connected else { return }
        dwell?.cancel()
        let t = now
        let p = convert(event.locationInWindow, from: nil)
        let x = p.x - bounds.midX, y = p.y - bounds.midY
        if let hit = nearest(event, at: t), hit.distance < 15 {
            touched = hit.index
            away = hit.away
            look = -.infinity
            dart = t
            ready = false
        } else if hypot(x / 146, y / 53) >= 1 { return }
        contact = point(p.x, p.y + 30)
        skim = t
        wake()
    }

    override var wantsUpdateLayer: Bool { true }

    override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        if visible { needsDisplay = true }
    }

    override func updateLayer() {
        // A queued frame can arrive after orderOut but before the occlusion notification.
        guard visible, isShowing, let state, let layer else { return }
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
        if t - skim < 0.48 { contactRipple(c, contact, t - skim) }
        if state == .off && age < 3.1 { opening(c, age) }
        if waiting {
            drawShadow(c, head: head(0, at: t), age: age.isFinite ? age : 0)
            return
        }
        guard state == .connected else { return }
        for i in 0...1 {
            if i == 1 {
                c.translateBy(x: bounds.width, y: 0)
                c.scaleBy(x: -1, y: 1)
            }
            let s = head(i, at: t)
            if i == 0 && t - reopened < 1.08 { ripple(c, world(s - 30), t - reopened, 34) }
            drawFish(c, night: night, index: i, head: s, age: i == 0 ? age : max(0, age - 0.48),
                     look: i == touched ? t - look : .infinity, dart: i == touched ? t - dart : .infinity,
                     away: away, neighbor: i == touched ? 0 : sin(.pi * clamp((t - dart - 0.5) / 1.1)))
        }
    }
}
