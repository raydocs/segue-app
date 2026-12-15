import AppKit
import SegueKit

/// Coarse visual state for the menu-bar icon and panel, derived strictly
/// from `ConnectionModel` read-backs (never faked on click).
enum MantaVisualState: Equatable, Sendable {
    case connected
    case connecting
    case verifying
    case guarding
    case error
    case off

    var summary: String {
        switch self {
        case .connected: return "AI 保护已生效"
        case .connecting: return "正在建立隧道"
        case .verifying: return "正在确认保护状态"
        case .guarding: return "AI 访问已暂停"
        case .error: return "需要处理"
        case .off: return "保护已关闭"
        }
    }

    @MainActor var menuImage: NSImage {
        let image = NSImage(size: NSSize(width: 26, height: 18), flipped: true) { _ in
            guard let c = NSGraphicsContext.current?.cgContext else { return false }
            c.setStrokeColor(NSColor.black.cgColor)
            c.setLineCap(.round)
            c.setLineJoin(.round)
            c.setLineWidth(1.6)
            for y in [5.0, 9.0, 13.0] {
                c.move(to: CGPoint(x: 1, y: y))
                c.addCurve(to: CGPoint(x: 14, y: y), control1: CGPoint(x: 5, y: y - 5), control2: CGPoint(x: 10, y: y + 5))
            }
            c.strokePath()
            c.setLineWidth(2)
            switch self {
            case .off:
                c.move(to: CGPoint(x: 18, y: 9))
                c.addLine(to: CGPoint(x: 24, y: 9))
            case .guarding:
                for x in [19.0, 23.0] {
                    c.move(to: CGPoint(x: x, y: 6))
                    c.addLine(to: CGPoint(x: x, y: 12))
                }
            case .connecting, .verifying:
                c.strokeEllipse(in: CGRect(x: 18, y: 6, width: 6, height: 6))
            case .connected:
                c.move(to: CGPoint(x: 17, y: 9))
                c.addLine(to: CGPoint(x: 20, y: 12))
                c.addLine(to: CGPoint(x: 25, y: 5))
            case .error:
                c.fillEllipse(in: CGRect(x: 19.7, y: 12.5, width: 2.6, height: 2.6))
                c.move(to: CGPoint(x: 21, y: 4))
                c.addLine(to: CGPoint(x: 21, y: 10))
            }
            c.strokePath()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Segue · \(summary)"
        return image
    }

    @MainActor
    static func from(model: ConnectionModel) -> MantaVisualState {
        switch model.helperAvailability {
        case .notInstalled, .versionMismatch, .unauthorized:
            return .error
        case .unknown, .ready:
            break
        }
        if model.isRevoked || (model.statusReadFailed && model.lastError != nil && !isExpectedIdleKernelError(model.lastError, model: model)) {
            return .error
        }
        if model.aiLayerMode == AILayerState.degraded || model.aiListError != nil || model.holdUnproved {
            return .error
        }
        if model.showsConnected {
            return .connected
        }
        if model.isConnecting {
            return .connecting
        }
        if model.helperKernelState == "kernel_failed" {
            return .error
        }
        if model.isGuarding {
            return model.isVerifyingConnection ? .verifying : .guarding
        }
        if model.helperAvailability == .ready && !model.helperArmed {
            if let error = model.lastError, !isExpectedIdleKernelError(error, model: model) {
                return .error
            }
            return .off
        }
        if model.lastError != nil && model.kernelState == nil {
            return .error
        }
        return .off
    }

    /// True when the helper is ready and disarmed so an unread/stopped kernel
    /// control socket is expected rather than an actionable user error.
    @MainActor
    static func isExpectedIdleKernelError(_ error: String?, model: ConnectionModel) -> Bool {
        guard let error,
              model.helperAvailability == .ready,
              !model.helperArmed,
              model.kernelState == nil,
              model.helperKernelState != "running"
        else {
            return false
        }
        return error == "无法读取内核控制令牌。"
            || error == "无法连接此 Mac 上的内核。"
    }
}
