import SegueKit

/// Coarse visual state for the menu-bar icon and panel, derived strictly
/// from `ConnectionModel` read-backs (never faked on click).
enum MantaVisualState: Equatable, Sendable {
    case connected
    case connecting
    case guarding
    case error
    case off

    @MainActor
    static func from(model: ConnectionModel) -> MantaVisualState {
        switch model.helperAvailability {
        case .notInstalled, .versionMismatch, .unauthorized:
            return .error
        case .unknown, .ready:
            break
        }
        if model.isRevoked {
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
            return .guarding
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
