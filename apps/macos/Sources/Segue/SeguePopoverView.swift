import AppKit
import SegueKit
import SwiftUI

struct SeguePopoverView: View {
    @ObservedObject var model: ConnectionModel
    @ObservedObject var account: AccountSessionModel
    @ObservedObject var installer: HelperInstallModel
    @ObservedObject var updates: AppUpdateModel
    /// `Telemetry.enabledKey`; on unless the user turns it off.
    @AppStorage("segue.telemetryEnabled") private var telemetryEnabled: Bool = true

    @State private var detailsExpanded = false
    @State private var diagnosticsExpanded = false
    @State private var showingQuitNotice = false
    @State private var emailInput = ""
    @State private var codeInput = ""
    @State private var powerActionInFlight = false
    @State private var preparing = false
    @State private var devicesExpanded = false
    @State private var pendingDeviceRemoval: UInt64?
    @State private var exitsExpanded = false
    @FocusState private var codeFocused: Bool
    @Environment(\.colorScheme) private var scheme

    private var visualState: MantaVisualState {
        MantaVisualState.from(model: model)
    }

    private var needsLogin: Bool { account.hasCloudConfiguration && !account.isSignedIn }
    private var busy: Bool { model.isBusy || account.isWorking || powerActionInFlight }
    private var vermilion: Color { Color(red: 0.77, green: 0.21, blue: 0.07) }
    private var warning: Color { scheme == .dark ? Color(red: 1, green: 0.64, blue: 0.48) : vermilion }

    private var exitLabel: String {
        if model.exitChoice != "auto" { return KernelExitInfo.displayName(model.exitChoice) }
        guard visualState == .connected, let node = model.currentExit else { return "自动优选" }
        return "自动 · \(KernelExitInfo.displayName(node))"
    }

    private var status: (title: String, detail: String) {
        if model.isCancelling {
            return ("正在取消…", "正在等待保护服务确认断开")
        }
        switch visualState {
        case .connected:
            return ("AI 保护已开启", "AI 走专属节点，其他流量智能分流")
        case .connecting:
            return ("正在连接…", "连接完成前，AI 服务暂不可用")
        case .verifying:
            return ("正在确认保护状态…", "请等待确认后再使用 AI 服务")
        case .guarding:
            if preparing { return ("正在同步配置…", "同步完成后将重新连接") }
            if model.networkUnavailable {
                return ("等待网络恢复", "联网后自动重试，停止重试将关闭保护")
            }
            if model.helperLastError == "kernel_reconnect_timeout" {
                return ("隧道重连超时", "请检查网络，停止重试将关闭保护")
            }
            return ("AI 访问已暂停", "正在自动重试，停止重试将关闭保护")
        case .error:
            let title: String
            let detail: String
            switch model.helperAvailability {
            case .notInstalled:
                title = "未安装保护服务"
                detail = installer.hasInstaller ? "安装后才能开启保护" : "请安装包含保护服务的完整版本"
            case .unauthorized:
                title = "保护服务拒绝连接"
                detail = model.reasonText
            case .versionMismatch:
                title = "保护服务版本不匹配"
                detail = model.reasonText
            case _ where model.isRevoked:
                title = "设备已吊销"
                detail = "此设备无法连接，请退出登录后重新登录"
            case _ where model.statusReadFailed:
                title = "无法确认保护状态"
                detail = "请重新检测"
            case _ where model.holdUnproved || model.aiLayerMode == AILayerState.degraded || model.aiListError != nil:
                title = "AI 保护未完全生效"
                detail = canOfferDirectReconnect ? "请暂停使用 AI，重新连接后再试" : "请暂停使用 AI，重新检测保护状态"
            case _ where model.helperKernelState == "kernel_failed":
                title = "内核服务异常"
                detail = "AI 服务暂不可用，请重新连接"
            default:
                title = "连接出现异常"
                detail = "无法确认保护状态，请重新检测"
            }
            return (title, detail)
        case .off:
            if model.helperAvailability == .unknown {
                return ("正在检测保护状态…", "")
            }
            if preparing { return ("正在同步配置…", "同步完成后将开始连接") }
            if model.networkUnavailable { return ("保护已关闭", "网络不可用，请联网后再连接") }
            return ("保护已关闭", needsLogin ? "登录后即可开启保护" : "连接后，AI 将走专属节点")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    recovery
                    if !model.restoreNeedsConfirmation {
                        if !needsLogin || switchIsOn { exits }
                        if account.hasCloudConfiguration { accountSection }
                        if let release = updates.available { updateBanner(release) }
                        footer
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 8)
                .padding(.horizontal, 18)
            }
            .frame(maxHeight: showsPond ? 365 : 470)
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(width: 348)
        .background(scheme == .dark ? Color(red: 0.08, green: 0.13, blue: 0.14) : Color(red: 1, green: 0.992, blue: 0.969))
        .onAppear {
            if let email = account.pendingEmail { emailInput = email }
            model.setMenuOpen(true)
            updateAccountTunnel(model.showsConnected)
            Task {
                if await account.retryPendingServerLogout() == .revoked { _ = await model.signOut() }
            }
        }
        .onDisappear {
            exitsExpanded = false
            detailsExpanded = false
            diagnosticsExpanded = false
            showingQuitNotice = false
            devicesExpanded = false
            pendingDeviceRemoval = nil
            codeInput = ""
            model.cancelRestoreNetwork()
            model.setMenuOpen(false)
        }
        .onChange(of: account.isSignedIn) { signedIn in
            if !signedIn {
                devicesExpanded = false
                pendingDeviceRemoval = nil
            }
        }
        .onChange(of: model.showsConnected, perform: updateAccountTunnel)
    }

    // Account changes redraw this view. Only opening the menu or a real
    // connection change should start a background refresh after a failure.
    private func updateAccountTunnel(_ connected: Bool) {
        if connected {
            let folder = model.configFolder
            Task { await account.handleTunnelConnected(socksEndpoint: CloudProxyEndpoint.fromKernelConfig(in: folder)) }
        } else {
            account.handleTunnelDisconnected()
        }
    }

    private var showsPond: Bool {
        model.helperAvailability == .ready && !model.restoreNeedsConfirmation
            && (!needsLogin || switchIsOn)
    }

    private var header: some View {
        let state = status
        return VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "water.waves").foregroundStyle(warning).accessibilityHidden(true)
                Text("Segue").font(.system(size: 14, weight: .semibold, design: .rounded))
                Spacer()
            }
            .overlay(alignment: .trailing) {
                if retryInHeader {
                    Button(action: startConnection) {
                        Label("立即重试", systemImage: "arrow.clockwise")
                            .font(.callout.weight(.medium)).foregroundStyle(.primary.opacity(0.78))
                            .padding(.leading, 10).frame(height: 28)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(PondButtonStyle()).disabled(busy)
                    .help("保留保护并立即发起连接")
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)
            if showsPond {
                Image(nsImage: Pond.surfaceImage)
                    .overlay { ShallowPond(state: model.networkUnavailable ? .off : visualState) }
                    .accessibilityHidden(true)
            }
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(state.title).font(.system(size: 17, weight: .semibold)).accessibilityAddTraits(.isHeader)
                    if !state.detail.isEmpty {
                        Text(state.detail).font(.callout).foregroundStyle(.primary.opacity(0.74))
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if showsPond {
                    pondSwitch
                } else {
                    Toggle(switchIsOn ? "断开保护" : "开启保护", isOn: Binding(
                        get: { switchIsOn }, set: { _ in handlePowerToggle() }
                    ))
                    .labelsHidden().toggleStyle(.switch).tint(vermilion)
                    .disabled(busy || model.helperAvailability != .ready || model.restoreNeedsConfirmation || (needsLogin && !switchIsOn))
                }
            }
            .padding(.top, showsPond ? 7 : 12)
            .padding(.horizontal, 18)
            .padding(.bottom, 14)
        }
    }

    private var pondSwitch: some View {
        let cancel = preparing || visualState == .connecting
        let active = switchIsOn && !cancel
        let stopRetry = active && visualState == .guarding
        let primary = !active && !cancel && visualState != .error
        let action = model.isCancelling ? "等待" : cancel ? "取消" : stopRetry ? "停止重试" : active ? "断开" : "连接"
        return Button(action: handlePowerToggle) {
            Text(action)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(primary ? warning : Color.primary)
                .frame(width: 76, height: 29)
                .background(primary ? warning.opacity(0.12) : Color.primary.opacity(0.075), in: Capsule())
                .frame(height: 38)
                .contentShape(Rectangle())
        }
        .buttonStyle(PondButtonStyle(quiet: stopRetry))
        // A press on Cancel or Stop must not finish on a newly arrived Disconnect.
        .id(action)
        .accessibilityLabel(cancel ? "取消连接" : stopRetry ? "停止重试并关闭保护" : active ? "断开保护" : "开启保护")
        .accessibilityValue(status.title)
        .disabled(model.isCancelling || (busy && !model.canCancelConnect && !preparing)
            || (!active && !cancel && (model.networkUnavailable || model.isRevoked)))
    }

    private struct PondButtonStyle: ButtonStyle {
        var quiet = false
        @Environment(\.isEnabled) private var enabled
        @Environment(\.accessibilityReduceMotion) private var reduced
        @State private var hovering = false

        func makeBody(configuration: Configuration) -> some View {
            configuration.label
                .opacity(!enabled ? 0.55 : configuration.isPressed ? 0.72 : 1)
                .scaleEffect(reduced || !enabled ? 1 : configuration.isPressed ? 0.94 : hovering && !quiet ? 1.04 : 1)
                .animation(.easeOut(duration: 0.14), value: hovering)
                .onHover { hovering = $0 }
        }
    }

    @ViewBuilder private var exits: some View {
        Button { exitsExpanded.toggle() } label: {
            HStack {
                Label("节点", systemImage: "globe.asia.australia")
                Spacer()
                Text(exitLabel).lineLimit(1).truncationMode(.middle)
                Image(systemName: exitsExpanded ? "chevron.up" : "chevron.down")
                    .font(.caption.weight(.medium)).foregroundStyle(.secondary)
            }
            .frame(minHeight: 24)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).accessibilityValue(exitsExpanded ? "已展开" : "已收起")
        if exitsExpanded {
            VStack(spacing: 2) {
                exitRow("auto", title: "自动优选", quality: nil)
                ForEach(model.exitDetails) { exit in
                    exitRow(exit.name, title: KernelExitInfo.displayName(exit.name), quality: exit.quality)
                }
                if model.exitDetails.isEmpty { Text("连接后可切换节点").foregroundStyle(.secondary) }
            }
        }
        Divider()
    }

    private func exitRow(_ id: String, title: String, quality: KernelExitQuality?) -> some View {
        Button {
            if id == model.exitChoice { exitsExpanded = false; return }
            Task { if await model.selectExit(id) { exitsExpanded = false } }
        } label: {
            HStack {
                Image(systemName: "checkmark").opacity(id == model.exitChoice ? 1 : 0)
                Text(title).lineLimit(1).truncationMode(.middle)
                if id == model.currentExit { Text("当前").font(.caption).foregroundStyle(.secondary) }
                Spacer()
                if let quality {
                    if let loss = quality.loss, loss > 0, let replay = quality.replayText { Text("重放 \(replay)") }
                    if let stalls = quality.stalls, stalls > 0 { Text("中断 \(stalls)") }
                    if let ms = quality.srttMs { Text("\(ms) ms").monospacedDigit() }
                }
            }
            .padding(.vertical, 5).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(model.exitChoice == id ? .isSelected : [])
        .disabled(!canSwitchExits || model.restoreNeedsConfirmation)
    }

    @ViewBuilder private var accountSection: some View {
        if account.isSignedIn {
            HStack {
                Text(account.userEmail ?? "已登录").lineLimit(1).truncationMode(.middle)
                if let plan = account.planName { Text(plan).font(.callout).lineLimit(1).foregroundStyle(.secondary) }
                Spacer(minLength: 4)
                Button(devicesExpanded ? "收起设备" : "我的设备") {
                    pendingDeviceRemoval = nil
                    devicesExpanded.toggle()
                    if devicesExpanded { Task { await account.loadDevices() } }
                }
                .buttonStyle(.link).fixedSize().disabled(busy)
            }
            if account.entitlement != .active {
                Text(account.entitlement == .planExpired ? "套餐已过期" : "流量配额已用尽").foregroundStyle(.orange)
            }
            if devicesExpanded { deviceList }
            if diagnosticsExpanded || devicesExpanded || account.errorMessage != nil || model.isRevoked {
                HStack {
                    Button("同步配置") { Task { await account.syncBootstrap() } }
                    Spacer()
                    Button("退出登录") {
                        Task {
                            if await account.signOutFromServerAndClearLocal() == .revoked { _ = await model.signOut() }
                        }
                    }
                }
                .disabled(busy)
            }
        } else {
            login
        }
        if let error = account.errorMessage { Text(error).foregroundStyle(warning) }
        if let message = account.statusMessage, account.challengeId == nil,
           !account.isSignedIn || devicesExpanded || diagnosticsExpanded {
            Text(message).font(.callout).foregroundStyle(.secondary)
        }
        Divider()
    }

    private var login: some View {
        VStack(alignment: .leading, spacing: 8) {
            if account.challengeId == nil {
                Text("邮箱登录").fontWeight(.medium)
                HStack {
                    TextField("邮箱地址", text: $emailInput).onSubmit(sendCode)
                    Button(account.isWorking ? "发送中…" : "发送验证码", action: sendCode)
                        .buttonStyle(.borderedProminent)
                        .disabled(emailInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } else {
                Text("验证码已发送至 \(account.pendingEmail ?? emailInput)").fixedSize(horizontal: false, vertical: true)
                HStack {
                    TextField("6 位验证码", text: $codeInput)
                        .textContentType(.oneTimeCode).focused($codeFocused).onSubmit(verifyCode)
                        .onAppear { codeFocused = true }
                    Button(account.isWorking ? "验证中…" : "验证登录", action: verifyCode)
                        .buttonStyle(.borderedProminent)
                        .disabled(codeInput.trimmingCharacters(in: .whitespacesAndNewlines).count != 6)
                }
                HStack {
                    Button("更换邮箱") { codeInput = ""; account.cancelSignInChallenge() }
                    Spacer()
                    Button("重新发送", action: sendCode)
                }.buttonStyle(.link)
            }
        }
        .textFieldStyle(.roundedBorder).disabled(account.isWorking)
    }

    private func sendCode() {
        guard !account.isWorking else { return }
        let email = account.pendingEmail ?? emailInput.trimmingCharacters(in: .whitespacesAndNewlines)
        emailInput = email
        codeInput = ""
        Task {
            await account.startEmailSignIn(email: email)
            codeFocused = account.challengeId != nil
        }
    }

    private func verifyCode() {
        let code = codeInput
        codeInput = ""
        Task {
            await account.verifyEmailCode(code: code)
            if account.challengeId != nil { codeFocused = true }
        }
    }

    private var deviceList: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                if let devices = account.devices, let limit = account.deviceLimit {
                    Text("已用 \(devices.count)/\(limit)").monospacedDigit()
                    if devices.count >= limit { Text("名额已满").foregroundStyle(.orange) }
                }
                Spacer()
                Button(account.isWorking ? "读取中…" : "刷新") {
                    pendingDeviceRemoval = nil
                    Task { await account.loadDevices() }
                }.buttonStyle(.link)
            }
            if let devices = account.devices {
                if devices.isEmpty { Text("暂无已登录设备") }
                ForEach(devices) { device in
                    HStack {
                        Image(systemName: device.platform == "windows" ? "pc" : "laptopcomputer")
                        VStack(alignment: .leading, spacing: 2) {
                            Text(device.name).lineLimit(1).truncationMode(.middle).help(device.name)
                            Text(deviceSubtitle(device)).foregroundStyle(.secondary).font(.caption)
                        }
                        Spacer()
                        if device.isCurrent {
                            Text("本机").foregroundStyle(.secondary)
                        } else if pendingDeviceRemoval == device.id {
                            Button("取消") { pendingDeviceRemoval = nil }
                            Button("确认移除", role: .destructive) {
                                pendingDeviceRemoval = nil
                                Task { await account.removeDevice(device) }
                            }
                        } else {
                            Button("移除") { pendingDeviceRemoval = device.id }
                        }
                    }
                    if pendingDeviceRemoval == device.id {
                        Text("移除后，\(device.name) 将退出登录。")
                    }
                }
                if let limit = account.deviceLimit, devices.count >= limit {
                    Text("新设备登录时会自动移除最久未使用的设备。")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .disabled(account.isWorking)
    }

    private func deviceSubtitle(_ device: AccountDevice) -> String {
        let platform: String
        switch device.platform {
        case "macos": platform = "Mac"
        case "windows": platform = "Windows"
        default: platform = device.platform
        }
        if device.isCurrent {
            return "\(platform) · 正在使用"
        }
        guard let lastSeen = device.lastSeenAt else {
            return platform
        }
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.unitsStyle = .short
        let when = formatter.localizedString(
            for: Date(timeIntervalSince1970: TimeInterval(lastSeen)),
            relativeTo: Date()
        )
        return "\(platform) · 最近使用 \(when)"
    }

    @ViewBuilder private var recovery: some View {
        if model.restoreNeedsConfirmation {
            Text("恢复网络会立即断开连接并解除 AI 保护，AI 流量可能直连。")
            HStack {
                Button("取消") { model.cancelRestoreNetwork() }
                Button("确认恢复网络", role: .destructive) { Task { await model.confirmRestoreNetwork() } }
            }.disabled(model.isBusy)
        }
        if let notice = model.notice { Text(notice) }
        if let error = visibleError, error != model.conflictDescription {
            Text(error.replacingOccurrences(of: "（[a-z0-9_]+）$", with: "", options: .regularExpression)).foregroundStyle(warning)
        }
        if let message = installMessage {
            Text(message.text).foregroundStyle(message.isError ? warning : .primary)
        }
        if model.showsConnected && model.hasControlRefusal {
            Text("部分中继拒绝了控制通道，请重新连接或更新 Segue。")
        }
        if !helperUnavailable {
            if let conflict = model.conflictDescription { Text(conflict).foregroundStyle(warning) }
            if let dead = model.deadLoopbackDescription {
                Text(dead)
                Button("关闭失效代理/DNS") { Task { _ = await model.clearBrokenLoopbackSettings() } }
                    .disabled(model.isBusy)
            }
        }
        if !model.restoreNeedsConfirmation && (visualState == .error || (canOfferDirectReconnect && !retryInHeader) || canOfferDirectEmergencyRestore) {
            HStack {
                if helperUnavailable && (installCanHelp || installer.isInstalling) {
                    Button(installButtonTitle) { Task { await installer.install(helper: model.helperAvailability) } }
                        .buttonStyle(.borderedProminent).disabled(!installCanHelp)
                } else if canOfferDirectReconnect && !retryInHeader {
                    Button("重新连接", action: startConnection)
                        .buttonStyle(.borderedProminent).disabled(busy)
                } else {
                    Button("重新检测") { Task { await model.refresh() } }
                        .buttonStyle(.borderedProminent)
                }
                if canOfferDirectEmergencyRestore {
                    Button("急救恢复网络", role: .destructive, action: requestEmergencyRestore).tint(warning)
                }
            }
            .tint(vermilion).disabled(model.isBusy)
        }
    }

    private func requestEmergencyRestore() {
        detailsExpanded = false
        diagnosticsExpanded = false
        devicesExpanded = false
        pendingDeviceRemoval = nil
        exitsExpanded = false
        showingQuitNotice = false
        model.requestRestoreNetwork()
    }

    @ViewBuilder private func updateBanner(_ release: ReleaseInfo) -> some View {
        Text(updates.isForced ? "当前版本已停止支持，请更新到 Segue \(release.version)。" : "Segue \(release.version) 可以更新了。")
        if case let .failed(message) = updates.phase { Text(message).foregroundStyle(warning) }
        Button(updates.phase == .installing ? "正在更新…" : "更新并重启") { Task { await updates.install() } }
            .disabled(updates.phase == .installing || installer.isInstalling || model.isBusy)
        Divider()
    }

    @ViewBuilder private var footer: some View {
        let muted = scheme == .light ? Color.primary.opacity(0.75) : Color.secondary
        HStack {
            Button {
                detailsExpanded.toggle()
                diagnosticsExpanded = false
            } label: {
                Label("连接详情", systemImage: "info.circle").frame(height: 24).contentShape(Rectangle())
            }
            .foregroundStyle(detailsExpanded ? Color.primary : muted)
            .accessibilityValue(detailsExpanded ? "已展开" : "已收起")
            Spacer()
            Button {
                diagnosticsExpanded.toggle()
                detailsExpanded = false
            } label: {
                Label("设置与诊断", systemImage: "gearshape").frame(height: 24).contentShape(Rectangle())
            }
            .foregroundStyle(diagnosticsExpanded ? Color.primary : muted)
            .accessibilityLabel("保护自检与故障工具")
            .accessibilityValue(diagnosticsExpanded ? "已展开" : "已收起")
            Spacer()
            Button(showingQuitNotice ? "确认退出" : "退出菜单栏") {
                if showingQuitNotice { NSApp.terminate(nil) } else { showingQuitNotice = true }
            }
            .keyboardShortcut("q", modifiers: .command)
            .help("退出菜单栏应用，不会断开连接")
            .foregroundStyle(muted)
        }
        .buttonStyle(.plain).font(.callout)
        if detailsExpanded { connectionDetails(diagnostic: false) }
        if showingQuitNotice {
            HStack {
                Text(switchIsOn ? "退出菜单栏不会断开连接或解除 AI 保护。" : "退出后可从「应用程序」重新打开 Segue。")
                Button("取消") { showingQuitNotice = false }
            }
        }
        if diagnosticsExpanded {
            LabeledContent("保护服务", value: helperHealthText)
            LabeledContent("AI 保护 / DNS", value: aiLayerHealthText)
            if let error = visibleError { Text(error).foregroundStyle(warning) }
            if let detail = helperDiagnosticDetail { Text(detail).foregroundStyle(warning) }
            if model.kernelState == .connected && !model.showsConnected { Text(model.reasonText) }
            connectionDetails(diagnostic: true)
            LabeledContent("签名策略", value: policyHealthText)
            LabeledContent("隧道接口", value: model.tunInterface ?? "未建立")
            if let since = model.connectedSince, model.showsConnected {
                LabeledContent("连接时间", value: since.formatted(date: .abbreviated, time: .shortened))
            }
            if installCanHelp || installer.isInstalling {
                LabeledContent("重装保护服务") {
                    Button(installer.isInstalling ? "修复中…" : installer.lastOutcome == .requiresApproval ? "打开系统设置" : "修复") {
                        Task { await installer.install(helper: model.helperAvailability) }
                    }.disabled(!installCanHelp || model.isBusy)
                }
            }
            HStack {
                Button("配置目录", action: openConfigFolder)
                Button("导出诊断包", action: exportDiagnostics)
                Button("网络急救", role: .destructive, action: requestEmergencyRestore)
                    .disabled(model.isBusy || model.restoreNeedsConfirmation || !model.canRestoreNetwork)
            }
            Toggle("自动发送错误报告", isOn: $telemetryEnabled)
            Text("只发送错误代码、版本号与连接状态，不含访问的网站、IP、邮箱或文件路径。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func connectionDetails(diagnostic: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if diagnostic || model.ruleSummary != "本机隧道规则已生效" {
                detailRow("AI 保护", model.ruleSummary)
            }
            if visualState == .connected, visibleError == nil, let node = model.currentExit {
                let path = model.exitDetails.first { $0.name == node }
                if diagnostic {
                    detailRow("节点标识", node)
                    if let quality = path?.quality, quality.measured {
                        detailRow("字节重放", quality.replayText ?? "暂无数据")
                        detailRow("传输中断累计", quality.stalls.map { "\($0) 次" } ?? "暂无数据")
                    }
                    if let carrier = path?.carrier {
                        detailRow("新连接传输方式", carrier.kind.uppercased())
                        detailRow("回退 / 恢复累计", "\(carrier.fallbacks) / \(carrier.recoveries) 次")
                    }
                } else {
                    detailRow("当前节点", KernelExitInfo.displayName(node))
                    detailRow("延迟", path?.quality?.srttMs.map { "\($0) ms" } ?? "暂无数据")
                    detailRow("新连接线路", path?.carrier.map { $0.rung == 0 ? "主线路" : "备用线路" } ?? "暂无数据")
                }
            }
            if diagnostic {
                Text("上次获取的本机状态，未验证 AI 服务看到的出口。")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .font(.callout).monospacedDigit()
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary).fixedSize()
            Spacer(minLength: 6)
            Text(value).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
        }
        .accessibilityElement(children: .combine)
    }

    private var visibleError: String? {
        guard let error = model.lastError else { return nil }
        if MantaVisualState.isExpectedIdleKernelError(error, model: model) {
            return nil
        }
        return error
    }

    private var helperDiagnosticDetail: String? {
        if let aiListError = model.aiListError, !aiListError.isEmpty {
            return "AI 名单异常：\(aiListError)"
        }
        if let helperErr = model.helperLastError,
           let reason = ConnectionModel.conflictFailureMessage(code: helperErr, conflicts: model.conflicts) {
            return reason
        }
        if model.aiLayerMode == AILayerState.degraded {
            if let helperErr = model.helperLastError, !helperErr.isEmpty {
                return "AI 保护降级（\(helperErr)）"
            }
            return nil
        }
        if model.helperKernelState == "kernel_failed", let stderr = model.helperKernelLastStderr {
            let trimmed = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                let firstLine = trimmed.split(whereSeparator: \.isNewline).last.map(String.init) ?? trimmed
                return "内核退出详情：\(String(firstLine.prefix(120)))"
            }
        }
        if let helperErr = model.helperLastError, !helperErr.isEmpty, helperErr != "kernel_failed" {
            return "保护服务报错：\(helperErr)"
        }
        return nil
    }

    private var installButtonTitle: String {
        if installer.isInstalling {
            return "正在安装…"
        }
        if installer.lastOutcome == .requiresApproval {
            return "打开系统设置"
        }
        return model.helperAvailability == .notInstalled ? "安装保护服务" : "修复保护服务"
    }

    /// Rule 6, one answer for the banner and the diagnostics row.
    private var installCanHelp: Bool {
        installer.canInstall(helper: model.helperAvailability)
    }

    /// The last install attempt, until a read-back shows the helper ready.
    private var installMessage: (text: String, isError: Bool)? {
        switch installer.lastOutcome {
        case nil:
            return nil
        case .installed:
            // A helper that is not answering yet shows as not installed
            // until the next poll; no message for that.
            switch model.helperAvailability {
            case .unauthorized:
                return ("已安装，但保护服务不接受此 App 的签名。请使用 Segue 正式签名版。", true)
            case .versionMismatch:
                return ("已安装，但保护服务与此 App 版本不一致。请安装最新版 Segue。", true)
            case .notInstalled, .ready, .unknown:
                return nil
            }
        case .requiresApproval:
            return model.helperAvailability == .ready
                ? nil
                : ("请在「系统设置 → 通用 → 登录项与扩展」中允许 Segue 后台运行，开启后将自动完成安装。", false)
        case .cancelled:
            return model.helperAvailability == .ready ? nil : ("已取消，系统未做任何修改。", false)
        case .newerInstalled:
            return ("这台 Mac 已装有更新版本的保护服务，请安装最新版 Segue。", true)
        case let .failed(detail):
            return ("安装失败：\(String(detail.prefix(160)))", true)
        }
    }

    private var retryInHeader: Bool { visualState == .guarding && canOfferDirectReconnect }

    private var canOfferDirectReconnect: Bool {
        guard !model.restoreNeedsConfirmation, !model.networkUnavailable, visualState != .verifying, !helperUnavailable,
              !needsLogin, !model.isRevoked, !model.statusReadFailed else {
            return false
        }
        return (model.showsConnected && model.hasControlRefusal)
            || (model.helperArmed && (!model.showsConnected || visualState == .error) && !model.isConnecting)
    }

    private var canOfferDirectEmergencyRestore: Bool {
        guard !model.restoreNeedsConfirmation, model.canRestoreNetwork else { return false }
        return helperUnavailable
            || model.helperKernelState == "kernel_failed"
            || model.aiLayerMode == AILayerState.degraded
            || model.holdUnproved
            || model.aiListError != nil
            || (visibleError != nil && model.helperArmed)
            || (model.isRevoked && model.helperArmed)
    }

    private var helperUnavailable: Bool {
        switch model.helperAvailability {
        case .notInstalled, .versionMismatch, .unauthorized:
            return true
        case .unknown, .ready:
            return false
        }
    }

    private var switchIsOn: Bool {
        model.showsConnected || model.isConnecting || model.isGuarding || model.helperArmed
    }

    private var canSwitchExits: Bool {
        guard !model.isBusy, !helperUnavailable, !model.isRevoked else {
            return false
        }
        guard let kernelState = model.kernelState else {
            return false
        }
        return kernelState == .connected || kernelState == .reconnecting
    }

    private var helperHealthText: String {
        switch model.helperAvailability {
        case .ready:
            return "运行中 · v\(HelperProtocolVersion.current)"
        case .notInstalled:
            return "未安装"
        case .versionMismatch:
            return "版本不匹配"
        case .unauthorized:
            return "未授权"
        case .unknown:
            return "检测中"
        }
    }

    private var aiLayerHealthText: String {
        switch (model.aiLayerMode, model.dnsMode) {
        case let (layer?, dns?):
            return "\(layer) · dns:\(dns)"
        case let (layer?, nil):
            return layer
        default:
            return model.helperArmed ? "armed" : "未启用"
        }
    }

    private var policyHealthText: String {
        if let version = model.policyVersion {
            return model.policyValid ? "有效 · v\(version)" : "已失效 · v\(version)"
        }
        return model.policyValid ? "内置策略有效" : "未载入"
    }

    // MARK: - Actions

    private func handlePowerToggle() {
        if preparing { preparing = false; return }
        if model.canCancelConnect { model.cancelConnect(); return }
        guard !model.isBusy, !account.isWorking, !powerActionInFlight else { return }
        if switchIsOn {
            powerActionInFlight = true
            Task {
                defer { powerActionInFlight = false }
                await model.disconnect()
            }
        } else {
            startConnection()
        }
    }

    private func startConnection() {
        guard !busy, !model.networkUnavailable else { return }
        if needsLogin {
            account.noteSignInRequiredForConnect()
            return
        }
        powerActionInFlight = true
        Task {
            defer { powerActionInFlight = false }
            if account.isSignedIn && account.mustSyncBeforeConnect() {
                preparing = true
                let synced = await account.syncBootstrap()
                guard preparing else { return }
                preparing = false
                guard synced, !model.networkUnavailable else { return }
            }
            await model.connect()
        }
    }

    private func openConfigFolder() {
        do {
            try model.ensureConfigFolder()
            activateApp()
            guard NSWorkspace.shared.open(model.configFolder) else {
                model.present(error: "无法打开配置文件夹。")
                return
            }
        } catch {
            model.present(error: "无法打开配置文件夹。")
        }
    }

    private func exportDiagnostics() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.prompt = "导出"
        panel.message = "选择保存脱敏诊断包的文件夹。"
        activateApp()
        guard panel.runModal() == .OK, let url = panel.url else {
            return
        }
        do {
            _ = try model.exportDiagnosticsZip(to: url, lastUpdate: updates.lastAttempt)
            model.present(notice: "诊断包已导出。")
        } catch {
            model.present(error: "无法写入诊断文件。")
        }
    }

    private func activateApp() {
        if #available(macOS 14, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}
