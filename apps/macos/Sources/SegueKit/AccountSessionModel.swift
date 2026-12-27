import Combine
import Foundation

public enum ServerLogoutOutcome: Equatable, Sendable {
    /// Nothing was waiting to be revoked.
    case idle
    /// The server session is dead (this call, or it was already gone). Local state is cleared.
    case revoked
    /// The cloud could not be reached. The refresh token is queued and the signed-in session is cleared.
    case queuedOffline
    /// The server answered and refused. Local credentials stay so the user can retry.
    case rejected
}

/// One active device on the signed-in account, as listed by `GET /api/v1/me`.
public struct AccountDevice: Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let name: String
    public let platform: String
    public let lastSeenAt: UInt64?
    /// True for the device this app signed in as.
    public let isCurrent: Bool
}

@MainActor
public final class AccountSessionModel: ObservableObject {
    public static let ticketRefreshMarginSecs: UInt64 = 3600

    @Published public private(set) var isSignedIn: Bool
    @Published public private(set) var needsSignIn: Bool
    @Published public private(set) var userEmail: String?
    @Published public private(set) var planName: String?
    @Published public private(set) var entitlement: CloudAccountEntitlement
    @Published public private(set) var challengeId: String?
    public private(set) var pendingEmail: String?
    @Published public private(set) var lastSyncedAt: Date?
    @Published public private(set) var lastSyncRevision: UInt64?
    @Published public private(set) var lastPolicyVersion: UInt64?
    @Published public private(set) var ticketExpiresAt: UInt64?
    @Published public private(set) var isWorking: Bool
    @Published public private(set) var statusMessage: String?
    @Published public private(set) var errorMessage: String?
    /// Active devices on the account, this one first; nil until `loadDevices()` succeeds.
    @Published public private(set) var devices: [AccountDevice]?
    @Published public private(set) var deviceLimit: Int?

    public let configuration: CloudConfiguration?

    private let cloudClient: (any CloudControlling)?
    private let credentialStore: any CloudCredentialStore
    private let helper: (any HelperControlling)?
    private let configFolder: URL
    private let stateStore: BootstrapStateStore
    private let deviceNameProvider: () -> String
    private let nowProvider: () -> UInt64
    private let fileManager: FileManager

    // In-memory only; never written to disk or diagnostics.
    private var accessToken: String?
    private var accessExpiresAt: UInt64 = 0
    private var activeDeviceId: UInt64?
    /// One refresh at a time: the cloud revokes the whole session family
    /// when a refresh token is used twice, and telemetry refreshes too.
    private var refreshInFlight: Task<String, Error>?

    private var ticketRenewal: Task<Void, Never>?

    /// Errors this model hits, for telemetry. Set by the app.
    public var telemetry: TelemetryReporter?

    public init(
        configuration: CloudConfiguration?,
        cloudClient: (any CloudControlling)?,
        credentialStore: any CloudCredentialStore = KeychainCredentialStore(),
        helper: (any HelperControlling)? = nil,
        configFolder: URL,
        deviceNameProvider: @escaping () -> String = { Host.current().localizedName ?? "Mac" },
        nowProvider: @escaping () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) },
        fileManager: FileManager = .default
    ) {
        self.configuration = configuration
        self.cloudClient = cloudClient
        self.credentialStore = credentialStore
        self.helper = helper
        self.configFolder = configFolder
        self.stateStore = BootstrapStateStore(configFolder: configFolder)
        self.deviceNameProvider = deviceNameProvider
        self.nowProvider = nowProvider
        self.fileManager = fileManager

        let savedRefresh = configuration.flatMap { try? credentialStore.loadRefreshToken(accountKey: $0.accountKey) }
        let savedState = try? stateStore.load(fileManager: fileManager)

        self.isSignedIn = savedRefresh != nil
        self.needsSignIn = configuration != nil && savedRefresh == nil
        self.entitlement = .active
        self.lastSyncRevision = savedState?.lastCatalogRevision
        self.lastPolicyVersion = savedState?.lastPolicyVersion
        self.ticketExpiresAt = savedState?.lastTicketNotAfter
        self.isWorking = false
    }

    public var hasCloudConfiguration: Bool {
        configuration != nil && cloudClient != nil
    }

    public func mustSyncBeforeConnect() -> Bool {
        guard hasCloudConfiguration, isSignedIn else { return false }
        let required = ["kernel.json", "policy.bundle", "device.ticket"]
        for name in required {
            if !fileManager.fileExists(atPath: configFolder.appendingPathComponent(name).path) {
                return true
            }
        }
        guard let ticketExpiresAt else { return true }
        return nowProvider() >= ticketExpiresAt
    }

    public func needsBackgroundRefresh() -> Bool {
        guard hasCloudConfiguration, isSignedIn else { return false }
        if mustSyncBeforeConnect() {
            return true
        }
        guard let ticketExpiresAt else { return true }
        return nowProvider() + Self.ticketRefreshMarginSecs >= ticketExpiresAt
    }

    public func needsSyncBeforeConnect() -> Bool {
        needsBackgroundRefresh()
    }

    public func handleTunnelConnected(socksEndpoint: CloudProxyEndpoint?) async {
        cloudClient?.setTunnelProxy(socksEndpoint)
        guard isSignedIn, needsBackgroundRefresh(), !isWorking else { return }
        _ = await syncBootstrap()
    }

    /// How often the ticket's age is looked at, and how often an expired one
    /// is tried again.
    static let renewCheckSecs: TimeInterval = 60
    /// The wait after a failed renewal while the old ticket still works.
    static let renewRetrySecs: TimeInterval = 300

    /// While protection is on, renew the device ticket before it runs out;
    /// the helper puts it into the running kernel. Quiet: a failure shows
    /// nothing and is tried again. Returns how long to wait before the next
    /// call.
    func renewTicketIfDue(armed: Bool) async -> TimeInterval {
        guard armed, !isWorking, needsBackgroundRefresh() else { return Self.renewCheckSecs }
        let before = (statusMessage, errorMessage)
        let renewed = await syncBootstrap()
        // A session that ended or a plan on hold keeps its own message.
        if isSignedIn, entitlement == .active {
            (statusMessage, errorMessage) = before
        }
        return renewed || mustSyncBeforeConnect() ? Self.renewCheckSecs : Self.renewRetrySecs
    }

    /// Call `renewTicketIfDue` for as long as the app runs.
    public func startTicketRenewal(armed: @escaping @MainActor () -> Bool) {
        ticketRenewal?.cancel()
        ticketRenewal = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let wait = await self?.renewTicketIfDue(armed: armed()) else { return }
                try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
            }
        }
    }

    public func handleTunnelDisconnected() {
        cloudClient?.setTunnelProxy(nil)
    }

    public func startEmailSignIn(email: String) async {
        guard let configuration, let cloudClient, !isWorking else { return }
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedEmail.isEmpty else {
            errorMessage = "请输入邮箱地址。"
            return
        }
        isWorking = true
        errorMessage = nil
        statusMessage = nil
        defer { isWorking = false }

        do {
            let installId = try credentialStore.loadOrCreateInstallationId(accountKey: configuration.accountKey)
            let start = try await cloudClient.startEmailSignIn(
                email: trimmedEmail,
                deviceName: sanitizedDeviceName(),
                installationId: installId
            )
            challengeId = start.challengeId
            pendingEmail = trimmedEmail
            statusMessage = "验证码已发送到 \(trimmedEmail)，请输入 6 位验证码。"
        } catch let err as CloudAPIError {
            errorMessage = err.userMessage
        } catch {
            errorMessage = "无法开始登录。"
        }
    }

    public func verifyEmailCode(code: String) async {
        guard let configuration, let cloudClient, let challengeId, !isWorking else { return }
        let trimmedCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmedCode.count == 6, trimmedCode.allSatisfy(\.isNumber) else {
            errorMessage = "请输入 6 位验证码。"
            return
        }
        isWorking = true
        errorMessage = nil
        statusMessage = nil

        do {
            let installId = try credentialStore.loadOrCreateInstallationId(accountKey: configuration.accountKey)
            let verify = try await cloudClient.verifyEmailCode(
                challengeId: challengeId,
                code: trimmedCode,
                deviceName: sanitizedDeviceName(),
                installationId: installId,
                clientVersion: nil
            )
            try credentialStore.saveRefreshToken(verify.refreshToken, accountKey: configuration.accountKey)
            try? credentialStore.deletePendingServerLogout(accountKey: configuration.accountKey)
            accessToken = verify.accessToken
            accessExpiresAt = verify.expiresAt
            activeDeviceId = verify.device.deviceId
            userEmail = verify.user.email
            planName = verify.user.plan
            entitlement = .active
            isSignedIn = true
            needsSignIn = false
            self.challengeId = nil
            pendingEmail = nil
            isWorking = false
            await syncBootstrap()
        } catch let err as CloudAPIError {
            isWorking = false
            errorMessage = err.userMessage
        } catch {
            isWorking = false
            errorMessage = "验证失败。"
        }
    }

    public func cancelSignInChallenge() {
        challengeId = nil
        pendingEmail = nil
        statusMessage = nil
        errorMessage = nil
    }

    @discardableResult
    public func syncBootstrap() async -> Bool {
        guard let configuration, let cloudClient, !isWorking else { return false }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }

        do {
            let token = try await validAccessToken(configuration: configuration, client: cloudClient)
            let (bootstrap, serverDate) = try await withRefreshFallback(
                initialToken: token,
                configuration: configuration,
                client: cloudClient
            ) { try await cloudClient.fetchBootstrap(accessToken: $0) }
            let expectedDeviceId = activeDeviceId ?? bootstrap.device.deviceId
            let prevState = try stateStore.load(fileManager: fileManager)
            let admitted = try BootstrapAdmission.admitAndPrepare(
                response: bootstrap,
                serverDateHeaderUnix: serverDate,
                configuration: configuration,
                previousState: prevState,
                expectedDeviceId: expectedDeviceId,
                nowUnix: nowProvider(),
                builtInAILock: try BootstrapAdmission.bundledAILock()
            )
            // Artifacts land first, but the floors state stays where it was
            // until the helper has the same bundle. If `installBundle` throws,
            // disk state must not have advanced past what the helper holds;
            // otherwise the next sync's floor check accepts a state the
            // helper never received.
            try BootstrapAdmission.installToUserFolder(
                admitted,
                configFolder: configFolder,
                stateStore: stateStore,
                fileManager: fileManager,
                saveState: false
            )
            if let helper {
                let req = InstallBundleRequest(
                    kernelConfigJSON: admitted.kernelConfigJSON,
                    policyBundleJSON: admitted.policyBundleJSON,
                    deviceTicket: admitted.deviceTicket,
                    aiLockExtraText: admitted.aiLockExtraText
                )
                _ = try await helper.installBundle(req)
            }
            // Helper accepted the bundle (or there is no helper to sync):
            // only now is it safe to record the new floors.
            try stateStore.save(admitted.nextState, fileManager: fileManager)
            activeDeviceId = bootstrap.device.deviceId
            lastSyncRevision = admitted.catalogRevision
            lastPolicyVersion = admitted.policyVersion
            ticketExpiresAt = admitted.ticketNotAfter
            lastSyncedAt = Date(timeIntervalSince1970: TimeInterval(nowProvider()))
            entitlement = .active
            statusMessage = "已同步线路目录 v\(admitted.catalogRevision) · 策略 v\(admitted.policyVersion)。"
            return true
        } catch let err as CloudAPIError {
            handleAccountError(err, configuration: configuration)
            return false
        } catch let err as BootstrapAdmissionError {
            telemetry?.record(TelemetryEvent(kind: "error", code: "bootstrap_" + Telemetry.caseName(err), attrs: ["source": .token("sync")]))
            errorMessage = err.userMessage
            return false
        } catch let err as HelperClientError {
            telemetry?.record(Telemetry.errorEvent(err, source: "sync"))
            errorMessage = helperErrorMessage(err)
            return false
        } catch {
            errorMessage = "云端同步失败。"
            return false
        }
    }

    /// Fetches the account's active devices into `devices` and `deviceLimit`.
    public func loadDevices() async {
        guard let configuration, let cloudClient, isSignedIn, !isWorking else { return }
        isWorking = true
        errorMessage = nil
        defer { isWorking = false }
        do {
            try await fetchDevices(configuration: configuration, client: cloudClient)
        } catch let err as CloudAPIError {
            handleAccountError(err, configuration: configuration)
        } catch {
            errorMessage = "无法读取设备列表。"
        }
    }

    /// Signs another device out of the account, frees its slot, and reloads the list.
    /// This device signs out with `signOutFromServerAndClearLocal()` instead.
    public func removeDevice(_ device: AccountDevice) async {
        guard let configuration, let cloudClient, isSignedIn, !device.isCurrent, !isWorking else { return }
        isWorking = true
        errorMessage = nil
        statusMessage = nil
        defer { isWorking = false }
        do {
            let token = try await validAccessToken(configuration: configuration, client: cloudClient)
            try await withRefreshFallback(initialToken: token, configuration: configuration, client: cloudClient) {
                try await cloudClient.revokeDevice(accessToken: $0, deviceId: device.id)
            }
            statusMessage = "已移除设备「\(device.name)」，空出一个设备名额。"
            try await fetchDevices(configuration: configuration, client: cloudClient)
        } catch let err as CloudAPIError {
            handleAccountError(err, configuration: configuration)
        } catch {
            errorMessage = "无法移除设备。"
        }
    }

    private func fetchDevices(configuration: CloudConfiguration, client: any CloudControlling) async throws {
        let token = try await validAccessToken(configuration: configuration, client: client)
        let me = try await withRefreshFallback(initialToken: token, configuration: configuration, client: client) {
            try await client.fetchMe(accessToken: $0)
        }
        let installId = try credentialStore.loadOrCreateInstallationId(accountKey: configuration.accountKey)
        let active = me.devices
            .filter { $0.status == "active" }
            .map {
                AccountDevice(
                    id: $0.deviceId,
                    name: $0.name,
                    platform: $0.platform,
                    lastSeenAt: $0.lastSeenAt,
                    isCurrent: $0.installId == installId
                )
            }
        devices = active.filter(\.isCurrent) + active.filter { !$0.isCurrent }
        deviceLimit = me.user.deviceLimit
        userEmail = me.user.email
        planName = me.user.plan
    }

    /// Revoke the server session, then clear local credentials.
    /// Uses the refresh token so a restarted app and a plan-expired account can still revoke.
    /// Does not disarm protection; the caller disarms only after `.revoked`.
    @discardableResult
    public func signOutFromServerAndClearLocal() async -> ServerLogoutOutcome {
        if let configuration,
           let pending = try? credentialStore.loadPendingServerLogout(accountKey: configuration.accountKey) {
            let current = try? credentialStore.loadRefreshToken(accountKey: configuration.accountKey)
            if current == nil || current == pending.refreshToken {
                return await performServerLogout(
                    refreshToken: pending.refreshToken,
                    installationId: pending.installationId
                )
            }
            try? credentialStore.deletePendingServerLogout(accountKey: configuration.accountKey)
        }
        guard let configuration, cloudClient != nil else {
            clearLocalSession()
            return .revoked
        }
        if let refresh = try? credentialStore.loadRefreshToken(accountKey: configuration.accountKey),
           let install = try? credentialStore.loadOrCreateInstallationId(accountKey: configuration.accountKey) {
            return await performServerLogout(refreshToken: refresh, installationId: install)
        }
        if let token = accessToken, nowProvider() < accessExpiresAt, let client = cloudClient {
            return await performAccessTokenLogout(token, client: client)
        }
        clearLocalSession()
        return .revoked
    }

    /// Retries a logout that was queued because the cloud was unreachable.
    /// Returns `.idle` when nothing is queued, or when a newer sign-in replaced it.
    @discardableResult
    public func retryPendingServerLogout() async -> ServerLogoutOutcome {
        guard let configuration,
              let pending = try? credentialStore.loadPendingServerLogout(accountKey: configuration.accountKey)
        else {
            return .idle
        }
        if let current = try? credentialStore.loadRefreshToken(accountKey: configuration.accountKey),
           current != pending.refreshToken {
            try? credentialStore.deletePendingServerLogout(accountKey: configuration.accountKey)
            return .idle
        }
        return await performServerLogout(
            refreshToken: pending.refreshToken,
            installationId: pending.installationId,
            onlyIfStillCurrent: true
        )
    }

    public func noteSignInRequiredForConnect() {
        errorMessage = "请先登录再连接。"
    }

    /// Clears stored local credentials/in-memory session tokens cleanly without disarming.
    /// Does not drop a queued server logout. Deletes the on-disk device ticket so a
    /// signed-out app cannot connect with the previous credential.
    public func clearLocalSession() {
        accessToken = nil
        accessExpiresAt = 0
        activeDeviceId = nil
        challengeId = nil
        pendingEmail = nil
        userEmail = nil
        planName = nil
        devices = nil
        deviceLimit = nil
        entitlement = .active
        isSignedIn = false
        needsSignIn = configuration != nil
        statusMessage = nil
        errorMessage = nil
        if let configuration {
            try? credentialStore.deleteRefreshToken(accountKey: configuration.accountKey)
        }
        let ticketURL = configFolder.appendingPathComponent("device.ticket")
        if fileManager.fileExists(atPath: ticketURL.path) {
            try? fileManager.removeItem(at: ticketURL)
        }
    }

    private func performServerLogout(
        refreshToken: String,
        installationId: String,
        onlyIfStillCurrent: Bool = true
    ) async -> ServerLogoutOutcome {
        guard let client = cloudClient else {
            try? credentialStore.deletePendingServerLogout(accountKey: configuration?.accountKey ?? "")
            clearLocalSession()
            return .revoked
        }
        do {
            try await client.logout(refreshToken: refreshToken, installationId: installationId)
            dropPendingLogout(ifFor: refreshToken)
            // A queued logout belongs to an older session. If the user signed
            // in again while it was on the network, it must not sign out (and
            // disarm) the new one.
            if onlyIfStillCurrent, isNewerSession(than: refreshToken) {
                return .idle
            }
            clearLocalSession()
            return .revoked
        } catch let err as CloudAPIError {
            return finishLogout(
                err, refreshToken: refreshToken, installationId: installationId,
                onlyIfStillCurrent: onlyIfStillCurrent
            )
        } catch {
            return queueUnreachableLogout(
                refreshToken: refreshToken, installationId: installationId,
                onlyIfStillCurrent: onlyIfStillCurrent
            )
        }
    }

    /// A queued logout belongs to an older session when the stored refresh
    /// token is now a different one: the user signed in again meanwhile.
    ///
    /// A credential store that cannot be read proves nothing, so it counts
    /// as newer: the session is left alone rather than cleared.
    private func isNewerSession(than refreshToken: String) -> Bool {
        guard let configuration else { return false }
        let current: String?
        do {
            current = try credentialStore.loadRefreshToken(accountKey: configuration.accountKey)
        } catch {
            return true
        }
        guard let current else { return false }
        return current != refreshToken
    }

    /// Deletes the queued logout only when it is the one for this token.
    private func dropPendingLogout(ifFor refreshToken: String) {
        guard let configuration,
              let pending = try? credentialStore.loadPendingServerLogout(accountKey: configuration.accountKey),
              pending.refreshToken == refreshToken
        else { return }
        try? credentialStore.deletePendingServerLogout(accountKey: configuration.accountKey)
    }

    private func performAccessTokenLogout(
        _ token: String,
        client: any CloudControlling
    ) async -> ServerLogoutOutcome {
        do {
            try await client.logout(accessToken: token)
            clearLocalSession()
            return .revoked
        } catch let err as CloudAPIError {
            switch err {
            case .sessionEnded:
                clearLocalSession()
                return .revoked
            case .transport:
                clearLocalSession()
                statusMessage = "无法连接云端，且此设备没有可用于重试退出的刷新令牌。保护仍然开启。"
                return .queuedOffline
            case .planExpired:
                errorMessage = err.userMessage
                return .rejected
            default:
                errorMessage = err.userMessage
                return .rejected
            }
        } catch {
            clearLocalSession()
            statusMessage = "无法连接云端，且此设备没有可用于重试退出的刷新令牌。保护仍然开启。"
            return .queuedOffline
        }
    }

    private func finishLogout(
        _ error: CloudAPIError,
        refreshToken: String,
        installationId: String,
        onlyIfStillCurrent: Bool = true
    ) -> ServerLogoutOutcome {
        switch error {
        case .sessionEnded:
            dropPendingLogout(ifFor: refreshToken)
            // The old session is gone server-side; a newer one is not.
            if onlyIfStillCurrent, isNewerSession(than: refreshToken) {
                return .idle
            }
            clearLocalSession()
            return .revoked
        case .transport:
            return queueUnreachableLogout(
                refreshToken: refreshToken, installationId: installationId,
                onlyIfStillCurrent: onlyIfStillCurrent
            )
        case .planExpired:
            errorMessage = error.userMessage
            return .rejected
        default:
            errorMessage = error.userMessage
            return .rejected
        }
    }

    private func queueUnreachableLogout(
        refreshToken: String,
        installationId: String,
        onlyIfStillCurrent: Bool = true
    ) -> ServerLogoutOutcome {
        // Queue this token for a retry, but never over a record that
        // belongs to another token.
        var queued = false
        if let configuration {
            let existing = Result { try credentialStore.loadPendingServerLogout(accountKey: configuration.accountKey) }
            if case .success(let pending) = existing, pending == nil || pending?.refreshToken == refreshToken {
                queued = (try? credentialStore.savePendingServerLogout(
                    PendingServerLogout(refreshToken: refreshToken, installationId: installationId),
                    accountKey: configuration.accountKey
                )) != nil
            }
        }
        // The old token stays queued for a retry; the newer session stays.
        if onlyIfStillCurrent, isNewerSession(than: refreshToken) {
            return .idle
        }
        // Without a saved retry the local refresh token is the only handle
        // on the server session. Keep it; the user can sign out again.
        guard queued else {
            errorMessage = "无法连接云端，也无法保存稍后退出的请求，因此仍保持登录。请重试。"
            return .rejected
        }
        clearLocalSession()
        statusMessage = "无法连接云端。恢复连接后会自动完成退出。保护仍然开启。"
        return .queuedOffline
    }

    private func validAccessToken(
        configuration: CloudConfiguration,
        client: any CloudControlling
    ) async throws -> String {
        let now = nowProvider()
        if let token = accessToken, now + 60 < accessExpiresAt {
            return token
        }
        return try await refreshAccessToken(configuration: configuration, client: client)
    }

    private func withRefreshFallback<T>(
        initialToken: String,
        configuration: CloudConfiguration,
        client: any CloudControlling,
        _ call: (String) async throws -> T
    ) async throws -> T {
        do {
            return try await call(initialToken)
        } catch CloudAPIError.sessionEnded {
            // Try one refresh-token rotation in case access JWT expired cleanly.
            let fresh = try await refreshAccessToken(configuration: configuration, client: client)
            return try await call(fresh)
        }
    }

    /// An access token for telemetry, refreshed if needed. Nil when signed
    /// out or the cloud cannot be reached; never ends the session itself.
    public func telemetryAccessToken() async -> String? {
        guard let configuration, let cloudClient, isSignedIn else { return nil }
        return try? await validAccessToken(configuration: configuration, client: cloudClient)
    }

    private func refreshAccessToken(
        configuration: CloudConfiguration,
        client: any CloudControlling
    ) async throws -> String {
        if let running = refreshInFlight {
            return try await running.value
        }
        let task = Task { @MainActor in
            try await self.performRefresh(configuration: configuration, client: client)
        }
        refreshInFlight = task
        defer { refreshInFlight = nil }
        return try await task.value
    }

    private func performRefresh(
        configuration: CloudConfiguration,
        client: any CloudControlling
    ) async throws -> String {
        guard let storedRefresh = try credentialStore.loadRefreshToken(accountKey: configuration.accountKey) else {
            throw CloudAPIError.sessionEnded("NO_REFRESH_TOKEN")
        }
        let installId = try credentialStore.loadOrCreateInstallationId(accountKey: configuration.accountKey)
        let refreshed = try await client.refreshSession(
            refreshToken: storedRefresh,
            installationId: installId
        )
        try credentialStore.saveRefreshToken(refreshed.refreshToken, accountKey: configuration.accountKey)
        accessToken = refreshed.accessToken
        accessExpiresAt = refreshed.expiresAt
        return refreshed.accessToken
    }

    private func handleAccountError(_ error: CloudAPIError, configuration: CloudConfiguration) {
        telemetry?.record(Telemetry.errorEvent(error, source: "account"))
        switch error {
        case .sessionEnded:
            // CRITICAL: 401 ends the account session & drops tokens, NEVER disarms protection.
            accessToken = nil
            accessExpiresAt = 0
            try? credentialStore.deleteRefreshToken(accountKey: configuration.accountKey)
            isSignedIn = false
            needsSignIn = true
            errorMessage = error.userMessage
        case .planExpired:
            // CRITICAL: 403 PLAN_EXPIRED keeps tokens and NEVER disarms protection.
            entitlement = .planExpired
            errorMessage = error.userMessage
        case .quotaExhausted:
            // CRITICAL: 403 QUOTA_EXHAUSTED keeps tokens and NEVER disarms protection.
            entitlement = .quotaExhausted
            errorMessage = error.userMessage
        default:
            errorMessage = error.userMessage
        }
    }

    private func helperErrorMessage(_ err: HelperClientError) -> String {
        switch err {
        case .notInstalled:
            return "已下载配置，但未安装保护服务。"
        case .versionMismatch:
            return "已下载配置，但保护服务版本不匹配。"
        case .unauthorized:
            return "已下载配置，但保护服务拒绝了此 App。"
        case .malformed, .rejected, .transport:
            return "无法将更新的配置写入保护服务。"
        }
    }

    private func sanitizedDeviceName() -> String {
        let raw = deviceNameProvider().trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty {
            return "Mac"
        }
        return String(raw.prefix(64))
    }
}
