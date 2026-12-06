import Combine
import Foundation

@MainActor
public final class AccountSessionModel: ObservableObject {
    public static let ticketRefreshMarginSecs: UInt64 = 3600

    @Published public private(set) var isSignedIn: Bool
    @Published public private(set) var needsSignIn: Bool
    @Published public private(set) var userEmail: String?
    @Published public private(set) var planName: String?
    @Published public private(set) var entitlement: CloudAccountEntitlement
    @Published public private(set) var challengeId: String?
    @Published public private(set) var lastSyncedAt: Date?
    @Published public private(set) var lastSyncRevision: UInt64?
    @Published public private(set) var lastPolicyVersion: UInt64?
    @Published public private(set) var ticketExpiresAt: UInt64?
    @Published public private(set) var isWorking: Bool
    @Published public private(set) var statusMessage: String?
    @Published public private(set) var errorMessage: String?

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
    private var pendingEmail: String?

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

    public func handleTunnelDisconnected() {
        cloudClient?.setTunnelProxy(nil)
    }

    public func startEmailSignIn(email: String) async {
        guard let configuration, let cloudClient, !isWorking else { return }
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedEmail.isEmpty else {
            errorMessage = "Enter your email address."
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
            statusMessage = "Enter the 6-digit code sent to \(trimmedEmail)."
        } catch let err as CloudAPIError {
            errorMessage = err.userMessage
        } catch {
            errorMessage = "Couldn't start sign-in."
        }
    }

    public func verifyEmailCode(code: String) async {
        guard let configuration, let cloudClient, let challengeId, !isWorking else { return }
        let trimmedCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmedCode.count == 6, trimmedCode.allSatisfy(\.isNumber) else {
            errorMessage = "Enter the 6-digit code."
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
            errorMessage = "Verification failed."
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
            let (bootstrap, serverDate) = try await fetchBootstrapWithRefreshFallback(
                initialToken: token,
                configuration: configuration,
                client: cloudClient
            )
            let expectedDeviceId = activeDeviceId ?? bootstrap.device.deviceId
            let prevState = try stateStore.load(fileManager: fileManager)
            let admitted = try BootstrapAdmission.admitAndPrepare(
                response: bootstrap,
                serverDateHeaderUnix: serverDate,
                configuration: configuration,
                previousState: prevState,
                expectedDeviceId: expectedDeviceId,
                nowUnix: nowProvider()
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
            statusMessage = "Synced catalog v\(admitted.catalogRevision) · policy v\(admitted.policyVersion)."
            return true
        } catch let err as CloudAPIError {
            handleAccountError(err, configuration: configuration)
            return false
        } catch let err as BootstrapAdmissionError {
            errorMessage = err.userMessage
            return false
        } catch let err as HelperClientError {
            errorMessage = helperErrorMessage(err)
            return false
        } catch {
            errorMessage = "Cloud sync failed."
            return false
        }
    }

    /// Best-effort server-side session revocation followed by local token wipe.
    /// Offline or server errors never block completing local sign-out.
    public func signOutFromServerAndClearLocal() async {
        if let configuration, let client = cloudClient {
            if let token = try? await validAccessToken(configuration: configuration, client: client) {
                try? await client.logout(accessToken: token)
            }
        }
        clearLocalSession()
    }

    /// Clears stored local credentials/in-memory session tokens cleanly without disarming.
    /// Explicit sign-out calls `ConnectionModel.signOut()` + `signOutFromServerAndClearLocal()`.
    public func clearLocalSession() {
        accessToken = nil
        accessExpiresAt = 0
        activeDeviceId = nil
        challengeId = nil
        pendingEmail = nil
        userEmail = nil
        planName = nil
        entitlement = .active
        isSignedIn = false
        needsSignIn = configuration != nil
        statusMessage = nil
        errorMessage = nil
        if let configuration {
            try? credentialStore.deleteRefreshToken(accountKey: configuration.accountKey)
        }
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

    private func fetchBootstrapWithRefreshFallback(
        initialToken: String,
        configuration: CloudConfiguration,
        client: any CloudControlling
    ) async throws -> (response: BootstrapResponse, serverDateUnix: UInt64?) {
        do {
            return try await client.fetchBootstrap(accessToken: initialToken)
        } catch CloudAPIError.sessionEnded {
            // Try one refresh-token rotation in case access JWT expired cleanly.
            let fresh = try await refreshAccessToken(configuration: configuration, client: client)
            return try await client.fetchBootstrap(accessToken: fresh)
        }
    }

    private func refreshAccessToken(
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
            return "Downloaded config, but the helper is not installed."
        case .versionMismatch:
            return "Downloaded config, but the helper version does not match."
        case .unauthorized:
            return "Downloaded config, but the helper refused this app."
        case .malformed, .rejected, .transport:
            return "Could not install updated config into the helper."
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
