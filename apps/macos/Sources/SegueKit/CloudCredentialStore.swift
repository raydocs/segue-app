import Foundation
import Security

public enum CredentialStoreError: Error, Equatable, Sendable {
    case keychainFailure(OSStatus)
    case encoding
}

public struct PendingServerLogout: Codable, Equatable, Sendable {
    public var refreshToken: String
    public var installationId: String

    public init(refreshToken: String, installationId: String) {
        self.refreshToken = refreshToken
        self.installationId = installationId
    }
}

/// Persistent credential and installation identity port.
/// Access tokens stay in memory only; refresh tokens live here.
public protocol CloudCredentialStore: Sendable {
    func loadRefreshToken(accountKey: String) throws -> String?
    func saveRefreshToken(_ token: String, accountKey: String) throws
    func deleteRefreshToken(accountKey: String) throws
    func loadOrCreateInstallationId(accountKey: String) throws -> String
    func loadPendingServerLogout(accountKey: String) throws -> PendingServerLogout?
    func savePendingServerLogout(_ pending: PendingServerLogout, accountKey: String) throws
    func deletePendingServerLogout(accountKey: String) throws
}

/// macOS Keychain store for refresh tokens and stable per-cloud installation IDs.
public final class KeychainCredentialStore: CloudCredentialStore, @unchecked Sendable {
    private let service: String
    private let lock = NSLock()

    public init(service: String = "com.segue.app.cloud") {
        self.service = service
    }

    public func loadRefreshToken(accountKey: String) throws -> String? {
        try withLock { try readString(account: "refresh:\(accountKey)") }
    }

    public func saveRefreshToken(_ token: String, accountKey: String) throws {
        try withLock { try writeString(token, account: "refresh:\(accountKey)") }
    }

    public func deleteRefreshToken(accountKey: String) throws {
        try withLock { try deleteItem(account: "refresh:\(accountKey)") }
    }

    public func loadOrCreateInstallationId(accountKey: String) throws -> String {
        try withLock {
            let itemAccount = "install-id:\(accountKey)"
            if let existing = try readString(account: itemAccount), !existing.isEmpty {
                return existing
            }
            let fresh = UUID().uuidString.lowercased()
            try writeString(fresh, account: itemAccount)
            return fresh
        }
    }

    public func loadPendingServerLogout(accountKey: String) throws -> PendingServerLogout? {
        try withLock {
            guard let raw = try readString(account: "pending-logout:\(accountKey)") else {
                return nil
            }
            guard let data = raw.data(using: .utf8) else {
                throw CredentialStoreError.encoding
            }
            return try JSONDecoder().decode(PendingServerLogout.self, from: data)
        }
    }

    public func savePendingServerLogout(_ pending: PendingServerLogout, accountKey: String) throws {
        let data = try JSONEncoder().encode(pending)
        guard let raw = String(data: data, encoding: .utf8) else {
            throw CredentialStoreError.encoding
        }
        try withLock { try writeString(raw, account: "pending-logout:\(accountKey)") }
    }

    public func deletePendingServerLogout(accountKey: String) throws {
        try withLock { try deleteItem(account: "pending-logout:\(accountKey)") }
    }

    private func withLock<T>(_ body: () throws -> T) throws -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private func readString(account: String) throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw CredentialStoreError.keychainFailure(status)
        }
        guard let data = result as? Data, let text = String(data: data, encoding: .utf8) else {
            throw CredentialStoreError.encoding
        }
        return text
    }

    private func writeString(_ value: String, account: String) throws {
        let data = Data(value.utf8)
        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw CredentialStoreError.keychainFailure(updateStatus)
        }
        var addQuery = matchQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw CredentialStoreError.keychainFailure(addStatus)
        }
    }

    private func deleteItem(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialStoreError.keychainFailure(status)
        }
    }
}

/// Test-only in-memory store avoiding interactive Keychain access during unit tests.
public final class InMemoryCredentialStore: CloudCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var refreshTokens: [String: String] = [:]
    private var installIds: [String: String] = [:]
    private var pendingLogouts: [String: PendingServerLogout] = [:]

    public init() {}

    public func loadRefreshToken(accountKey: String) throws -> String? {
        withLock { refreshTokens[accountKey] }
    }

    public func saveRefreshToken(_ token: String, accountKey: String) throws {
        withLock { refreshTokens[accountKey] = token }
    }

    public func deleteRefreshToken(accountKey: String) throws {
        _ = withLock { refreshTokens.removeValue(forKey: accountKey) }
    }

    public func loadOrCreateInstallationId(accountKey: String) throws -> String {
        withLock {
            if let existing = installIds[accountKey] {
                return existing
            }
            let fresh = UUID().uuidString.lowercased()
            installIds[accountKey] = fresh
            return fresh
        }
    }

    public func loadPendingServerLogout(accountKey: String) throws -> PendingServerLogout? {
        withLock { pendingLogouts[accountKey] }
    }

    public func savePendingServerLogout(_ pending: PendingServerLogout, accountKey: String) throws {
        withLock { pendingLogouts[accountKey] = pending }
    }

    public func deletePendingServerLogout(accountKey: String) throws {
        _ = withLock { pendingLogouts.removeValue(forKey: accountKey) }
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}
