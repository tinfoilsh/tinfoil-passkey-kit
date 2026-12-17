import Foundation
import Security

public struct CachedPRFResult: Codable, Equatable, Sendable {
    public let profile: PasskeyKeyProfile
    public let credentialId: String
    public let prfOutput: Data
    /// The attachment of the ceremony that produced the output; nil, as in a
    /// result cached before it was recorded, counts as unknown.
    public let authenticatorAttachment: PasskeyAttachment?

    public init(
        profile: PasskeyKeyProfile,
        credentialId: String,
        prfOutput: Data,
        authenticatorAttachment: PasskeyAttachment? = nil
    ) {
        self.profile = profile
        self.credentialId = credentialId
        self.prfOutput = prfOutput
        self.authenticatorAttachment = authenticatorAttachment
    }
}

@MainActor
public protocol PasskeyKeyStorage: AnyObject {
    func loadCachedPRFResult() throws -> CachedPRFResult?
    func saveCachedPRFResult(_ result: CachedPRFResult) throws
    func loadLocalCredentialId() throws -> String?
    func saveLocalCredentialId(_ credentialId: String) throws
    func clear() throws
}

@MainActor
public final class MemoryPasskeyKeyStorage: PasskeyKeyStorage {
    private var cachedResult: CachedPRFResult?
    private var localCredentialId: String?

    public init() {}

    public func loadCachedPRFResult() throws -> CachedPRFResult? {
        cachedResult
    }

    public func saveCachedPRFResult(_ result: CachedPRFResult) throws {
        cachedResult = result
    }

    public func loadLocalCredentialId() throws -> String? {
        localCredentialId
    }

    public func saveLocalCredentialId(_ credentialId: String) throws {
        localCredentialId = credentialId
    }

    public func clear() throws {
        cachedResult = nil
        localCredentialId = nil
    }
}

@MainActor
public final class KeychainPasskeyKeyStorage: PasskeyKeyStorage {
    private let service: String
    private let account: String
    private let localCredentialIdKey: String
    private let userDefaults: UserDefaults
    private let decodeCachedRecord: ((Data) throws -> CachedPRFResult)?

    /// `decodeCachedRecord` is an optional read-side hook for hosts
    /// migrating from a pre-kit cache format: when the stored payload is
    /// not a canonical `CachedPRFResult`, the hook decodes it instead of
    /// failing the load. Writes always use the canonical encoding, so
    /// migrated entries converge on the current format after the next
    /// successful ceremony. The hook must throw for payloads it cannot
    /// decode; the manager additionally rejects any result whose profile
    /// does not match its own.
    public init(
        service: String,
        account: String,
        localCredentialIdKey: String,
        userDefaults: UserDefaults = .standard,
        decodeCachedRecord: ((Data) throws -> CachedPRFResult)? = nil
    ) {
        self.service = service
        self.account = account
        self.localCredentialIdKey = localCredentialIdKey
        self.userDefaults = userDefaults
        self.decodeCachedRecord = decodeCachedRecord
    }

    public func loadCachedPRFResult() throws -> CachedPRFResult? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var value: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else {
            throw storageError(status)
        }
        return try decodeStoredRecord(data)
    }

    func decodeStoredRecord(_ data: Data) throws -> CachedPRFResult {
        do {
            return try JSONDecoder().decode(CachedPRFResult.self, from: data)
        } catch let canonicalError {
            guard let decodeCachedRecord else { throw canonicalError }
            return try decodeCachedRecord(data)
        }
    }

    public func saveCachedPRFResult(_ result: CachedPRFResult) throws {
        let data = try JSONEncoder().encode(result)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw storageError(updateStatus)
        }

        var query = baseQuery
        attributes.forEach { query[$0.key] = $0.value }
        let addStatus = SecItemAdd(query as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let retryStatus = SecItemUpdate(
                baseQuery as CFDictionary,
                attributes as CFDictionary
            )
            guard retryStatus == errSecSuccess else {
                throw storageError(retryStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw storageError(addStatus)
        }
    }

    public func loadLocalCredentialId() throws -> String? {
        userDefaults.string(forKey: localCredentialIdKey)
    }

    public func saveLocalCredentialId(_ credentialId: String) throws {
        userDefaults.set(credentialId, forKey: localCredentialIdKey)
    }

    public func clear() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw storageError(status)
        }
        userDefaults.removeObject(forKey: localCredentialIdKey)
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }

    private func storageError(_ status: OSStatus) -> NSError {
        NSError(
            domain: NSOSStatusErrorDomain,
            code: Int(status),
            userInfo: [NSLocalizedDescriptionKey: SecCopyErrorMessageString(status, nil) ?? "Storage failed" as CFString]
        )
    }
}
