import Foundation
import LocalAuthentication
import Security

/// Where the phone-sealed box of a GitHub App key rests, one item per App, addressed by
/// the account its `GitHubAppRecord` names. A protocol so the vault is tested against an
/// in-memory fake. The box is ciphertext: opening it needs K, which only the paired phone releases
/// after Face ID.
protocol SealedKeyStore: Sendable {
    /// Replaces any box stored under `account`. Never prompts.
    func store(sealed: Data, account: String) throws
    /// `notConfigured` when nothing is stored under `account`. Never prompts.
    func load(account: String) throws -> Data
    /// Succeeds when there is nothing to delete.
    func delete(account: String) throws
    func exists(account: String) throws -> Bool
}

/// The data-protection keychain items that hold sealed boxes.
///
/// Same service and access group as `KeychainKeyStore`, the account from the App's record.
/// `WhenUnlockedThisDeviceOnly` (unreadable while the Mac is locked, not in backups or migration),
/// not synchronizable, no biometric ACL: a Mac in this mode has no biometry to bind to, and the
/// item is ciphertext. Any process that can read it still needs the phone's Face ID for K
///
struct KeychainSealedKeyStore: SealedKeyStore {
    static let service = KeychainKeyStore.service

    private let accessGroup: @Sendable () -> String?

    init(accessGroup: @escaping @Sendable () -> String? = { KeychainKeyStore.entitledAccessGroup() }) {
        self.accessGroup = accessGroup
    }

    private func resolvedAccessGroup() throws -> String {
        guard let group = accessGroup() else { throw VaultError.missingEntitlement }
        return group
    }

    /// The item a call for `account` addresses. Static and pure so its shape is asserted without
    /// a keychain.
    static func baseQuery(accessGroup: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func store(sealed: Data, account: String) throws {
        let group = try resolvedAccessGroup()
        try delete(account: account)
        var query = Self.baseQuery(accessGroup: group, account: account)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecValueData as String] = sealed
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainKeyStore.mapped(status: status) }
    }

    func load(account: String) throws -> Data {
        var query = Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let silent = LAContext()
        silent.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = silent
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw KeychainKeyStore.mapped(status: status) }
        guard let data = result as? Data, !data.isEmpty else { throw VaultError.keychain(errSecInternalError) }
        return data
    }

    func delete(account: String) throws {
        let status = SecItemDelete(Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainKeyStore.mapped(status: status) }
    }

    func exists(account: String) throws -> Bool {
        var query = Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw KeychainKeyStore.mapped(status: status)
        }
    }
}
