import Foundation
import LocalAuthentication
import Security

/// Where the PKCS#1 DER of a GitHub App key rests, one item per App, addressed by the account its
/// `GitHubAppRecord` names. A protocol so the vault's logic is tested against an in-memory
/// fake: the real store needs a signed build with the keychain entitlement.
protocol KeyStore: Sendable {
    /// Inserts a new item. Replacing an existing item requires the caller’s evaluated context. Never prompts.
    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization?) throws
    /// Reads the key with `authorization`'s already-evaluated `LAContext`. Never prompts: a
    /// context that does not satisfy the item's ACL fails with `authorizationRequired`.
    /// `notConfigured` when no key is stored under `account`.
    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes
    /// Succeeds when there is nothing to delete.
    func delete(account: String) throws
    /// Whether a key is stored under `account`, without reading it and without any authentication UI.
    func exists(account: String) throws -> Bool
}

/// The data-protection keychain items that hold the keys, one per App: service
/// `app.gate425.vault`, the account from the App's record (`GitHubAppRecord.keychainAccount`).
/// Every item has the same attributes and ACL. Each App's item carries its own ACL; one
/// Touch-ID-evaluated context passed to `load` for several accounts opens each of them without a
/// further sheet (from Apple's `kSecUseAuthenticationContext` documentation, not yet checked on a
/// signed build).
///
/// - Generic password, `kSecUseDataProtectionKeychain`: on macOS `kSecAttrAccessible` (and so
///   *WhenUnlocked* / *ThisDeviceOnly*) is enforced only in that keychain (`SecItem.h`).
/// - `SecAccessControl(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet)`:
///   unreadable while the Mac is locked, excluded from backups and migration, and readable only
///   with biometry from the set enrolled at import. `.biometryCurrentSet`, not `.biometryAny`:
///   enrolling a new finger needs only the login password, and `.biometryAny` would let that
///   finger open the item. Not `.userPresence`: the login password is not an authorizer
/// (owner, 2026-11-27).
/// - `kSecAttrSynchronizable: false`, spelled out rather than left to a default.
/// - Access group `<team>.app.gate425`, read from this binary's own `keychain-access-groups`
///   entitlement, so the item is scoped to binaries signed by the team with that entitlement.
///   The biometric ACL, not the group, is what keeps a team-signed binary an agent could build
/// from reading it.
struct KeychainKeyStore: KeyStore {
    static let service = "app.gate425.vault"

    private let accessGroup: @Sendable () -> String?

    typealias Query = [String: Any]
    private let addItem: @Sendable (Query) -> OSStatus
    private let updateItem: @Sendable (Query, Query) -> OSStatus
    private let deleteItem: @Sendable (Query) -> OSStatus

    init(
        accessGroup: @escaping @Sendable () -> String? = { KeychainKeyStore.entitledAccessGroup() },
        add: @escaping @Sendable (Query) -> OSStatus = { SecItemAdd($0 as CFDictionary, nil) },
        update: @escaping @Sendable (Query, Query) -> OSStatus = { SecItemUpdate($0 as CFDictionary, $1 as CFDictionary) },
        delete: @escaping @Sendable (Query) -> OSStatus = { SecItemDelete($0 as CFDictionary) }
    ) {
        self.accessGroup = accessGroup
        self.addItem = add
        self.updateItem = update
        self.deleteItem = delete
    }

    // MARK: - Access group

    /// The `<team>.app.gate425` entry of this process's `keychain-access-groups` entitlement, or
    /// `nil` (an unsigned build has no entitlements).
    static func entitledAccessGroup() -> String? {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil),
              let groups = value as? [String]
        else { return nil }
        return groups.first(where: isGate425AccessGroup)
    }

    /// `^[A-Z0-9]{10}\.app\.gate425$`: a team identifier prefix and this app's group.
    static func isGate425AccessGroup(_ group: String) -> Bool {
        let suffix = ".app.gate425"
        guard group.hasSuffix(suffix) else { return false }
        let team = group.utf8.dropLast(suffix.utf8.count)
        return team.count == 10 && team.allSatisfy { (0x41...0x5A).contains($0) || (0x30...0x39).contains($0) }
    }

    private func resolvedAccessGroup() throws -> String {
        guard let group = accessGroup() else { throw VaultError.missingEntitlement }
        return group
    }

    // MARK: - Queries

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

    static func makeAccessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &error
        ) else {
            error?.release()
            throw VaultError.noBiometry
        }
        return access
    }

    // MARK: - KeyStore

    func store(pkcs1DER der: SecretBytes, account: String, authorization: VaultAuthorization? = nil) throws {
        let group = try resolvedAccessGroup()
        let access = try Self.makeAccessControl()

        let value = der.makeCFData()
        defer { SecretBytes.wipe(value) }
        var query = Self.baseQuery(accessGroup: group, account: account)
        // `kSecAttrAccessControl` carries the accessibility; adding `kSecAttrAccessible` as well
        // fails with `errSecParam`.
        query[kSecAttrAccessControl as String] = access
        query[kSecValueData as String] = value
        var status = addItem(query)
        if status == errSecDuplicateItem {
            // Keep the existing ACL and bytes together on failure. Never delete and re-add
            // an inaccessible item, even if the enrolled biometric set has changed.
            guard let authorization, !authorization.isInvalidated else { throw VaultError.authorizationRequired }
            let context = authorization.context
            context.interactionNotAllowed = true
            var match = Self.baseQuery(accessGroup: group, account: account)
            match[kSecUseAuthenticationContext as String] = context
            status = updateItem(match, [kSecValueData as String: value])
        }
        guard status == errSecSuccess else { throw Self.mapped(status: status) }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        let context = authorization.context
        // The vault never raises a sheet of its own: only a context the Authorizer already
        // evaluated can open the item. Unlike, combining this with the evaluated
        // context is safe here because no status from this read ever deletes the item.
        context.interactionNotAllowed = true
        var query = Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw Self.mapped(status: status) }
        guard let data = result, CFGetTypeID(data) == CFDataGetTypeID() else {
            throw VaultError.keychain(errSecInternalError)
        }
        // This `CFData` is Security's immutable allocation: it is copied into a buffer this module
        // zeroes, and the `CFData` itself is released unzeroed when `result` goes out of scope.
        let cfData = data as! CFData
        let length = CFDataGetLength(cfData)
        guard length > 0, let bytes = CFDataGetBytePtr(cfData) else { throw VaultError.keychain(errSecInternalError) }
        return SecretBytes(copying: UnsafeRawBufferPointer(start: bytes, count: length))
    }

    func delete(account: String) throws {
        let status = deleteItem(Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account))
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Self.mapped(status: status) }
    }

    func exists(account: String) throws -> Bool {
        var query = Self.baseQuery(accessGroup: try resolvedAccessGroup(), account: account)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let silent = LAContext()
        silent.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = silent
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess, errSecInteractionNotAllowed: return true
        case errSecItemNotFound: return false
        default: throw Self.mapped(status: status)
        }
    }

    // MARK: - Status mapping

    /// Pure, so it is tested without a keychain. `errSecInteractionNotAllowed` is what an ACL item
    /// answers when the context could only be satisfied with UI (not evaluated, or the biometry
    /// set changed); `errSecMissingEntitlement` is an unsigned build.
    static func mapped(status: OSStatus) -> VaultError {
        switch status {
        case errSecItemNotFound: .notConfigured
        case errSecUserCanceled: .cancelled
        case errSecAuthFailed, errSecInteractionNotAllowed: .authorizationRequired
        case errSecMissingEntitlement: .missingEntitlement
        default: .keychain(status)
        }
    }
}
