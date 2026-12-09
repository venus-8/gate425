import Foundation
import Security

/// Where the relay Mac keeps the one gate it trusts. Same keychain attributes as
/// `KeychainPairedRelayStore`.
@MainActor
protocol PairedGateServerStoring: AnyObject {
    func load() -> PairedGateServer?
    /// `false` when the item could not be persisted. Pass `nil` to delete (unpair).
    func save(_ server: PairedGateServer?) -> Bool
}

/// One JSON generic-password item in the data-protection keychain, this device only.
@MainActor
final class KeychainPairedGateServerStore: PairedGateServerStoring {
    static let service = "app.gate425.gate-server"
    private let account = "record"

    init() {}

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }

    func load() -> PairedGateServer? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return try? JSONDecoder().decode(PairedGateServer.self, from: data)
    }

    func save(_ server: PairedGateServer?) -> Bool {
        SecItemDelete(baseQuery as CFDictionary)
        guard let server else { return true }
        guard let data = try? JSONEncoder().encode(server) else { return false }
        var query = baseQuery
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }
}

/// For tests and previews.
@MainActor
final class InMemoryPairedGateServerStore: PairedGateServerStoring {
    private(set) var server: PairedGateServer?
    var failsSaves = false

    init(server: PairedGateServer? = nil) { self.server = server }

    func load() -> PairedGateServer? { server }

    func save(_ server: PairedGateServer?) -> Bool {
        guard !failsSaves else { return false }
        self.server = server
        return true
    }
}
