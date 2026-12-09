import Foundation
import Security

/// Where the gate keeps the Macs it trusts as relays. Same keychain attributes as
/// `PairedApproverStore`.
@MainActor
protocol PairedRelayStoring: AnyObject {
    func load() -> [PairedRelay]
    /// `false` when the list could not be persisted.
    func save(_ relays: [PairedRelay]) -> Bool
}

/// The list as one JSON generic-password item in the data-protection keychain, this device only.
@MainActor
final class KeychainPairedRelayStore: PairedRelayStoring {
    static let service = "app.gate425.paired-relays"
    private let account = "list"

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

    func load() -> [PairedRelay] {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return []
        }
        guard let list = try? JSONDecoder().decode([PairedRelay].self, from: data) else {
            return []
        }
        return list
    }

    func save(_ relays: [PairedRelay]) -> Bool {
        guard let data = try? JSONEncoder().encode(relays) else { return false }
        SecItemDelete(baseQuery as CFDictionary)
        guard !relays.isEmpty else { return true }
        var query = baseQuery
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }
}

/// For tests and previews.
@MainActor
final class InMemoryPairedRelayStore: PairedRelayStoring {
    private(set) var relays: [PairedRelay]

    init(relays: [PairedRelay] = []) { self.relays = relays }

    func load() -> [PairedRelay] { relays }

    func save(_ relays: [PairedRelay]) -> Bool {
        self.relays = relays
        return true
    }
}
