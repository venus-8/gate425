import Foundation
import Security

/// Where the Mac keeps the phones it trusts. Only public keys and display names;
/// nothing secret, but tampering would let an attacker add their own key, hence the keychain.
@MainActor
protocol PairedApproverStoring: AnyObject {
    func load() -> [PairedApprover]
    /// `false` when the list could not be persisted.
    func save(_ approvers: [PairedApprover]) -> Bool
}

/// The list as one JSON generic-password item in the data-protection keychain, this device only.
@MainActor
final class KeychainPairedApproverStore: PairedApproverStoring {
    static let service = "app.gate425.paired-approvers"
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

    func load() -> [PairedApprover] {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            // errSecItemNotFound is the normal "nothing paired yet"; anything else is a keychain fault.
            PhoneUnlockLog.logger.notice("pairing: list not read, OSStatus=\(status)")
            return []
        }
        guard let list = try? JSONDecoder().decode([PairedApprover].self, from: data) else {
            PhoneUnlockLog.logger.error("pairing: list unreadable, \(data.count) bytes did not decode")
            return []
        }
        PhoneUnlockLog.logger.notice("pairing: list read, phones=\(list.count)")
        return list
    }

    func save(_ approvers: [PairedApprover]) -> Bool {
        guard let data = try? JSONEncoder().encode(approvers) else { return false }
        SecItemDelete(baseQuery as CFDictionary)
        guard !approvers.isEmpty else { return true }
        var query = baseQuery
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }
}

/// For tests and previews.
@MainActor
final class InMemoryPairedApproverStore: PairedApproverStoring {
    private(set) var approvers: [PairedApprover]

    init(approvers: [PairedApprover] = []) { self.approvers = approvers }

    func load() -> [PairedApprover] { approvers }

    func save(_ approvers: [PairedApprover]) -> Bool {
        self.approvers = approvers
        return true
    }
}
