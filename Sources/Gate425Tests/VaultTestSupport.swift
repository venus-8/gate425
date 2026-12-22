import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

final class CallCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func increment() { lock.withLock { count += 1 } }
}

/// Biometric items by account. Records every read, so a test sees which items an unlock opened.
final class MemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var loads: [String] = []
    /// The one stored item; `nil` when none (or several) are stored.
    var stored: Data? { lock.withLock { items.count == 1 ? items.values.first : nil } }
    var accounts: Set<String> { lock.withLock { Set(items.keys) } }
    var loadCalls: Int { lock.withLock { loads.count } }
    var loadedAccounts: [String] { lock.withLock { loads } }
    func stored(account: String) -> Data? { lock.withLock { items[account] } }
    /// Puts an item in place as an earlier build left it (no vault call).
    func seed(_ data: Data, account: String) { lock.withLock { items[account] = data } }

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization? = nil) throws {
        let copy = pkcs1DER.withUnsafeBytes { Data($0) }
        lock.withLock { items[account] = copy }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        try lock.withLock {
            loads.append(account)
            guard let item = items[account] else { throw VaultError.notConfigured }
            return item.withUnsafeBytes { SecretBytes(copying: $0) }
        }
    }

    func delete(account: String) throws { lock.withLock { items[account] = nil } }
    func exists(account: String) throws -> Bool { lock.withLock { items[account] != nil } }
}

/// A `Vault` over an in-memory store and a throwaway UserDefaults suite, plus an importer factory.
@MainActor
struct VaultRig {
    let biometricStore: MemoryKeyStore
    let defaults: UserDefaults
    let configStore: VaultConfigStore
    let vault: Vault
    let biometry: Bool
    let endAllCount = CallCounter()
    let biometricConfirmations = CallCounter()

    /// `prepare` runs on the empty defaults and store before the vault exists (an earlier build's
    /// state, for the migration).
    init(
        biometry: Bool,
        clock: @escaping @Sendable () -> Date = { Date() },
        prepare: (UserDefaults, MemoryKeyStore) -> Void = { _, _ in }
    ) {
        let suite = "gate425-vault-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let biometricStore = MemoryKeyStore()
        prepare(defaults, biometricStore)
        self.biometricStore = biometricStore
        self.defaults = defaults
        configStore = VaultConfigStore(defaults: defaults)
        self.biometry = biometry
        vault = Vault(
            store: biometricStore, configStore: configStore,
            biometryAvailable: { biometry }, clock: clock
        )
    }

    func importer() -> GitHubKeyImporter {
        let biometry = self.biometry
        let endAll = endAllCount
        let confirmations = biometricConfirmations
        return GitHubKeyImporter(
            vault: vault,
            biometryAvailable: { biometry },
            confirmWithBiometry: {
                confirmations.increment()
                return VaultAuthorization(context: LAContext())
            },
            endAllGrants: { endAll.increment() }
        )
    }
}

enum KeyFixture {
    static let rsa2048: Data = {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)!
        return SecKeyCopyExternalRepresentation(key, &error)! as Data
    }()

    static func secret(_ data: Data) -> SecretBytes {
        data.withUnsafeBytes { SecretBytes(copying: $0) }
    }

    static func pemSecret() -> SecretBytes {
        let body = rsa2048.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let text = "-----BEGIN RSA PRIVATE KEY-----\n\(body)\n-----END RSA PRIVATE KEY-----\n"
        return secret(Data(text.utf8))
    }

    static func verify(message: String, signature: Data) -> Bool {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        let privateKey = SecKeyCreateWithData(rsa2048 as CFData, attributes as CFDictionary, nil)!
        let publicKey = SecKeyCopyPublicKey(privateKey)!
        return SecKeyVerifySignature(
            publicKey, .rsaSignatureMessagePKCS1v15SHA256, Data(message.utf8) as CFData, signature as CFData, nil
        )
    }

    static func base64URLDecode(_ text: String) -> Data? {
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while standard.count % 4 != 0 { standard += "=" }
        return Data(base64Encoded: standard)
    }

    static func base64URLDecodeString(_ text: String) -> String? {
        base64URLDecode(text).map { String(decoding: $0, as: UTF8.self) }
    }
}
