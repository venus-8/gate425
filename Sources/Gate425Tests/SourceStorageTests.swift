// Fault injection for Settings writes and removals, without the system keychain.
import Foundation
import LocalAuthentication
import Security
import Testing
@testable import Gate425

@MainActor
struct SourceStorageTests {
    @Test func failedAddDoesNotDeleteExistingItem() throws {
        let items = TestItems()
        let old = Data([1]).withUnsafeBytes { SecretBytes(copying: $0) }
        let new = Data([2]).withUnsafeBytes { SecretBytes(copying: $0) }
        defer {
            old.wipe()
            new.wipe()
        }
        try items.store.store(pkcs1DER: old, account: "test")
        let first = try #require(items.item)
        items.failAdd = true
        #expect(throws: VaultError.keychain(errSecInternalError)) {
            try items.store.store(pkcs1DER: new, account: "test")
        }
        #expect(items.item?.protection === first.protection)
        #expect(items.item?.data == first.data)
    }

    @Test func duplicateWithoutLiveAuthorizationRefusesUpdate() throws {
        let items = TestItems()
        let data = Data([1]).withUnsafeBytes { SecretBytes(copying: $0) }
        defer { data.wipe() }
        try items.store.store(pkcs1DER: data, account: "test")
        let expired = VaultAuthorization(context: LAContext())
        expired.invalidate()
        for authorization in [nil, expired] {
            #expect(throws: VaultError.authorizationRequired) {
                try items.store.store(pkcs1DER: data, account: "test", authorization: authorization)
            }
        }
        #expect(items.updateContext == nil)
        #expect(items.item != nil)
    }

    @Test func failedKVEditPreservesCredentialProtectionAndRecord() async throws {
        let suite = "source-storage-\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let rows = KVSourceStore(defaults: defaults)
        let items = TestItems()
        var lastAuthorization: VaultAuthorization?
        let importer = KVSourceImporter(
            secretSource: KeychainKVSecretSource(store: items.store), sourceStore: rows,
            biometryAvailable: { true }, confirmWithBiometry: {
                lastAuthorization = VaultAuthorization(context: LAContext())
                return lastAuthorization
            }
        )
        let record = try await importer.importSource(name: "original", fields: [("OLD", "one")])
        let first = try #require(items.item)
        items.failWrite = true
        await #expect(throws: VaultError.keychain(errSecInternalError)) {
            try await importer.saveEdit(id: record.id, name: "replacement", fields: [("NEW", "two")], session: nil)
        }
        #expect(rows.sources() == [record])
        #expect(items.item?.protection === first.protection)
        #expect(items.item?.data == first.data)
        #expect(items.updateContext === lastAuthorization?.context)
        #expect(lastAuthorization?.isInvalidated == true)

        items.failWrite = false
        let saved = try await importer.saveEdit(id: record.id, name: "replacement", fields: [("NEW", "two")], session: nil)
        #expect(rows.sources() == [saved])
        #expect(saved.keyNames == ["NEW"])
        #expect(items.updateContext === lastAuthorization?.context)
        #expect(lastAuthorization?.isInvalidated == true)
        #expect(items.item?.protection === first.protection)
        #expect(items.item?.data != first.data)
    }

    enum Kind: CaseIterable { case infisical, kubernetes, kubernetesImporter, aws, wallet }

    @Test(arguments: Kind.allCases)
    func removalCanBeRetried(_ kind: Kind) async throws {
        let suite = "source-removal-\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let id = UUID()
        let items = TestItems()
        let account: String
        let present: () -> Bool
        let remove: () async throws -> Void
        var revocations = 0
        func revoke() async { revocations += 1 }
        switch kind {
        case .infisical:
            let rows = InfisicalIdentityStore(defaults: defaults)
            account = InfisicalIdentityRecord.keychainAccount(for: id)
            let row = InfisicalIdentityRecord(id: id, alias: "test", displayHost: "example.invalid", keychainAccount: account, importedAt: .now)
            rows.upsert(row)
            present = { rows.identities() == [row] }
            remove = { try await Gate425AppDelegate.removeInfisicalIdentity(id, defaults: defaults, store: items.store, endGrants: revoke) }
        case .kubernetes, .kubernetesImporter:
            let rows = KubernetesClusterStore(defaults: defaults)
            account = KubernetesClusterRecord.keychainAccount(for: id)
            let row = KubernetesClusterRecord(id: id, alias: "test", serverHost: "example.invalid", namespace: "test", serviceAccount: "test", keychainAccount: account, importedAt: .now)
            rows.upsert(row)
            present = { rows.clusters() == [row] }
            if kind == .kubernetesImporter {
                let importer = KubernetesClusterImporter(
                    secretSource: KeychainKubernetesSecretSource(store: items.store), clusterStore: rows,
                    biometryAvailable: { false }, confirmWithBiometry: { nil },
                    endClusterGrants: { _ in await revoke() }, verifyTokenTarget: { _ in }
                )
                remove = { try await importer.remove(id: id) }
            } else {
                remove = { try await Gate425AppDelegate.removeKubernetesCluster(id, defaults: defaults, store: items.store, endGrants: revoke) }
            }
        case .aws:
            let rows = R2ProfileStore(defaults: defaults)
            account = R2ProfileRecord.keychainAccount(for: id)
            let row = R2ProfileRecord(id: id, alias: "test", keychainAccount: account, importedAt: .now)
            rows.upsert(row)
            present = { rows.profiles() == [row] }
            remove = { try await Gate425AppDelegate.removeR2Profile(id, defaults: defaults, store: items.store, endGrants: revoke) }
        case .wallet:
            let rows = WalletStore(defaults: defaults)
            account = WalletRecord.keychainAccount(for: id)
            let row = WalletRecord(id: id, alias: "test", address: "0x" + String(repeating: "1", count: 40), keychainAccount: account, importedAt: .now)
            rows.upsert(row)
            present = { rows.wallets() == [row] }
            remove = { try await Gate425AppDelegate.removeWallet(id, defaults: defaults, store: items.store, endGrants: revoke) }
        }
        try #require(present())
        let data = Data([1]).withUnsafeBytes { SecretBytes(copying: $0) }
        defer { data.wipe() }
        try items.store.store(pkcs1DER: data, account: account)
        items.failDelete = true
        await #expect(throws: VaultError.keychain(errSecInternalError)) { try await remove() }
        #expect(present())
        #expect(items.item?.account == account)
        #expect(revocations == 1)
        items.failDelete = false
        try await remove()
        #expect(!present())
        #expect(items.item == nil)
        #expect(revocations == 2)
    }
}

/// One synthetic item per test, accessed synchronously by the main-actor importer.
private final class TestItems: @unchecked Sendable {
    struct Item {
        let account: String
        let protection: AnyObject
        var data: Data
    }
    var item: Item?
    var failAdd = false
    var updateContext: LAContext?
    var failWrite = false
    var failDelete = false

    var store: KeychainKeyStore {
        KeychainKeyStore(accessGroup: { "TEST000000.app.gate425" }, add: { query in
            if self.failAdd { return errSecInternalError }
            if self.item != nil { return errSecDuplicateItem }
            if self.failWrite { return errSecInternalError }
            guard let account = query[kSecAttrAccount as String] as? String,
                  let protection = query[kSecAttrAccessControl as String],
                  let data = query[kSecValueData as String] as? Data else { return errSecParam }
            self.item = Item(account: account, protection: protection as AnyObject, data: Data([UInt8](data)))
            return errSecSuccess
        }, update: { query, changes in
            self.updateContext = query[kSecUseAuthenticationContext as String] as? LAContext
            guard self.updateContext?.interactionNotAllowed == true,
                  self.item?.account == query[kSecAttrAccount as String] as? String,
                  changes.count == 1, let data = changes[kSecValueData as String] as? Data else { return errSecParam }
            if self.failWrite { return errSecInternalError }
            self.item?.data = Data([UInt8](data))
            return errSecSuccess
        }, delete: { query in
            guard let item = self.item, item.account == query[kSecAttrAccount as String] as? String else { return errSecItemNotFound }
            if self.failDelete { return errSecInternalError }
            self.item = nil
            return errSecSuccess
        })
    }
}
