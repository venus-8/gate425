import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

struct InfisicalStoreTests {
    // MARK: - Credential

    @Test func credentialJSONRoundTrip() throws {
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let secret = InfisicalFixture.secret("super-secret-value")
        let credential = try InfisicalCredential(
            host: host,
            clientId: "  client-1  ",
            clientSecret: secret,
            organizationSlug: "  acme  "
        )
        #expect(credential.clientId == "client-1")
        #expect(credential.organizationSlug == "acme")

        let blob = try credential.serialize()
        defer { blob.wipe() }
        let restored = try InfisicalCredential.deserialize(blob)
        defer { restored.wipeSecret() }
        #expect(restored.clientId == "client-1")
        #expect(restored.organizationSlug == "acme")
        #expect(restored.host.url.absoluteString == "https://app.infisical.com")
        #expect(restored.alias == nil)
        #expect(restored.clientSecret.hasSameBytes(as: InfisicalFixture.secret("super-secret-value")))
    }

    @Test func credentialAliasRoundTripAndMissingFieldIsNil() throws {
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let named = try InfisicalCredential(
            host: host,
            clientId: "id",
            clientSecret: InfisicalFixture.secret("sec"),
            organizationSlug: nil,
            alias: "  prod  "
        )
        #expect(named.alias == "prod")
        let namedBlob = try named.serialize()
        defer { namedBlob.wipe() }
        let namedRestored = try InfisicalCredential.deserialize(namedBlob)
        defer { namedRestored.wipeSecret() }
        #expect(namedRestored.alias == "prod")

        let empty = try InfisicalCredential(
            host: host,
            clientId: "id",
            clientSecret: InfisicalFixture.secret("sec"),
            organizationSlug: nil,
            alias: "   "
        )
        #expect(empty.alias == nil)

        let json = #"{"clientId":"id","clientSecret":"sec","host":"https://app.infisical.com"}"#
        var data = Data(json.utf8)
        let blob = SecretBytes.consuming(&data)
        defer { blob.wipe() }
        let restored = try InfisicalCredential.deserialize(blob)
        defer { restored.wipeSecret() }
        #expect(restored.alias == nil)
    }

    @Test func emptySlugBecomesNil() throws {
        let credential = try InfisicalCredential(
            host: try InfisicalHost.parse("https://app.infisical.com"),
            clientId: "id",
            clientSecret: InfisicalFixture.secret("sec"),
            organizationSlug: "   "
        )
        #expect(credential.organizationSlug == nil)
    }

    @Test func descriptionRedactsSecretAndToken() throws {
        let credential = try InfisicalCredential(
            host: try InfisicalHost.parse("https://app.infisical.com"),
            clientId: "id",
            clientSecret: InfisicalFixture.secret("MUST-NOT-APPEAR"),
            organizationSlug: nil
        )
        let described = String(describing: credential)
        let debugged = String(reflecting: credential)
        #expect(!described.contains("MUST-NOT-APPEAR"))
        #expect(!debugged.contains("MUST-NOT-APPEAR"))
        #expect(described.contains("<redacted>"))

        let token = InfisicalAccessToken(
            token: "TOKEN-MUST-NOT-APPEAR",
            expiresAt: Date(timeIntervalSince1970: 2),
            issuedAt: Date(timeIntervalSince1970: 1)
        )
        #expect(!String(describing: token).contains("TOKEN-MUST-NOT-APPEAR"))
        #expect(!String(reflecting: token).contains("TOKEN-MUST-NOT-APPEAR"))
        #expect(String(describing: token).contains("redacted"))
    }

    // MARK: - Record

    @Test func recordDecodeRefusesMismatchedKeychainAccount() throws {
        let id = UUID()
        let valid = InfisicalIdentityRecord(
            id: id,
            alias: nil,
            displayHost: "https://app.infisical.com",
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(valid)) as! [String: Any]
        object["keychainAccount"] = "infisical-identity.deadbeef"
        let data = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(InfisicalIdentityRecord.self, from: data)
        }
    }

    @Test func recordDecodeAcceptsMatchingAccount() throws {
        let id = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let record = InfisicalIdentityRecord(
            id: id,
            alias: "prod",
            displayHost: "https://app.infisical.com",
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(InfisicalIdentityRecord.self, from: data)
        #expect(decoded.id == id)
        #expect(decoded.alias == "prod")
        #expect(decoded.displayName == "prod")
        #expect(decoded.keychainAccount == "infisical-identity.aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        #expect(decoded.uidText == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    }

    // MARK: - Store resolve

    @Test func resolveCases() throws {
        let suite = "gate425-infisical-store-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let store = InfisicalIdentityStore(defaults: defaults)

        #expect(store.resolve(nil) == .notConfigured)
        #expect(store.resolve("missing") == .unknown)

        let a = InfisicalFixture.record(alias: "Alpha", host: "https://a.example")
        store.upsert(a)
        #expect(store.resolve(nil) == .found(a))
        #expect(store.resolve(a.id.uuidString) == .found(a))
        #expect(store.resolve(a.id.uuidString.uppercased()) == .found(a))
        #expect(store.resolve("alpha") == .found(a))
        #expect(store.resolve("ALPHA") == .found(a))

        let b = InfisicalFixture.record(alias: "Beta", host: "https://b.example")
        store.upsert(b)
        #expect(store.resolve(nil) == .ambiguous)
        #expect(store.resolve("beta") == .found(b))
        #expect(store.resolve("nope") == .unknown)

        let bare = InfisicalFixture.record(alias: nil, host: "https://bare.example")
        store.upsert(bare)
        #expect(store.resolve("https://bare.example") == .found(bare))
        store.remove(id: bare.id)

        store.remove(id: a.id)
        store.remove(id: b.id)
        #expect(store.identities().isEmpty)
        #expect(store.resolve(nil) == .notConfigured)
    }

    // MARK: - Secret source

    @Test func secretSourceRoundTripUsesBlobHost() throws {
        let keyStore = InfisicalMemoryKeyStore()
        let source = KeychainInfisicalSecretSource(store: keyStore)
        let id = UUID()
        let record = InfisicalIdentityRecord(
            id: id,
            alias: "shown",
            displayHost: "https://display-only.example",
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date()
        )
        let credential = try InfisicalCredential(
            host: try InfisicalHost.parse("https://real-login.example:8443/prefix"),
            clientId: "cid",
            clientSecret: InfisicalFixture.secret("csecret"),
            organizationSlug: "org"
        )
        try source.store(credential, for: record)
        let loaded = try source.load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.host.url.absoluteString == "https://real-login.example:8443/prefix")
        #expect(loaded.host.url.absoluteString != record.displayHost)
        #expect(loaded.clientId == "cid")
        #expect(loaded.organizationSlug == "org")
        #expect(loaded.clientSecret.hasSameBytes(as: InfisicalFixture.secret("csecret")))
        #expect(keyStore.accounts == [record.keychainAccount])

        try source.remove(for: record)
        #expect(keyStore.accounts.isEmpty)
    }
}

enum InfisicalFixture {
    static func secret(_ text: String) -> SecretBytes {
        var data = Data(text.utf8)
        return SecretBytes.consuming(&data)
    }

    static func record(alias: String?, host: String) -> InfisicalIdentityRecord {
        let id = UUID()
        return InfisicalIdentityRecord(
            id: id,
            alias: alias,
            displayHost: host,
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }
}

final class InfisicalMemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var writeCountStorage = 0

    var accounts: Set<String> { lock.withLock { Set(items.keys) } }
    var writeCount: Int { lock.withLock { writeCountStorage } }

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization? = nil) throws {
        let copy = pkcs1DER.withUnsafeBytes { Data($0) }
        lock.withLock {
            items[account] = copy
            writeCountStorage += 1
        }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        try lock.withLock {
            guard let item = items[account] else { throw VaultError.notConfigured }
            return item.withUnsafeBytes { SecretBytes(copying: $0) }
        }
    }

    func delete(account: String) throws {
        lock.withLock { items[account] = nil }
    }

    func exists(account: String) throws -> Bool {
        lock.withLock { items[account] != nil }
    }
}
