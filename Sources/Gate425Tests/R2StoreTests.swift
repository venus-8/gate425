import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

struct R2StoreTests {
    // MARK: - Credential

    @Test func credentialJSONRoundTrip() throws {
        let secret = R2Fixture.secret("parent-secret-value")
        let credential = try R2Credential(
            accessKeyId: "  AKIAEXAMPLE  ",
            secretAccessKey: secret,
            alias: "  tg_pets_v2  "
        )
        #expect(credential.accessKeyId == "AKIAEXAMPLE")
        #expect(credential.alias == "tg_pets_v2")

        let blob = try credential.serialize()
        defer { blob.wipe() }
        let restored = try R2Credential.deserialize(blob)
        defer { restored.wipeSecret() }
        #expect(restored.accessKeyId == "AKIAEXAMPLE")
        #expect(restored.alias == "tg_pets_v2")
        #expect(restored.secretAccessKey.hasSameBytes(as: R2Fixture.secret("parent-secret-value")))
    }

    @Test func descriptionRedactsSecretAndAccessKeyId() throws {
        let credential = try R2Credential(
            accessKeyId: "AKIA-MUST-NOT-APPEAR",
            secretAccessKey: R2Fixture.secret("SECRET-MUST-NOT-APPEAR"),
            alias: "alias"
        )
        let described = String(describing: credential)
        let debugged = String(reflecting: credential)
        #expect(!described.contains("SECRET-MUST-NOT-APPEAR"))
        #expect(!debugged.contains("SECRET-MUST-NOT-APPEAR"))
        #expect(!described.contains("AKIA-MUST-NOT-APPEAR"))
        #expect(!debugged.contains("AKIA-MUST-NOT-APPEAR"))
        #expect(described.contains("<redacted>"))
    }

    @Test func emptyFieldsRefused() throws {
        #expect(throws: R2Credential.ValidationError.emptyAccessKeyId) {
            _ = try R2Credential(
                accessKeyId: "  ",
                secretAccessKey: R2Fixture.secret("sec"),
                alias: "alias"
            )
        }
        #expect(throws: R2Credential.ValidationError.emptyAlias) {
            _ = try R2Credential(
                accessKeyId: "id",
                secretAccessKey: R2Fixture.secret("sec"),
                alias: "   "
            )
        }
    }

    // MARK: - Record / store

    @Test func recordDecodeRefusesMismatchedKeychainAccount() throws {
        let id = UUID()
        let valid = R2ProfileRecord(
            id: id,
            alias: "tg_pets_v2",
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(valid)) as! [String: Any]
        object["keychainAccount"] = "r2-profile.deadbeef"
        let data = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(R2ProfileRecord.self, from: data)
        }
    }

    @Test func resolveCases() throws {
        let suite = "gate425-r2-store-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let store = R2ProfileStore(defaults: defaults)

        #expect(store.resolve(nil) == .notConfigured)
        #expect(store.resolve("missing") == .unknown)

        let a = R2Fixture.record(alias: "Alpha")
        store.upsert(a)
        #expect(store.resolve(nil) == .found(a))
        #expect(store.resolve(a.id.uuidString) == .found(a))
        #expect(store.resolve("alpha") == .found(a))

        let b = R2Fixture.record(alias: "Beta")
        store.upsert(b)
        #expect(store.resolve(nil) == .ambiguous)
        #expect(store.resolve("beta") == .found(b))
        #expect(store.resolve("nope") == .unknown)

        store.remove(id: a.id)
        store.remove(id: b.id)
        #expect(store.profiles().isEmpty)
    }

    @Test func policyFixtureCarriesR2MinutesCeiling() {
        let doc = PolicyLoader.load(data: Data("""
        {
          "version": 2,
          "grant": { "default_ttl_hours": 4, "max_ttl_hours": 24, "elevation_ttl_hours": 1, "max_r2_ttl_minutes": 720 },
          "normal": { "contents": "write" }
        }
        """.utf8))
        #expect(doc.grant.maxR2TTLMinutes == 720)
    }

    @Test func minutesDefaultClampAndMissingKey() {
        #expect(R2CredentialMinutes.stored(0, policyCeiling: 720) == 15)
        #expect(R2CredentialMinutes.stored(-3, policyCeiling: 720) == 15)
        #expect(R2CredentialMinutes.stored(1, policyCeiling: 720) == 1)
        #expect(R2CredentialMinutes.stored(720, policyCeiling: 720) == 720)
        #expect(R2CredentialMinutes.stored(900, policyCeiling: 720) == 720)
        #expect(R2CredentialMinutes.stored(100, policyCeiling: 60) == 60)
        let suite = "gate425-r2-minutes-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        #expect(R2CredentialMinutes.load(from: defaults, policyCeiling: 720) == 15)
        defaults.set(30, forKey: R2CredentialMinutes.minutesKey)
        #expect(R2CredentialMinutes.loadSeconds(from: defaults, policyCeilingSeconds: 43_200) == 1_800)
        #expect(defaults.integer(forKey: R2CredentialMinutes.minutesKey) == 30)
        R2CredentialMinutes.save(30, to: defaults, policyCeiling: 720)
        #expect(defaults.integer(forKey: R2CredentialMinutes.secondsKey) == 1_800)
        #expect(R2CredentialMinutes.loadSeconds(from: defaults, policyCeilingSeconds: 43_200) == 1_800)
        R2CredentialMinutes.saveSeconds(1_007, to: defaults, policyCeilingSeconds: 43_200)
        #expect(defaults.integer(forKey: R2CredentialMinutes.minutesKey) == 30)
        #expect(R2CredentialMinutes.loadSeconds(from: defaults, policyCeilingSeconds: 43_200) == 1_007)
        R2CredentialMinutes.save(999, to: defaults, policyCeiling: 720)
        #expect(defaults.integer(forKey: R2CredentialMinutes.secondsKey) == 43_200)
    }

    @Test func secretSourceRoundTrip() throws {
        let keyStore = InfisicalMemoryKeyStore()
        let source = KeychainR2SecretSource(store: keyStore)
        let id = UUID()
        let record = R2ProfileRecord(
            id: id,
            alias: "shown",
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date()
        )
        let credential = try R2Credential(
            accessKeyId: "AKIAREAL",
            secretAccessKey: R2Fixture.secret("csecret"),
            alias: "shown"
        )
        try source.store(credential, for: record)
        let loaded = try source.load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.accessKeyId == "AKIAREAL")
        #expect(loaded.secretAccessKey.hasSameBytes(as: R2Fixture.secret("csecret")))
        try source.remove(for: record)
        #expect(keyStore.accounts.isEmpty)
    }
}

enum R2Fixture {
    static func secret(_ text: String) -> SecretBytes {
        var data = Data(text.utf8)
        return SecretBytes.consuming(&data)
    }

    static func record(alias: String) -> R2ProfileRecord {
        let id = UUID()
        return R2ProfileRecord(
            id: id,
            alias: alias,
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }

    static func credential(
        accessKeyId: String = "AKIAFIXTURE",
        secret: String = "fixture-parent-secret",
        alias: String = "fixture_alias"
    ) throws -> R2Credential {
        try R2Credential(
            accessKeyId: accessKeyId,
            secretAccessKey: Self.secret(secret),
            alias: alias
        )
    }
}
