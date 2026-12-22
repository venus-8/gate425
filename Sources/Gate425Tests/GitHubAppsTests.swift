import Foundation
import LocalAuthentication
import Security
import Testing
@testable import Gate425

/// Several GitHub Apps in the vault — the list, per-App keychain items, one Touch ID context
/// loading every biometric App, per-App JWTs, key metadata, the import route, and the migration
/// of the single App of before without any keychain read. In-memory stores (`VaultRig`).
@MainActor
struct GitHubAppsTests {
    nonisolated static let now = Date(timeIntervalSince1970: 1_800_000_000)

    // MARK: - Fingerprint

    /// Known answer from `openssl rsa -in key.pem -pubout -outform DER | openssl sha256 -binary |
    /// openssl base64` (GitHub's "Verifying private keys") on a throwaway 2048-bit key; only its
    /// public half is here.
    @Test func fingerprintIsWhatGitHubsOpenSSLCommandPrints() throws {
        let publicKey = try #require(Data(base64Encoded: Self.knownPublicKeyPKCS1))
        #expect(VaultKey.fingerprintSHA256(pkcs1PublicKey: publicKey) == "boDhMur+jMWW0GuiuFKPFL7jW03I+sQDHbFETd7q3Yc=")
    }

    // MARK: - List and import

    @Test func twoAppsAreListedInImportOrderEachWithItsOwnItem() async throws {
        let rig = VaultRig(biometry: true, clock: { Self.now })
        let first = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: "first", authorization: Self.touchID())
        let second = try await rig.vault.importKey(pem: Self.pem(Self.secondKey), appID: "22", alias: nil, authorization: Self.touchID())

        #expect(await rig.vault.apps() == [first, second])
        #expect(first.id != second.id)
        #expect(first.keychainAccount != second.keychainAccount)
        #expect(rig.biometricStore.accounts == [first.keychainAccount, second.keychainAccount])
        #expect(rig.biometricStore.stored(account: first.keychainAccount) == KeyFixture.rsa2048)
        #expect(rig.biometricStore.stored(account: second.keychainAccount) == Self.secondKey)
        #expect(second.alias == nil)
        #expect(second.displayName == "App 22")
        #expect(first.displayName == "first")
        #expect(await rig.vault.appsInOrder() == [first.id, second.id])
    }

    @Test func importRecordsTheKeysSizeFingerprintAndDate() async throws {
        let rig = VaultRig(biometry: true, clock: { Self.now })
        let record = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: nil, authorization: Self.touchID())
        #expect(record.keyBits == 2048)
        #expect(record.keyFingerprintSHA256 == Self.fingerprint(ofPrivate: KeyFixture.rsa2048))
        #expect(record.keyImportedAt == Self.now)
        #expect(rig.configStore.apps() == [record], "the metadata is saved with the record")
    }

    @Test func oneTouchIDContextLoadsEveryBiometricAppAndEachSignsAsItself() async throws {
        let rig = VaultRig(biometry: true, clock: { Self.now })
        let first = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: nil, authorization: Self.touchID())
        let second = try await rig.vault.importKey(pem: Self.pem(Self.secondKey), appID: "22", alias: nil, authorization: Self.touchID())
        #expect(await rig.vault.isKeyLoaded == false)
        let readsBefore = rig.biometricStore.loadCalls

        let authorization = Self.touchID()
        try await rig.vault.load(authorization: authorization)

        #expect(authorization.isInvalidated)
        #expect(Array(rig.biometricStore.loadedAccounts.dropFirst(readsBefore)) == [first.keychainAccount, second.keychainAccount])
        #expect(await rig.vault.isKeyLoaded)
        for (app, der) in [(first, KeyFixture.rsa2048), (second, Self.secondKey)] {
            let parts = try await rig.vault.appJWT(for: app.id).split(separator: ".").map(String.init)
            try #require(parts.count == 3)
            #expect(KeyFixture.base64URLDecodeString(parts[1]) == #"{"iat":1799999940,"exp":1800000540,"iss":"\#(app.appID)"}"#)
            let signature = try #require(KeyFixture.base64URLDecode(parts[2]))
            #expect(Self.verify(der: der, message: parts[0] + "." + parts[1], signature: signature), "\(app.appID)")
        }

        await rig.vault.drop()
        #expect(await rig.vault.isKeyLoaded == false)
        await #expect(throws: VaultError.keyNotLoaded) { try await rig.vault.appJWT(for: second.id) }
    }

    @Test func importingAnAppIDAlreadyListedRotatesThatAppsKey() async throws {
        let rig = VaultRig(biometry: true)
        let first = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: "a", authorization: Self.touchID())
        let other = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "22", alias: nil, authorization: Self.touchID())
        let rotated = try await rig.vault.importKey(pem: Self.pem(Self.secondKey), appID: "11", alias: "b", authorization: Self.touchID())

        #expect(rotated.id == first.id)
        #expect(rotated.alias == "b")
        #expect(await rig.vault.apps().map(\.id) == [first.id, other.id], "the list position is kept")
        #expect(rotated.keychainAccount != first.keychainAccount)
        #expect(rig.biometricStore.stored(account: first.keychainAccount) == nil)
        #expect(rig.biometricStore.stored(account: rotated.keychainAccount) == Self.secondKey)
        #expect(rig.biometricStore.accounts.count == 2)
    }

    @Test func replacingChecksTheTargetBeforeAnything() async throws {
        let rig = VaultRig(biometry: true)
        let first = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: nil, authorization: Self.touchID())
        _ = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "22", alias: nil, authorization: Self.touchID())

        let pem = KeyFixture.pemSecret()
        await #expect(throws: GitHubAppListError.duplicateAppID) {
            try await rig.vault.importKey(pem: pem, appID: "22", alias: nil, replacing: first.id, authorization: Self.touchID())
        }
        #expect(pem.isZeroed)
        await #expect(throws: GitHubAppListError.unknownApp) {
            try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "33", alias: nil, replacing: UUID(), authorization: Self.touchID())
        }

        let replaced = try await rig.vault.importKey(
            pem: Self.pem(Self.secondKey), appID: "33", alias: nil, replacing: first.id, authorization: Self.touchID()
        )
        #expect(replaced.id == first.id)
        #expect(await rig.vault.apps().map(\.appID) == ["33", "22"])
    }

    @Test func renameSetsAndClearsTheAliasOnly() async throws {
        let rig = VaultRig(biometry: true)
        let app = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: nil, authorization: Self.touchID())
        let named = try await rig.vault.renameApp(id: app.id, alias: "  work  ")
        #expect(named.alias == "work")
        #expect(await rig.vault.apps().first?.alias == "work")
        #expect(try await rig.vault.renameApp(id: app.id, alias: "").alias == nil)
        await #expect(throws: VaultError.invalidConfig) { try await rig.vault.renameApp(id: app.id, alias: "a\nb") }
        await #expect(throws: GitHubAppListError.unknownApp) { try await rig.vault.renameApp(id: UUID(), alias: "x") }
        var expected = app
        expected.alias = nil
        #expect(await rig.vault.apps() == [expected])
    }

    @Test func importsRejectNewAmbiguousSelectorsBeforeWritingAKey() async throws {
        let rig = VaultRig(biometry: true)
        let existing = try await rig.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "11", alias: "22", authorization: Self.touchID()
        )
        for (appID, alias) in [("33", "22"), ("33", "11"), ("22", "another")] {
            await #expect(throws: GitHubAppListError.ambiguousSelector) {
                try await rig.vault.checkImportTarget(appID: appID, alias: alias, replacing: nil)
            }
            let pem = KeyFixture.pemSecret()
            await #expect(throws: GitHubAppListError.ambiguousSelector) {
                try await rig.vault.importKey(pem: pem, appID: appID, alias: alias, authorization: Self.touchID())
            }
            #expect(pem.isZeroed)
        }
        #expect(await rig.vault.apps() == [existing])
        #expect(rig.biometricStore.accounts == [existing.keychainAccount])
    }

    @Test func renameRejectsNewConflictsAndRepairsExistingConflicts() async throws {
        let rig = VaultRig(biometry: true)
        let first = try await rig.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "11", alias: "shared", authorization: Self.touchID()
        )
        let other = try await rig.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "22", alias: "other", authorization: Self.touchID()
        )
        for alias in ["shared", "11"] {
            await #expect(throws: GitHubAppListError.ambiguousSelector) {
                try await rig.vault.renameApp(id: other.id, alias: alias)
            }
        }
        #expect(await rig.vault.apps() == [first, other])

        var legacy = other
        legacy.alias = first.alias
        rig.configStore.saveApps([first, legacy])
        #expect(await rig.vault.apps() == [first, legacy])
        let repaired = try await rig.vault.renameApp(id: legacy.id, alias: "22")
        #expect(repaired.alias == "22")
        #expect(await rig.vault.apps() == [first, repaired])
    }

    @Test func removeDeletesTheItemTheRecordAndTheLoadedKey() async throws {
        let rig = VaultRig(biometry: true)
        let first = try await rig.vault.importKey(pem: KeyFixture.pemSecret(), appID: "11", alias: nil, authorization: Self.touchID())
        let second = try await rig.vault.importKey(pem: Self.pem(Self.secondKey), appID: "22", alias: nil, authorization: Self.touchID())
        try await rig.vault.load(authorization: Self.touchID())

        try await rig.vault.removeApp(id: first.id)

        #expect(await rig.vault.apps() == [second])
        #expect(rig.biometricStore.accounts == [second.keychainAccount])
        await #expect(throws: VaultError.notConfigured) { try await rig.vault.appJWT(for: first.id) }
        #expect(await rig.vault.isKeyLoaded, "the remaining App stays loaded")
        await #expect(throws: GitHubAppListError.unknownApp) { try await rig.vault.removeApp(id: first.id) }
    }

    // MARK: - Import route

    @Test func touchIDMacImportsABiometricApp() async throws {
        let rig = VaultRig(biometry: true)
        try await rig.importer().importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        #expect(rig.biometricConfirmations.value == 1)
        #expect(rig.biometricStore.stored == KeyFixture.rsa2048)
        #expect(rig.configStore.apps().map(\.atRestMode) == [.biometric])
        #expect(rig.endAllCount.value == 1)
    }

    @Test func macWithoutTouchIDRefusesTheImportWithNoBiometry() async {
        let rig = VaultRig(biometry: false)
        let pem = KeyFixture.pemSecret()
        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer().importKey(pem: pem, appID: "7", alias: "app")
        }
        #expect(pem.isZeroed)
        #expect(rig.biometricStore.stored == nil)
        #expect(rig.biometricConfirmations.value == 0)
    }

    // MARK: - Migration

    @Test func theLegacyBiometricAppBecomesAppOneWithoutAKeychainRead() async throws {
        let rig = VaultRig(biometry: true, prepare: { defaults, store in
            Self.seedLegacy(defaults, appID: "1234567", slug: "app-one", mode: nil)
            store.seed(KeyFixture.rsa2048, account: GitHubAppRecord.legacyBiometricAccount)
        })

        let apps = await rig.vault.apps()
        try #require(apps.count == 1)
        let app = apps[0]
        #expect(app.appID == "1234567")
        #expect(app.alias == "app-one")
        #expect(app.atRestMode == .biometric)
        #expect(app.keychainAccount == "github-app-private-key")
        #expect(app.keyFingerprintSHA256 == nil)
        #expect(app.keyBits == nil)
        #expect(app.keyImportedAt == nil)
        #expect(rig.biometricStore.loadCalls == 0, "no key read at migration")
        #expect(rig.defaults.object(forKey: VaultConfigStore.legacyAppIDKey) == nil)
        #expect(rig.defaults.object(forKey: VaultConfigStore.legacySlugKey) == nil)
        #expect(rig.defaults.object(forKey: VaultConfigStore.legacyAtRestModeKey) == nil)
        #expect(await rig.vault.isConfigured())
        #expect(await rig.vault.isKeyLoaded == false)
        #expect(rig.biometricStore.loadCalls == 0, "configured read no key")

        // The first unlock reads the legacy item and fills the metadata.
        try await rig.vault.load(authorization: Self.touchID())
        #expect(rig.biometricStore.loadedAccounts == ["github-app-private-key"])
        let filled = try #require(await rig.vault.apps().first)
        #expect(filled.keyBits == 2048)
        #expect(filled.keyFingerprintSHA256 == Self.fingerprint(ofPrivate: KeyFixture.rsa2048))
        #expect(filled.keyImportedAt == nil)
        #expect(filled.id == app.id)
    }

    @Test func aLegacyAppOfAnUnknownAtRestModeIsNotMigrated() async throws {
        let rig = VaultRig(biometry: true, prepare: { defaults, _ in
            Self.seedLegacy(defaults, appID: "42", slug: "app", mode: "phone-sealed")
        })
        #expect(await rig.vault.apps().isEmpty)
        #expect(rig.biometricStore.loadCalls == 0)
    }

    @Test func migrationHappensOnceAndOnlyWhenAnAppWasConfigured() async throws {
        let fresh = VaultRig(biometry: true)
        #expect(await fresh.vault.apps().isEmpty)
        #expect(fresh.defaults.object(forKey: VaultConfigStore.appsKey) == nil, "nothing written without a legacy App")

        let rig = VaultRig(biometry: true, prepare: { defaults, _ in
            Self.seedLegacy(defaults, appID: "5", slug: nil, mode: nil)
        })
        let app = try #require(await rig.vault.apps().first)
        #expect(app.alias == nil, "the alias is optional")
        try await rig.vault.removeApp(id: app.id)
        // Legacy keys written again (an older build) do not resurrect an App into an emptied list.
        Self.seedLegacy(rig.defaults, appID: "6", slug: "x", mode: nil)
        #expect(await rig.vault.apps().isEmpty)
    }

    @Test func aRewrittenListKeepsOnlyWellFormedDistinctRecords() throws {
        let suite = "gate425-apps-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let store = VaultConfigStore(defaults: defaults)
        let good = GitHubAppRecord(id: UUID(), appID: "1", alias: "ok", atRestMode: .biometric, keychainAccount: "github-app-private-key.a")
        let badID = GitHubAppRecord(id: UUID(), appID: "1x", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.b")
        let foreignAccount = GitHubAppRecord(id: UUID(), appID: "2", alias: nil, atRestMode: .biometric, keychainAccount: "some-other-item")
        let sameAccount = GitHubAppRecord(id: UUID(), appID: "3", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.a")
        let sameAppID = GitHubAppRecord(id: UUID(), appID: "1", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.c")
        store.saveApps([good, badID, foreignAccount, sameAccount, sameAppID])
        #expect(store.apps() == [good])
    }

    @Test func aStoredRecordOfARetiredAtRestModeIsLeftOutAndRewrittenAwayByTheNextSave() throws {
        let suite = "gate425-apps-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let store = VaultConfigStore(defaults: defaults)
        let good = GitHubAppRecord(id: UUID(), appID: "1", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.a")
        let old = GitHubAppRecord(id: UUID(), appID: "2", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.b")
        let encoded = try JSONEncoder().encode([good, old])
        let retired = String(decoding: encoded, as: UTF8.self)
            .replacingOccurrences(of: "\"biometric\"", with: "\"phone-sealed\"")
        let parts = retired.components(separatedBy: "\"phone-sealed\"")
        // Only the second record carries the retired mode.
        let stored = parts[0] + "\"biometric\"" + parts[1] + "\"phone-sealed\"" + parts[2]
        defaults.set(Data(stored.utf8), forKey: VaultConfigStore.appsKey)

        #expect(store.apps() == [good])
        #expect(String(decoding: defaults.data(forKey: VaultConfigStore.appsKey) ?? Data(), as: UTF8.self).contains("phone-sealed"),
                "reading rewrites nothing")
        store.saveApps(store.apps())
        #expect(String(decoding: defaults.data(forKey: VaultConfigStore.appsKey) ?? Data(), as: UTF8.self).contains("phone-sealed") == false)
    }

    // MARK: - Fixtures

    /// The public half of the throwaway key behind the known fingerprint, PKCS#1 `RSAPublicKey` DER.
    static let knownPublicKeyPKCS1 =
        "MIIBCgKCAQEA4jvfK2u3Bec1Fh3Eh4VURW2Z0A83Rdx5Jhnzc8X8VBhe45AuEZhbvNRBIWPJRbcxus8HDbbb6tuyrbJqtQP3OoSeS0Ru/guTVzgv1CbVJl/X"
        + "udH1ZsyDm3b3sh+uESODXpERovYglb6q/TFwHqO9Y6Po1gWLGsfoHrANcpz0fuNfbhXPz3/x6BK97WqHcfzsIuLr0BuIasUVl8o/h0/HndfKR97rpQnys"
        + "McPFfdimnNmwD1+T/SWFtZfDrqHbyrsQfTwCJ8DBLMF5pCxI6LYcnxtOQjHotrqrCQ0J0/7j4YSX86r5ornhV7k14ugKDiQpNYSt4/dLNOcJpQfdeIT9QIDAQAB"

    /// A second key, distinct from `KeyFixture.rsa2048`.
    static let secondKey: Data = {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
        var error: Unmanaged<CFError>?
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)!
        return SecKeyCopyExternalRepresentation(key, &error)! as Data
    }()

    static func pem(_ der: Data) -> SecretBytes {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return KeyFixture.secret(Data("-----BEGIN RSA PRIVATE KEY-----\n\(body)\n-----END RSA PRIVATE KEY-----\n".utf8))
    }

    static func touchID() -> VaultAuthorization {
        VaultAuthorization(context: LAContext())
    }

    static func publicKey(ofPrivate der: Data) -> SecKey {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        return SecKeyCopyPublicKey(SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)!)!
    }

    static func fingerprint(ofPrivate der: Data) -> String {
        VaultKey.fingerprintSHA256(pkcs1PublicKey: SecKeyCopyExternalRepresentation(publicKey(ofPrivate: der), nil)! as Data)
    }

    static func verify(der: Data, message: String, signature: Data) -> Bool {
        SecKeyVerifySignature(
            publicKey(ofPrivate: der), .rsaSignatureMessagePKCS1v15SHA256, Data(message.utf8) as CFData, signature as CFData, nil
        )
    }

    /// The single-App defaults an earlier build wrote.
    static func seedLegacy(_ defaults: UserDefaults, appID: String, slug: String?, mode: String?) {
        defaults.set(appID, forKey: VaultConfigStore.legacyAppIDKey)
        if let slug { defaults.set(slug, forKey: VaultConfigStore.legacySlugKey) }
        if let mode { defaults.set(mode, forKey: VaultConfigStore.legacyAtRestModeKey) }
    }
}
