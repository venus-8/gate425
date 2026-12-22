import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

@MainActor
struct InfisicalIdentityImporterTests {
    @Test func badHostRefusedBeforeTouchID() async {
        let rig = InfisicalImportRig()
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: InfisicalHost.ParseError.notHTTPS) {
            try await rig.importer().importIdentity(
                host: "http://app.infisical.com",
                clientId: "cid",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.identityStore.identities().isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func emptyClientIdRefusedBeforeTouchID() async {
        let rig = InfisicalImportRig()
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: InfisicalCredential.ValidationError.emptyClientId) {
            try await rig.importer().importIdentity(
                host: InfisicalIdentityImporter.defaultHost,
                clientId: "  ",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func emptyClientSecretRefusedBeforeTouchID() async {
        let rig = InfisicalImportRig()
        var emptyData = Data()
        let secret = SecretBytes.consuming(&emptyData)
        await #expect(throws: InfisicalCredential.ValidationError.emptyClientSecret) {
            try await rig.importer().importIdentity(
                host: InfisicalIdentityImporter.defaultHost,
                clientId: "cid",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func noBiometryThrowsAndStoresNothing() async {
        let rig = InfisicalImportRig(biometry: false)
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer().importIdentity(
                host: InfisicalIdentityImporter.defaultHost,
                clientId: "cid",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.identityStore.identities().isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func touchIDDeniedStoresNothing() async {
        let rig = InfisicalImportRig(approveBiometry: false)
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: VaultError.cancelled) {
            try await rig.importer().importIdentity(
                host: InfisicalIdentityImporter.defaultHost,
                clientId: "cid",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 1)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.identityStore.identities().isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func successStoresBlobAndUpsertsRecord() async throws {
        let rig = InfisicalImportRig()
        let secret = InfisicalFixture.secret("super-secret")
        let record = try await rig.importer().importIdentity(
            host: "https://app.infisical.com/",
            clientId: "  client-1  ",
            clientSecret: secret,
            organizationSlug: "  acme  ",
            alias: "  prod  "
        )
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 1)
        #expect(record.alias == "prod")
        #expect(record.displayHost == "https://app.infisical.com")
        #expect(record.keychainAccount == InfisicalIdentityRecord.keychainAccount(for: record.id))
        #expect(rig.identityStore.identities() == [record])
        #expect(rig.keyStore.accounts == [record.keychainAccount])
        #expect(rig.endGrantsCount == 0)

        let loaded = try KeychainInfisicalSecretSource(store: rig.keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.clientId == "client-1")
        #expect(loaded.organizationSlug == "acme")
        #expect(loaded.host.displayString == "https://app.infisical.com")
        #expect(loaded.alias == "prod")
        #expect(loaded.clientSecret.hasSameBytes(as: InfisicalFixture.secret("super-secret")))
    }

    @Test func defaultHostWhenBlank() async throws {
        let rig = InfisicalImportRig()
        let record = try await rig.importer().importIdentity(
            host: "  ",
            clientId: "cid",
            clientSecret: InfisicalFixture.secret("sec"),
            organizationSlug: nil,
            alias: nil
        )
        #expect(record.displayHost == "https://app.infisical.com")
    }

    @Test func revealReadsPersistedClientSecretUnderFreshTouchID() async throws {
        let rig = InfisicalImportRig()
        let record = try await rig.importer().importIdentity(
            host: InfisicalIdentityImporter.defaultHost,
            clientId: "client",
            clientSecret: InfisicalFixture.secret("saved-secret"),
            organizationSlug: nil,
            alias: "prod"
        )
        let value = try await rig.importer().revealClientSecret(id: record.id)
        #expect(value == "saved-secret")
        #expect(rig.biometricConfirmations == 2)
        let reread = try KeychainInfisicalSecretSource(store: rig.keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        #expect(!reread.clientSecret.isZeroed)
        reread.wipeSecret()
    }

    @Test func replaceKeepsIdOverwritesKeychainAndEndsGrants() async throws {
        let rig = InfisicalImportRig()
        let first = try await rig.importer().importIdentity(
            host: InfisicalIdentityImporter.defaultHost,
            clientId: "old-id",
            clientSecret: InfisicalFixture.secret("old-secret"),
            organizationSlug: nil,
            alias: "first"
        )
        #expect(rig.endGrantsCount == 0)

        let replaced = try await rig.importer().importIdentity(
            host: "https://self.example:8443/infisical",
            clientId: "new-id",
            clientSecret: InfisicalFixture.secret("new-secret"),
            organizationSlug: "org",
            alias: "second",
            replacing: first.id
        )
        #expect(replaced.id == first.id)
        #expect(replaced.keychainAccount == first.keychainAccount)
        #expect(replaced.alias == "second")
        #expect(replaced.displayHost == "https://self.example:8443/infisical")
        #expect(rig.identityStore.identities().count == 1)
        #expect(rig.identityStore.identities()[0].id == first.id)
        #expect(rig.keyStore.accounts == [first.keychainAccount])
        #expect(rig.endGrantsCount == 1)

        let loaded = try KeychainInfisicalSecretSource(store: rig.keyStore)
            .load(for: replaced, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.clientId == "new-id")
        #expect(loaded.alias == "second")
        #expect(loaded.clientSecret.hasSameBytes(as: InfisicalFixture.secret("new-secret")))
    }

    @Test func replaceUnknownIdRefusesBeforeStore() async {
        let rig = InfisicalImportRig()
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: VaultError.notConfigured) {
            try await rig.importer().importIdentity(
                host: InfisicalIdentityImporter.defaultHost,
                clientId: "cid",
                clientSecret: secret,
                organizationSlug: nil,
                alias: nil,
                replacing: UUID()
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsCount == 0)
    }

    @Test func replacementKeepsRulesWhenBlankAndAcceptsAnExplicitEmptyList() async throws {
        let rig = InfisicalImportRig()
        let rules = #"[{"project_id":"proj","environment":"prod","secret_path":"/app","secret_name":"TOKEN"}]"#
        let first = try await rig.importer().importIdentity(
            host: "", clientId: "old", clientSecret: InfisicalFixture.secret("old-secret"),
            organizationSlug: nil, alias: "source", allowedSecretsJSON: rules
        )
        let replaced = try await rig.importer().importIdentity(
            host: "", clientId: "new", clientSecret: InfisicalFixture.secret("new-secret"),
            organizationSlug: nil, alias: "source", replacing: first.id
        )
        let source = KeychainInfisicalSecretSource(store: rig.keyStore)
        let loaded = try source.load(for: replaced, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.allowedSecrets == [
            InfisicalSecretLocation(projectID: "proj", environment: "prod", secretPath: "/app", secretName: "TOKEN"),
        ])
        let blob = try loaded.serialize()
        defer { blob.wipe() }
        let stored = try blob.withUnsafeBytes { bytes in
            try JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any]
        }
        #expect(stored?["restrictedClientSecret"] != nil)
        #expect(stored?["clientSecret"] == nil)
        let locked = try await rig.importer().importIdentity(
            host: "", clientId: "new", clientSecret: InfisicalFixture.secret("new-secret"),
            organizationSlug: nil, alias: "source", allowedSecretsJSON: "[]", replacing: first.id
        )
        let reloaded = try source.load(for: locked, authorization: VaultAuthorization(context: LAContext()))
        defer { reloaded.wipeSecret() }
        #expect(reloaded.allowedSecrets == [])
        #expect(rig.endGrantsCount == 2)
    }

    @Test func malformedRuleIsRefusedBeforeTouchID() async {
        let rig = InfisicalImportRig()
        let secret = InfisicalFixture.secret("sec")
        await #expect(throws: InfisicalCredential.ValidationError.invalidAllowedSecrets) {
            try await rig.importer().importIdentity(
                host: "", clientId: "cid", clientSecret: secret, organizationSlug: nil, alias: nil,
                allowedSecretsJSON: #"[{"project_id":"proj","environment":"prod","secret_path":"/app/..","secret_name":"TOKEN"}]"#
            )
        }
        #expect(secret.isZeroed)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
    }
}

@MainActor
private final class InfisicalImportRig {
    let keyStore = InfisicalMemoryKeyStore()
    let identityStore: InfisicalIdentityStore
    let suiteName: String
    var biometry: Bool
    var approveBiometry: Bool
    private(set) var biometricConfirmations = 0
    private(set) var endGrantsCount = 0
    let fixedNow = Date(timeIntervalSince1970: 1_796_083_200)

    init(biometry: Bool = true, approveBiometry: Bool = true) {
        suiteName = "gate425-infisical-import-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        identityStore = InfisicalIdentityStore(defaults: defaults)
        self.biometry = biometry
        self.approveBiometry = approveBiometry
    }

    deinit {
        UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
    }

    func importer() -> InfisicalIdentityImporter {
        InfisicalIdentityImporter(
            secretSource: KeychainInfisicalSecretSource(store: keyStore),
            identityStore: identityStore,
            biometryAvailable: { [weak self] in self?.biometry ?? false },
            confirmWithBiometry: { [weak self] in
                guard let self else { return nil }
                self.biometricConfirmations += 1
                guard self.approveBiometry else { return nil }
                return VaultAuthorization(context: LAContext())
            },
            endIdentityGrants: { [weak self] in
                self?.endGrantsCount += 1
            },
            now: { [fixedNow] in fixedNow }
        )
    }
}
