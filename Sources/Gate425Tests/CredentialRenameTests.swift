import Foundation
import LocalAuthentication
import Security
import Testing
@testable import Gate425

/// Rename of an Infisical identity, Kubernetes cluster or wallet: the alias moves in the sealed
/// blob and the UserDefaults record together, under one Touch ID, with the secret untouched.
@MainActor
struct CredentialRenameTests {
    @Test func failedWalletRenameLeavesAliasAndMnemonicReadable() async throws {
        let suite = "wallet-rename-\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let rows = WalletStore(defaults: defaults)
        let store = RenameKeyStore()
        let source = KeychainWalletSecretSource(store: store)
        let importer = WalletImporter(
            secretSource: source, walletStore: rows, biometryAvailable: { true },
            confirmWithBiometry: { VaultAuthorization(context: LAContext()) }, endWalletGrants: {}
        )
        let record = try await importer.importWallet(alias: "original", phrase: WalletTests.abandonPhrase)
        store.failStores = true
        await #expect(throws: VaultError.keychain(errSecIO)) {
            try await importer.renameWallet(id: record.id, alias: "replacement")
        }
        #expect(rows.wallets() == [record])
        let loaded = try source.load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.alias == record.alias)
        #expect(loaded.mnemonic.hasSameBytes(as: InfisicalFixture.secret(WalletTests.abandonPhrase)))
    }

    // MARK: - Infisical

    @Test func infisicalRenameUpdatesBlobAndRecord() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        let renamed = try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "  staging  ")

        #expect(renamed.alias == "staging")
        #expect(renamed.id == seeded.id)
        #expect(renamed.displayHost == seeded.displayHost)
        #expect(renamed.importedAt == seeded.importedAt)
        #expect(rig.identityStore.identities() == [renamed])
        #expect(rig.confirmations == 1)

        let loaded = try rig.loadIdentity(renamed)
        defer { loaded.wipeSecret() }
        #expect(loaded.alias == "staging")
        #expect(loaded.clientId == "client-1")
        #expect(loaded.organizationSlug == "acme")
        #expect(loaded.host.displayString == renamed.displayHost)
        #expect(loaded.clientSecret.hasSameBytes(as: InfisicalFixture.secret("rename-secret")))
        #expect(rig.keyStore.accounts == [renamed.keychainAccount])
    }

    @Test func infisicalRenameWithEmptyAliasClearsIt() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        let renamed = try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "   ")
        #expect(renamed.alias == nil)
        #expect(renamed.displayName == seeded.displayHost)
        #expect(rig.identityStore.identities() == [renamed])
        let loaded = try rig.loadIdentity(renamed)
        defer { loaded.wipeSecret() }
        #expect(loaded.alias == nil)
        #expect(loaded.clientSecret.hasSameBytes(as: InfisicalFixture.secret("rename-secret")))
    }

    @Test func infisicalSameAliasIsNoOpWithoutTouchID() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        let writes = rig.keyStore.storeCount
        let result = try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: " prod ")
        #expect(result == seeded)
        #expect(rig.confirmations == 0)
        #expect(rig.keyStore.storeCount == writes)
    }

    @Test func infisicalCollisionIsRefusedBeforeTouchID() async throws {
        let rig = RenameRig()
        let prod = try rig.seedIdentity(alias: "prod")
        let staging = try rig.seedIdentity(alias: "staging")
        let writes = rig.keyStore.storeCount

        // Case-insensitive, like `resolve`.
        await #expect(throws: CredentialRenameError.aliasInUse) {
            try await rig.infisicalImporter().renameIdentity(id: staging.id, alias: "PROD")
        }
        // Another record's id is a selector too.
        await #expect(throws: CredentialRenameError.aliasInUse) {
            try await rig.infisicalImporter().renameIdentity(id: staging.id, alias: prod.id.uuidString.lowercased())
        }
        #expect(rig.confirmations == 0)
        #expect(rig.keyStore.storeCount == writes)
        #expect(rig.identityStore.identities().map(\.alias) == ["prod", "staging"])
        let blob = try rig.loadIdentity(staging)
        defer { blob.wipeSecret() }
        #expect(blob.alias == "staging")
    }

    @Test func infisicalClearingAliasOntoAnotherUnaliasedHostIsRefused() async throws {
        let rig = RenameRig()
        _ = try rig.seedIdentity(alias: nil)
        let other = try rig.seedIdentity(alias: "prod")
        await #expect(throws: CredentialRenameError.aliasInUse) {
            try await rig.infisicalImporter().renameIdentity(id: other.id, alias: nil)
        }
        #expect(rig.confirmations == 0)
    }

    @Test func infisicalRenameKeepsCaseOnlyChangeOfOwnAlias() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        let renamed = try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "Prod")
        #expect(renamed.alias == "Prod")
    }

    @Test func infisicalInvalidAliasIsRefusedBeforeTouchID() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        await #expect(throws: VaultError.invalidConfig) {
            try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "a\nb")
        }
        #expect(rig.confirmations == 0)
    }

    @Test func infisicalUnknownIdentityIsNotConfigured() async {
        let rig = RenameRig()
        await #expect(throws: VaultError.notConfigured) {
            try await rig.infisicalImporter().renameIdentity(id: UUID(), alias: "x")
        }
        #expect(rig.confirmations == 0)
    }

    @Test func infisicalTouchIDDeniedChangesNothing() async throws {
        let rig = RenameRig(approve: false)
        let seeded = try rig.seedIdentity(alias: "prod")
        let writes = rig.keyStore.storeCount
        await #expect(throws: VaultError.cancelled) {
            try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "staging")
        }
        #expect(rig.confirmations == 1)
        #expect(rig.keyStore.storeCount == writes)
        #expect(rig.identityStore.identities() == [seeded])
        let blob = try rig.loadIdentity(seeded)
        defer { blob.wipeSecret() }
        #expect(blob.alias == "prod")
    }

    @Test func infisicalNoBiometryChangesNothing() async throws {
        let rig = RenameRig(biometry: false)
        let seeded = try rig.seedIdentity(alias: "prod")
        await #expect(throws: VaultError.noBiometry) {
            try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "staging")
        }
        #expect(rig.confirmations == 0)
        #expect(rig.identityStore.identities() == [seeded])
    }

    @Test func infisicalRecordStaysWhenBlobWriteFails() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        rig.keyStore.failStores = true
        await #expect(throws: VaultError.keychain(errSecIO)) {
            try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "staging")
        }
        #expect(rig.identityStore.identities() == [seeded])
        rig.keyStore.failStores = false
        let blob = try rig.loadIdentity(seeded)
        defer { blob.wipeSecret() }
        #expect(blob.alias == "prod")
    }

    @Test func infisicalBlobReadFailureLeavesRecordUntouched() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        try rig.keyStore.delete(account: seeded.keychainAccount)
        await #expect(throws: VaultError.notConfigured) {
            try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "staging")
        }
        #expect(rig.identityStore.identities() == [seeded])
    }

    /// The point of writing the blob: after a rename the broker's blob-versus-sheet alias check
    /// passes. A record-only edit (what an agent can do to UserDefaults) is still denied.
    @Test func brokerAliasCheckPassesAfterInfisicalRename() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedIdentity(alias: "prod")
        let renamed = try await rig.infisicalImporter().renameIdentity(id: seeded.id, alias: "staging")
        let store = rig.identityStore
        let source = KeychainInfisicalSecretSource(store: rig.keyStore)

        let h = BrokerHarness(
            identities: { @Sendable in store.identities() },
            infisicalSource: source
        )
        let issued = await h.infisical(identity: renamed.id.uuidString)
        #expect(issued.failure == nil)
        #expect(h.authorizer.requests.first?.infisicalAlias == "staging")
        #expect(h.authorizer.requests.first?.loginTitleOwner == "Infisical · staging")
        #expect(h.infisicalMinters.all.count == 1)

        // Control: only the record changes, the blob keeps "staging".
        var edited = renamed
        edited.alias = "prod"
        store.upsert(edited)
        let h2 = BrokerHarness(
            identities: { @Sendable in store.identities() },
            infisicalSource: source
        )
        let denied = await h2.infisical(identity: renamed.id.uuidString)
        #expect(denied.failure?.code == .denied)
        #expect(h2.infisicalMinters.all.isEmpty)
    }

    // MARK: - Kubernetes

    @Test func kubernetesRenameUpdatesBlobAndRecord() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedCluster(alias: "prod")
        let renamed = try await rig.clusterImporter().rename(id: seeded.id, alias: "  staging  ")

        #expect(renamed.alias == "staging")
        #expect(renamed.id == seeded.id)
        #expect(renamed.serverHost == seeded.serverHost)
        #expect(renamed.namespace == seeded.namespace)
        #expect(renamed.serviceAccount == seeded.serviceAccount)
        #expect(rig.clusterStore.clusters() == [renamed])
        #expect(rig.confirmations == 1)

        let loaded = try rig.loadCluster(renamed)
        defer { loaded.wipeSecret() }
        #expect(loaded.alias == "staging")
        #expect(loaded.namespace == seeded.namespace)
        #expect(loaded.serviceAccount == seeded.serviceAccount)
        #expect(loaded.server.serverHost == seeded.serverHost)
        #expect(loaded.caPEM == KubernetesFixtures.pemData(KubernetesFixtures.caPEM))
        guard case .bearer(let token) = loaded.master else {
            Issue.record("master changed kind")
            return
        }
        #expect(token.hasSameBytes(as: KubernetesFixtures.secret(RenameRig.clusterToken)))
        #expect(rig.keyStore.accounts == [renamed.keychainAccount])
    }

    @Test func kubernetesSameAliasIsNoOpWithoutTouchID() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedCluster(alias: "prod")
        let writes = rig.keyStore.storeCount
        let result = try await rig.clusterImporter().rename(id: seeded.id, alias: " prod ")
        #expect(result == seeded)
        #expect(rig.confirmations == 0)
        #expect(rig.keyStore.storeCount == writes)
    }

    @Test func kubernetesEmptyAliasIsRefusedBeforeTouchID() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedCluster(alias: "prod")
        await #expect(throws: KubernetesCredential.ValidationError.emptyAlias) {
            try await rig.clusterImporter().rename(id: seeded.id, alias: "   ")
        }
        await #expect(throws: VaultError.invalidConfig) {
            try await rig.clusterImporter().rename(id: seeded.id, alias: "a\tb")
        }
        #expect(rig.confirmations == 0)
        #expect(rig.clusterStore.clusters() == [seeded])
    }

    @Test func kubernetesCollisionIsRefusedBeforeTouchID() async throws {
        let rig = RenameRig()
        let prod = try rig.seedCluster(alias: "prod")
        let staging = try rig.seedCluster(alias: "staging")
        let writes = rig.keyStore.storeCount

        await #expect(throws: CredentialRenameError.aliasInUse) {
            try await rig.clusterImporter().rename(id: staging.id, alias: "PROD")
        }
        await #expect(throws: CredentialRenameError.aliasInUse) {
            try await rig.clusterImporter().rename(id: staging.id, alias: prod.id.uuidString)
        }
        #expect(rig.confirmations == 0)
        #expect(rig.keyStore.storeCount == writes)
        #expect(rig.clusterStore.clusters().map(\.alias) == ["prod", "staging"])
    }

    @Test func kubernetesTouchIDDeniedChangesNothing() async throws {
        let rig = RenameRig(approve: false)
        let seeded = try rig.seedCluster(alias: "prod")
        let writes = rig.keyStore.storeCount
        await #expect(throws: VaultError.cancelled) {
            try await rig.clusterImporter().rename(id: seeded.id, alias: "staging")
        }
        #expect(rig.confirmations == 1)
        #expect(rig.keyStore.storeCount == writes)
        #expect(rig.clusterStore.clusters() == [seeded])
        let blob = try rig.loadCluster(seeded)
        defer { blob.wipeSecret() }
        #expect(blob.alias == "prod")
    }

    @Test func kubernetesRecordStaysWhenBlobWriteFails() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedCluster(alias: "prod")
        rig.keyStore.failStores = true
        await #expect(throws: VaultError.keychain(errSecIO)) {
            try await rig.clusterImporter().rename(id: seeded.id, alias: "staging")
        }
        #expect(rig.clusterStore.clusters() == [seeded])
        rig.keyStore.failStores = false
        let blob = try rig.loadCluster(seeded)
        defer { blob.wipeSecret() }
        #expect(blob.alias == "prod")
    }

    @Test func kubernetesUnknownClusterIsNotConfigured() async {
        let rig = RenameRig()
        await #expect(throws: VaultError.notConfigured) {
            try await rig.clusterImporter().rename(id: UUID(), alias: "x")
        }
        #expect(rig.confirmations == 0)
    }

    @Test func brokerAliasCheckPassesAfterKubernetesRename() async throws {
        let rig = RenameRig()
        let seeded = try rig.seedCluster(alias: "prod")
        let renamed = try await rig.clusterImporter().rename(id: seeded.id, alias: "staging")
        let store = rig.clusterStore
        let source = KeychainKubernetesSecretSource(store: rig.keyStore)

        let h = BrokerHarness(
            clusters: { @Sendable in store.clusters() },
            kubernetesSource: source
        )
        let issued = await h.kubernetes(cluster: renamed.id.uuidString)
        #expect(issued.failure == nil)
        #expect(h.authorizer.requests.first?.kubernetesAlias == "staging")
        #expect(h.authorizer.requests.first?.loginTitleOwner == "Kubernetes · staging")
        #expect(h.kubernetesMinters.all.count == 1)

        // Control: only the record changes, the blob keeps "staging".
        var edited = renamed
        edited.alias = "prod"
        store.upsert(edited)
        let h2 = BrokerHarness(
            clusters: { @Sendable in store.clusters() },
            kubernetesSource: source
        )
        let denied = await h2.kubernetes(cluster: renamed.id.uuidString)
        #expect(denied.failure?.code == .denied)
        #expect(h2.kubernetesMinters.all.isEmpty)
    }
}

// MARK: - Rig

/// Counts writes and can refuse them; otherwise the shared in-memory store.
private final class RenameKeyStore: KeyStore, @unchecked Sendable {
    private let inner = InfisicalMemoryKeyStore()
    private let lock = NSLock()
    private var failing = false
    private var writes = 0

    var failStores: Bool {
        get { lock.withLock { failing } }
        set { lock.withLock { failing = newValue } }
    }

    var storeCount: Int { lock.withLock { writes } }
    var accounts: Set<String> { inner.accounts }

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization? = nil) throws {
        let refuse = lock.withLock { () -> Bool in
            if failing { return true }
            writes += 1
            return false
        }
        if refuse { throw VaultError.keychain(errSecIO) }
        try inner.store(pkcs1DER: pkcs1DER, account: account, authorization: authorization)
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        try inner.load(account: account, authorization: authorization)
    }

    func delete(account: String) throws { try inner.delete(account: account) }
    func exists(account: String) throws -> Bool { try inner.exists(account: account) }
}

@MainActor
private final class RenameRig {
    static let clusterToken = "eyJrename.cluster.master.TOKEN"

    let keyStore = RenameKeyStore()
    let identityStore: InfisicalIdentityStore
    let clusterStore: KubernetesClusterStore
    private let suiteName: String
    private let approve: Bool
    private let biometry: Bool
    private(set) var confirmations = 0

    init(approve: Bool = true, biometry: Bool = true) {
        suiteName = "gate425-rename-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        identityStore = InfisicalIdentityStore(defaults: defaults)
        clusterStore = KubernetesClusterStore(defaults: defaults)
        self.approve = approve
        self.biometry = biometry
    }

    deinit {
        UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
    }

    private func confirm() -> VaultAuthorization? {
        confirmations += 1
        return approve ? VaultAuthorization(context: LAContext()) : nil
    }

    func infisicalImporter() -> InfisicalIdentityImporter {
        InfisicalIdentityImporter(
            secretSource: KeychainInfisicalSecretSource(store: keyStore),
            identityStore: identityStore,
            biometryAvailable: { [biometry] in biometry },
            confirmWithBiometry: { [weak self] in self?.confirm() },
            endIdentityGrants: {}
        )
    }

    func clusterImporter() -> KubernetesClusterImporter {
        KubernetesClusterImporter(
            secretSource: KeychainKubernetesSecretSource(store: keyStore),
            clusterStore: clusterStore,
            biometryAvailable: { [biometry] in biometry },
            confirmWithBiometry: { [weak self] in self?.confirm() },
            endClusterGrants: { _ in },
            verifyTokenTarget: { _ in }
        )
    }

    /// An imported identity as the importer leaves it: blob in the keychain, record in defaults.
    func seedIdentity(alias: String?) throws -> InfisicalIdentityRecord {
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let id = UUID()
        let record = InfisicalIdentityRecord(
            id: id,
            alias: alias,
            displayHost: host.displayString,
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_796_083_200)
        )
        let credential = try InfisicalCredential(
            host: host,
            clientId: "client-1",
            clientSecret: InfisicalFixture.secret("rename-secret"),
            organizationSlug: "acme",
            alias: alias
        )
        defer { credential.wipeSecret() }
        try KeychainInfisicalSecretSource(store: keyStore).store(credential, for: record)
        identityStore.upsert(record)
        return record
    }

    func loadIdentity(_ record: InfisicalIdentityRecord) throws -> InfisicalCredential {
        try KeychainInfisicalSecretSource(store: keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
    }

    func seedCluster(alias: String) throws -> KubernetesClusterRecord {
        let id = UUID()
        let record = BrokerTests.clusterRecord(id, alias: alias)
        let credential = try FakeKubernetesSecretSource.credential(alias: alias, token: Self.clusterToken)
        defer { credential.wipeSecret() }
        try KeychainKubernetesSecretSource(store: keyStore).store(credential, for: record)
        clusterStore.upsert(record)
        return record
    }

    func loadCluster(_ record: KubernetesClusterRecord) throws -> KubernetesCredential {
        try KeychainKubernetesSecretSource(store: keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}
