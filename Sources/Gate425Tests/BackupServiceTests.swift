import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

/// The keychain as the backup sees it, with the faults a real one can show.
private final class FaultyKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    /// Present, but a read fails (the biometry set changed, say).
    var unreadable: Set<String> = []
    /// Even the existence check fails.
    var uncheckable: Set<String> = []
    /// An insert fails.
    var refused: Set<String> = []
    private(set) var writes: [String] = []
    private(set) var deletes: [String] = []
    private(set) var loadContexts: [ObjectIdentifier] = []

    var snapshot: [String: Data] { lock.withLock { items } }
    func seed(_ data: Data, account: String) { lock.withLock { items[account] = data } }

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization?) throws {
        let data = pkcs1DER.withUnsafeBytes { Data($0) }
        try lock.withLock {
            guard !refused.contains(account) else { throw VaultError.keychain(errSecNotAvailable) }
            guard items[account] == nil || authorization != nil else { throw VaultError.authorizationRequired }
            writes.append(account)
            items[account] = data
        }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        try lock.withLock {
            loadContexts.append(ObjectIdentifier(authorization.context))
            guard !unreadable.contains(account) else { throw VaultError.authorizationRequired }
            guard let data = items[account] else { throw VaultError.notConfigured }
            return data.withUnsafeBytes { SecretBytes(copying: $0) }
        }
    }

    func delete(account: String) throws {
        lock.withLock {
            deletes.append(account)
            items[account] = nil
        }
    }

    func exists(account: String) throws -> Bool {
        try lock.withLock {
            guard !uncheckable.contains(account) else { throw VaultError.keychain(errSecNotAvailable) }
            return items[account] != nil
        }
    }

    func resetCounters() {
        lock.withLock {
            writes = []
            deletes = []
            loadContexts = []
        }
    }
}

/// One Mac: its keychain, its lists and its Touch ID.
@MainActor
private final class Machine {
    let keyStore = FaultyKeyStore()
    let suite = "gate425-backup-tests-\(UUID().uuidString)"
    let defaults: UserDefaults
    let vault: Vault
    var touchIDAnswers = true
    var hasBiometry = true
    var confirmations: [String] = []
    var endedGitHubGrants = 0
    var audit: [String] = []

    init() {
        defaults = UserDefaults(suiteName: suite)!
        vault = Vault(store: keyStore, configStore: VaultConfigStore(defaults: defaults), biometryAvailable: { true })
    }

    deinit { UserDefaults().removePersistentDomain(forName: suite) }

    var identities: InfisicalIdentityStore { InfisicalIdentityStore(defaults: defaults) }
    var clusters: KubernetesClusterStore { KubernetesClusterStore(defaults: defaults) }
    var profiles: R2ProfileStore { R2ProfileStore(defaults: defaults) }
    var sources: KVSourceStore { KVSourceStore(defaults: defaults) }
    var groups: SourceGroupSettingsStore { SourceGroupSettingsStore(defaults: defaults) }
    var marks: HighRiskSourceStore { HighRiskSourceStore(defaults: defaults) }

    var service: BackupService {
        var service = BackupService(
            keyStore: keyStore,
            vault: vault,
            identityStore: identities,
            clusterStore: clusters,
            profileStore: profiles,
            kvStore: sources,
            groupStore: groups,
            highRiskIDs: { self.marks.ids },
            markHighRisk: { self.marks.save(self.marks.ids.union([$0])) },
            biometryAvailable: { self.hasBiometry },
            confirmWithBiometry: { reason in
                self.confirmations.append(reason)
                return self.touchIDAnswers ? VaultAuthorization(context: LAContext()) : nil
            },
            endGitHubGrants: { self.endedGitHubGrants += 1 }
        )
        service.audit = { self.audit.append($0) }
        service.now = { Date(timeIntervalSince1970: 1_800_000_000) }
        return service
    }
}

/// The synthetic sources of every kind, put in place the way an import leaves them.
private struct Fixture {
    static let infisicalSecret = "synthetic-infisical-client-secret"
    static let clusterToken = "synthetic-cluster-bearer-token"
    static let awsSecret = "synthetic-aws-secret-access-key"
    static let awsSession = "synthetic-aws-session-token"
    static let kvValue = "synthetic-kv-value"
    private static let date = Date(timeIntervalSince1970: 1_700_000_000)

    let app: GitHubAppRecord
    let identity: InfisicalIdentityRecord
    let tokenCluster: KubernetesClusterRecord
    let certificateCluster: KubernetesClusterRecord
    let profile: R2ProfileRecord
    let source: KVSourceRecord

    var ids: [UUID] { [app.id, identity.id, tokenCluster.id, certificateCluster.id, profile.id, source.id] }
    var accounts: [String] {
        [
            app.keychainAccount, identity.keychainAccount, tokenCluster.keychainAccount,
            certificateCluster.keychainAccount, profile.keychainAccount, source.keychainAccount,
        ]
    }

    @MainActor
    static func install(on mac: Machine) async throws -> Fixture {
        let app = try await mac.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "12345", alias: "release-bot",
            authorization: VaultAuthorization(context: LAContext())
        )

        let identityID = UUID()
        let identity = InfisicalIdentityRecord(
            id: identityID, alias: "ci-identity", displayHost: "infisical.example.test",
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: identityID), importedAt: date
        )
        var secret = Data(infisicalSecret.utf8)
        try KeychainInfisicalSecretSource(store: mac.keyStore).store(
            InfisicalCredential(
                host: InfisicalHost.parse("https://infisical.example.test"), clientId: "synthetic-client",
                clientSecret: SecretBytes.consuming(&secret), organizationSlug: "org", alias: "ci-identity"
            ),
            for: identity, authorization: nil
        )
        mac.identities.upsert(identity)

        func cluster(_ alias: String, master: KubernetesCredential.Master) throws -> KubernetesClusterRecord {
            let id = UUID()
            let record = KubernetesClusterRecord(
                id: id, alias: alias, serverHost: "k8s.example.test", namespace: "agents",
                serviceAccount: "runner", keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
                importedAt: date
            )
            try KeychainKubernetesSecretSource(store: mac.keyStore).store(
                KubernetesCredential(
                    server: KubernetesHost.parse("https://k8s.example.test:6443"),
                    caPEM: Data(KubernetesFixtures.caPEM.utf8), namespace: "agents",
                    serviceAccount: "runner", alias: alias, master: master
                ),
                for: record, authorization: nil
            )
            mac.clusters.upsert(record)
            return record
        }
        var token = Data(clusterToken.utf8)
        let tokenCluster = try cluster("token-cluster", master: .bearer(SecretBytes.consuming(&token)))
        var key = Data(KubernetesFixtures.ecSEC1.utf8)
        let certificateCluster = try cluster(
            "certificate-cluster",
            master: .clientCertificate(
                certificatePEM: Data(KubernetesFixtures.leafPEM.utf8), keyPEM: SecretBytes.consuming(&key)
            )
        )

        let profileID = UUID()
        let profile = R2ProfileRecord(
            id: profileID, alias: "terraform-state", keychainAccount: R2ProfileRecord.keychainAccount(for: profileID),
            importedAt: date, accessKeyId: "SYNTHETICKEYID"
        )
        var awsKey = Data(awsSecret.utf8)
        try KeychainR2SecretSource(store: mac.keyStore).store(
            R2Credential(
                accessKeyId: "SYNTHETICKEYID", secretAccessKey: SecretBytes.consuming(&awsKey),
                alias: "terraform-state", sessionToken: awsSession
            ),
            for: profile, authorization: nil
        )
        mac.profiles.upsert(profile)

        let sourceID = UUID()
        let source = KVSourceRecord(
            id: sourceID, name: "cf-example", keyNames: ["API_TOKEN"],
            keychainAccount: KVSourceRecord.keychainAccount(for: sourceID), createdAt: date, updatedAt: date
        )
        try KeychainKVSecretSource(store: mac.keyStore).store(
            KVCredential(fields: ["API_TOKEN": kvValue]), for: source, authorization: nil
        )
        mac.sources.upsert(source)

        mac.marks.save([source.id, app.id])
        _ = mac.groups.save([SourceGroup(label: "terraform", risk: .ordinary, sourceIDs: [profile.id, identity.id])])
        mac.keyStore.resetCounters()
        return Fixture(
            app: app, identity: identity, tokenCluster: tokenCluster,
            certificateCluster: certificateCluster, profile: profile, source: source
        )
    }
}

@MainActor
struct BackupServiceTests {
    /// A filled Mac, its export, and the key parsed contents on request.
    private struct Exported {
        let origin: Machine
        let fixture: Fixture
        let export: BackupExport

        @MainActor
        func contents(on mac: Machine) throws -> BackupContents {
            try mac.service.open(file: export.file, recoveryKey: export.recoveryKey)
        }
    }

    private func exported() async throws -> Exported {
        let origin = Machine()
        let fixture = try await Fixture.install(on: origin)
        return Exported(origin: origin, fixture: fixture, export: try await origin.service.export())
    }

    /// A Mac that has the lists of `origin` and an empty keychain.
    private func copyLists(of origin: Machine, to mac: Machine) {
        for (key, value) in origin.defaults.persistentDomain(forName: origin.suite) ?? [:] {
            mac.defaults.set(value, forKey: key)
        }
    }

    @Test func exportReadsEveryItemUnderOneTouchID() async throws {
        let backup = try await exported()
        #expect(backup.export.included.map(\.id) == backup.fixture.ids)
        #expect(backup.export.omitted.isEmpty)
        #expect(backup.origin.confirmations == [BackupService.exportConfirmationTitle])
        #expect(backup.origin.keyStore.loadContexts.count == 6)
        #expect(Set(backup.origin.keyStore.loadContexts).count == 1)
        #expect(backup.origin.keyStore.writes.isEmpty)
    }

    @Test func aPasswordAppIsLeftOutAndDoesNotBreakTheExport() async throws {
        let mac = Machine()
        let fixture = try await Fixture.install(on: mac)
        let id = UUID()
        let password = GitHubAppRecord(
            id: id, appID: "999", alias: "mini-bot", atRestMode: .password,
            keychainAccount: GitHubAppRecord.keychainAccount(for: id)
        )
        VaultConfigStore(defaults: mac.defaults).upsert(password)
        mac.keyStore.seed(KeyFixture.rsa2048, account: password.keychainAccount)
        mac.keyStore.unreadable = [password.keychainAccount]
        mac.keyStore.resetCounters()

        let export = try await mac.service.export()

        #expect(export.included.map(\.id) == fixture.ids)
        #expect(export.omitted.map(\.item.id) == [password.id])
        #expect(export.omitted.map(\.reason) == [.passwordApproved])
        #expect(mac.keyStore.loadContexts.count == 6, "the password item is never read")
    }

    @Test func aPasswordSourceOfEveryKindIsLeftOut() async throws {
        let mac = Machine()
        let fixture = try await Fixture.install(on: mac)
        var identity = fixture.identity
        identity.atRestMode = .password
        mac.identities.upsert(identity)
        var cluster = fixture.tokenCluster
        cluster.atRestMode = .password
        mac.clusters.upsert(cluster)
        var profile = fixture.profile
        profile.atRestMode = .password
        mac.profiles.upsert(profile)
        var source = fixture.source
        source.atRestMode = .password
        mac.sources.upsert(source)
        let left = [identity.id, cluster.id, profile.id, source.id]
        mac.keyStore.unreadable = [
            identity.keychainAccount, cluster.keychainAccount, profile.keychainAccount, source.keychainAccount,
        ]

        let export = try await mac.service.export()

        #expect(export.included.map(\.id) == [fixture.app.id, fixture.certificateCluster.id])
        #expect(Set(export.omitted.map(\.item.id)) == Set(left))
        #expect(export.omitted.allSatisfy { $0.reason == .passwordApproved })
    }

    @Test func onlyPasswordAppsIsNothingToExportAndAsksForNoTouchID() async {
        let mac = Machine()
        let id = UUID()
        VaultConfigStore(defaults: mac.defaults).upsert(GitHubAppRecord(
            id: id, appID: "999", alias: nil, atRestMode: .password,
            keychainAccount: GitHubAppRecord.keychainAccount(for: id)
        ))
        await #expect(throws: BackupError.nothingToExport) { try await mac.service.export() }
        #expect(mac.confirmations.isEmpty)
    }

    @Test func restoreIntoAnEmptyMacGivesEqualSourcesThatWork() async throws {
        let backup = try await exported()
        let fixture = backup.fixture
        let mac = Machine()
        let contents = try backup.contents(on: mac)
        let preview = await mac.service.preview(contents)
        #expect(preview.map(\.plan) == Array(repeating: BackupPlan.add, count: 6))

        let report = try await mac.service.restore(contents)

        #expect(report.restored.map(\.id) == fixture.ids)
        #expect(report.skipped.isEmpty && report.failure == nil && report.notAttempted.isEmpty)
        #expect(mac.confirmations == [BackupService.restoreConfirmationTitle])
        #expect(mac.endedGitHubGrants == 1)
        #expect(await mac.vault.apps() == [fixture.app])
        #expect(mac.identities.identities() == [fixture.identity])
        #expect(mac.clusters.clusters() == [fixture.tokenCluster, fixture.certificateCluster])
        #expect(mac.profiles.profiles() == [fixture.profile])
        #expect(mac.sources.sources() == [fixture.source])
        #expect(mac.keyStore.snapshot == backup.origin.keyStore.snapshot)
        #expect(mac.marks.ids == [fixture.source.id, fixture.app.id])
        #expect(mac.groups.groups == backup.origin.groups.groups)
        #expect(report.restoredGroups == ["terraform"])

        // Each through the code that mints from it.
        let authorization = VaultAuthorization(context: LAContext())
        try await mac.vault.load(authorization: VaultAuthorization(context: LAContext()))
        let jwt = try await mac.vault.appJWT(for: fixture.app.id).split(separator: ".").map(String.init)
        let signature = try #require(KeyFixture.base64URLDecode(jwt[2]))
        #expect(KeyFixture.verify(message: "\(jwt[0]).\(jwt[1])", signature: signature))

        let identity = try KeychainInfisicalSecretSource(store: mac.keyStore)
            .load(for: fixture.identity, authorization: authorization)
        #expect(identity.clientSecret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == Fixture.infisicalSecret)
        #expect(identity.clientId == "synthetic-client" && identity.alias == "ci-identity")

        let kubernetes = KeychainKubernetesSecretSource(store: mac.keyStore)
        let bearer = try kubernetes.load(for: fixture.tokenCluster, authorization: authorization)
        guard case .bearer(let token) = bearer.master else { Issue.record("not a bearer master"); return }
        #expect(token.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == Fixture.clusterToken)
        let certificate = try kubernetes.load(for: fixture.certificateCluster, authorization: authorization)
        guard case .clientCertificate(_, let keyPEM) = certificate.master else { Issue.record("not a certificate master"); return }
        #expect(keyPEM.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == KubernetesFixtures.ecSEC1)

        let aws = try KeychainR2SecretSource(store: mac.keyStore).load(for: fixture.profile, authorization: authorization)
        #expect(aws.secretAccessKey.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == Fixture.awsSecret)
        #expect(aws.sessionToken == Fixture.awsSession)

        let kv = try KeychainKVSecretSource(store: mac.keyStore).load(for: fixture.source, authorization: authorization)
        #expect(kv.fields == ["API_TOKEN": Fixture.kvValue])
    }

    @Test func fileAndAuditHoldNoSecretNameOrRecoveryKey() async throws {
        let backup = try await exported()
        let parsed = try RecoveryKey.parse(backup.export.recoveryKey)
        let der = KeyFixture.rsa2048
        var needles: [Data] = [
            Fixture.infisicalSecret, Fixture.clusterToken, Fixture.awsSecret, Fixture.awsSession, Fixture.kvValue,
            "PRIVATE KEY", "synthetic", "release-bot", "cf-example", backup.export.recoveryKey,
            backup.export.recoveryKey.replacingOccurrences(of: "-", with: ""),
        ].map { Data($0.utf8) }
        needles.append(Data(Fixture.kvValue.utf8).base64EncodedData())
        needles.append(Data(der.dropFirst(64).prefix(32)))
        needles.append(parsed.bytes.withUnsafeBytes { Data($0) })
        for needle in needles {
            #expect(backup.export.file.range(of: needle) == nil)
        }
        let audit = backup.origin.audit.joined(separator: "\n")
        #expect(audit.contains("sources=6") && audit.contains("kv:\"cf-example\""))
        for secret in [Fixture.infisicalSecret, Fixture.clusterToken, Fixture.awsSecret, Fixture.kvValue, backup.export.recoveryKey] {
            #expect(!audit.contains(secret))
        }
    }

    @Test func twoExportsShareNoKeyOrSalt() async throws {
        let backup = try await exported()
        let second = try await backup.origin.service.export()
        #expect(second.recoveryKey != backup.export.recoveryKey)
        let header = BackupCrypto.headerByteCount
        #expect(second.file.prefix(header).suffix(32) != backup.export.file.prefix(header).suffix(32))
    }

    @Test func wrongKeyWritesNothing() async throws {
        let backup = try await exported()
        let mac = Machine()
        let other = try RecoveryKey.generate().text
        #expect(throws: BackupError.wrongKeyOrDamaged) {
            try mac.service.open(file: backup.export.file, recoveryKey: other)
        }
        #expect(mac.keyStore.writes.isEmpty && mac.confirmations.isEmpty)
        #expect(mac.sources.sources().isEmpty)
    }

    @Test func oneFlippedBitAnywhereIsRefused() async throws {
        let backup = try await exported()
        let mac = Machine()
        let file = backup.export.file
        let header = BackupCrypto.headerByteCount
        // Magic, version, salt, nonce, ciphertext, tag.
        for offset in [0, 14, 15, header - 1, header, header + 12, file.count / 2, file.count - 1] {
            var damaged = file
            damaged[offset] ^= 0x01
            #expect(throws: BackupError.self, "offset \(offset)") {
                try mac.service.open(file: damaged, recoveryKey: backup.export.recoveryKey)
            }
        }
        for damaged in [Data(file.dropLast()), file + Data([0]), Data(file.prefix(header)), Data()] {
            #expect(throws: BackupError.self) {
                try mac.service.open(file: damaged, recoveryKey: backup.export.recoveryKey)
            }
        }
        #expect(mac.keyStore.writes.isEmpty)
    }

    @Test func aNewerFormatIsNamed() throws {
        var file = Data(BackupCrypto.magic)
        file.append(2)
        file.append(Data(count: 100))
        #expect(throws: BackupError.unsupportedVersion(2)) { try BackupCrypto.checkHeader(file) }
    }

    @Test func aValidCipherAroundADamagedListIsRefused() throws {
        let key = try RecoveryKey.generate()
        var junk = Data([0, 0, 0, 9, 1, 2])
        let file = try BackupCrypto.seal(SecretBytes.consuming(&junk), with: key)
        #expect(throws: BackupError.damagedContents) {
            try Machine().service.open(file: file, recoveryKey: key.text)
        }
    }

    @Test func existingSourcesAreSkippedAndNotOverwritten() async throws {
        let backup = try await exported()
        let origin = backup.origin
        // Changed since the export: a restore must not take it back.
        var newer = Data(#"{"fields":{"API_TOKEN":"rotated-since"}}"#.utf8)
        origin.keyStore.seed(newer, account: backup.fixture.source.keychainAccount)
        let before = origin.keyStore.snapshot
        newer.removeAll()

        let report = try await origin.service.restore(backup.contents(on: origin))

        #expect(report.restored.isEmpty)
        #expect(report.skipped.map(\.reason) == Array(repeating: BackupSkipReason.alreadyHere, count: 6))
        #expect(origin.keyStore.snapshot == before)
        #expect(origin.keyStore.writes.isEmpty && origin.keyStore.deletes.isEmpty)
        #expect(report.skippedGroups.map(\.reason) == [.alreadyHere])
        #expect(origin.endedGitHubGrants == 0)
    }

    @Test func aListedSourceWithoutItsKeychainItemGetsItBack() async throws {
        let backup = try await exported()
        let mac = Machine()
        copyLists(of: backup.origin, to: mac)
        let contents = try backup.contents(on: mac)
        #expect(await mac.service.preview(contents).map(\.plan) == Array(repeating: BackupPlan.restoreKey, count: 6))

        let report = try await mac.service.restore(contents)

        #expect(report.restored.map(\.id) == backup.fixture.ids)
        #expect(mac.keyStore.snapshot == backup.origin.keyStore.snapshot)
        #expect(mac.sources.sources() == [backup.fixture.source])
        #expect(await mac.vault.apps().count == 1)
        #expect(mac.keyStore.deletes.isEmpty)
    }

    @Test func aListedSourceWhoseItemCannotBeReadIsNeverTouched() async throws {
        let backup = try await exported()
        let origin = backup.origin
        let before = origin.keyStore.snapshot
        origin.keyStore.unreadable = Set(backup.fixture.accounts)

        let report = try await origin.service.restore(backup.contents(on: origin))

        #expect(report.restored.isEmpty && report.failure == nil)
        #expect(report.skipped.map(\.reason) == Array(repeating: BackupSkipReason.alreadyHere, count: 6))
        #expect(origin.keyStore.snapshot == before)
        #expect(origin.keyStore.writes.isEmpty && origin.keyStore.deletes.isEmpty)
    }

    @Test func aSourceWhoseItemCannotBeCheckedIsSkipped() async throws {
        let backup = try await exported()
        let origin = backup.origin
        origin.keyStore.uncheckable = Set(backup.fixture.accounts)

        let report = try await origin.service.restore(backup.contents(on: origin))

        #expect(report.skipped.map(\.reason) == Array(repeating: BackupSkipReason.unreadableKey, count: 6))
        #expect(origin.keyStore.writes.isEmpty && origin.keyStore.deletes.isEmpty)
    }

    @Test func anUnlistedItemIsRelistedOnlyWhenItHoldsTheSameBytes() async throws {
        let backup = try await exported()
        let fixture = backup.fixture
        let items = backup.origin.keyStore.snapshot
        let mac = Machine()
        let same = fixture.source.keychainAccount
        let different = fixture.profile.keychainAccount
        let locked = fixture.identity.keychainAccount
        mac.keyStore.seed(try #require(items[same]), account: same)
        mac.keyStore.seed(Data("someone else's".utf8), account: different)
        mac.keyStore.seed(try #require(items[locked]), account: locked)
        mac.keyStore.unreadable = [locked]
        let contents = try backup.contents(on: mac)
        #expect(await mac.service.preview(contents).filter { $0.plan == .relist }.count == 3)

        let report = try await mac.service.restore(contents)

        #expect(report.skipped == [
            .init(item: BackupItem(.infisical(fixture.identity)), reason: .unreadableKey),
            .init(item: BackupItem(.aws(fixture.profile)), reason: .otherKeyInKeychain),
        ])
        #expect(mac.sources.sources() == [fixture.source])
        #expect(mac.profiles.profiles().isEmpty && mac.identities.identities().isEmpty)
        #expect(mac.keyStore.snapshot[different] == Data("someone else's".utf8))
        #expect(mac.keyStore.snapshot[locked] == items[locked])
        #expect(!mac.keyStore.writes.contains(same) && mac.keyStore.deletes.isEmpty)
    }

    @Test func aNameHeldByAnotherSourceIsSkipped() async throws {
        let backup = try await exported()
        let mac = Machine()
        let id = UUID()
        let mine = KVSourceRecord(
            id: id, name: "CF-Example", keyNames: ["OTHER"], keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: Date(), updatedAt: Date()
        )
        mac.sources.upsert(mine)
        _ = try await mac.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "999", alias: "release-bot",
            authorization: VaultAuthorization(context: LAContext())
        )

        let report = try await mac.service.restore(backup.contents(on: mac))

        #expect(report.skipped.map(\.item.kind) == [.github, .kv])
        #expect(report.skipped.allSatisfy { $0.reason == .nameTaken })
        #expect(mac.sources.sources() == [mine])
        #expect(report.restored.count == 4)
        #expect(mac.endedGitHubGrants == 0)
    }

    @Test func aFailurePartWayReportsWhatWasAndWasNotRestored() async throws {
        let backup = try await exported()
        let fixture = backup.fixture
        let mac = Machine()
        mac.keyStore.refused = [fixture.tokenCluster.keychainAccount]

        let report = try await mac.service.restore(backup.contents(on: mac))

        #expect(report.restored.map(\.id) == [fixture.app.id, fixture.identity.id])
        #expect(report.failure?.item.id == fixture.tokenCluster.id)
        #expect(report.notAttempted.map(\.id) == [fixture.certificateCluster.id, fixture.profile.id, fixture.source.id])
        #expect(report.groupsNotAttempted == ["terraform"])
        #expect(mac.clusters.clusters().isEmpty && mac.profiles.profiles().isEmpty && mac.sources.sources().isEmpty)
        #expect(mac.keyStore.snapshot.count == 2)
        #expect(mac.groups.groups.isEmpty)

        // The same file again finishes the job.
        mac.keyStore.refused = []
        let second = try await mac.service.restore(backup.contents(on: mac))
        #expect(second.restored.count == 4 && second.skipped.count == 2 && second.failure == nil)
        #expect(second.restoredGroups == ["terraform"])
        #expect(mac.keyStore.snapshot == backup.origin.keyStore.snapshot)
    }

    @Test func aLabelOverTheMemberLimitIsReported() async throws {
        let backup = try await exported()
        let mac = Machine()
        mac.groups.memberLimit = 1

        let report = try await mac.service.restore(backup.contents(on: mac))

        #expect(report.skippedGroups == [.init(label: "terraform", reason: .overMemberLimit(members: 2, limit: 1))])
        #expect(mac.groups.groups.isEmpty)
    }

    @Test func exportWithoutTouchIDThrowsAndReadsNothing() async throws {
        let mac = Machine()
        _ = try await Fixture.install(on: mac)
        mac.touchIDAnswers = false
        await #expect(throws: BackupError.cancelled) { try await mac.service.export() }
        mac.hasBiometry = false
        await #expect(throws: BackupError.noBiometry) { try await mac.service.export() }
        #expect(mac.keyStore.loadContexts.isEmpty && mac.audit.isEmpty)
    }

    @Test func restoreWithoutTouchIDWritesNothing() async throws {
        let backup = try await exported()
        let mac = Machine()
        mac.touchIDAnswers = false
        let contents = try backup.contents(on: mac)
        await #expect(throws: BackupError.cancelled) { try await mac.service.restore(contents) }
        #expect(mac.keyStore.writes.isEmpty && mac.sources.sources().isEmpty && mac.marks.ids.isEmpty)
    }

    @Test func anItemThatCannotBeReadStopsTheExport() async throws {
        let mac = Machine()
        let fixture = try await Fixture.install(on: mac)
        mac.keyStore.unreadable = [fixture.profile.keychainAccount]
        await #expect(throws: BackupUnreadableSource.self) { try await mac.service.export() }
        #expect(mac.audit.isEmpty)
    }

    @Test func sourcesWithoutAUsableKeyAreNamedAsLeftOut() async throws {
        let mac = Machine()
        let fixture = try await Fixture.install(on: mac)
        try mac.keyStore.delete(account: fixture.profile.keychainAccount)
        mac.keyStore.seed(Data("not json".utf8), account: fixture.source.keychainAccount)

        let export = try await mac.service.export()

        #expect(export.omitted == [
            BackupOmission(item: BackupItem(.aws(fixture.profile)), reason: .noKey),
            BackupOmission(item: BackupItem(.kv(fixture.source)), reason: .damaged),
        ])
        #expect(export.included.count == 4)
    }

    @Test func nothingToExportAsksForNoTouchID() async {
        let mac = Machine()
        await #expect(throws: BackupError.nothingToExport) { try await mac.service.export() }
        #expect(mac.confirmations.isEmpty)
    }

    @Test func theVaultNeverReplacesAnItemOnRestore() async throws {
        let mac = Machine()
        let fixture = try await Fixture.install(on: mac)
        let before = mac.keyStore.snapshot
        await #expect(throws: GitHubAppListError.duplicateAppID) {
            try await mac.vault.restoreApp(
                fixture.app, pkcs1DER: KeyFixture.secret(KeyFixture.rsa2048),
                authorization: VaultAuthorization(context: LAContext())
            )
        }
        #expect(mac.keyStore.snapshot == before)
        #expect(mac.keyStore.writes.isEmpty && mac.keyStore.deletes.isEmpty)
    }

    @Test func theFileIsOwnerOnlyAndReadBack() async throws {
        let backup = try await exported()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("gate425-backup-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("x.\(BackupFile.fileExtension)")

        try BackupFile.write(backup.export.file, to: url)

        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        #expect(mode?.intValue == 0o600)
        #expect(try BackupFile.read(from: url) == backup.export.file)
        try Data("hello".utf8).write(to: url)
        #expect(throws: BackupError.notABackup) { try BackupFile.read(from: url) }
        #expect(
            BackupFile.defaultName(on: Date(timeIntervalSince1970: 1_800_000_000), timeZone: .gmt)
                == "gate425-2027-01-15.gate425backup"
        )
    }
}
