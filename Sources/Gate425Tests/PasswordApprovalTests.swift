import Foundation
import LocalAuthentication
import Security
import Testing
@testable import Gate425

/// Password approval on a Mac without biometry, for every source kind: off by default, only for
/// `password` records, and never a way to a biometric item.
@MainActor
struct PasswordApprovalTests {
    nonisolated private static let group = "ABCDE12345.app.gate425"

    // MARK: - The keychain item and the policy

    @Test func onlyAPasswordRecordGetsUserPresenceAndTheOwnerAuthenticationPolicy() throws {
        #expect(KeychainKeyStore.accessControlFlags(.biometric) == .biometryCurrentSet)
        #expect(KeychainKeyStore.accessControlFlags(.password) == .userPresence)
        _ = try KeychainKeyStore.makeAccessControl(.password)
        #expect(VaultAtRestMode.biometric.policy == .deviceOwnerAuthenticationWithBiometrics)
        #expect(VaultAtRestMode.password.policy == .deviceOwnerAuthentication)
        #expect(VaultAtRestMode.biometric.makeContext().localizedFallbackTitle == "")
        #expect(VaultAtRestMode.password.makeContext().localizedFallbackTitle != "")
    }

    @Test func aPasswordItemIsInsertedAndNeverUpdatesAnExistingOne() {
        let adds = CallCounter()
        let updates = CallCounter()
        let store = KeychainKeyStore(
            accessGroup: { Self.group },
            add: { _ in
                adds.increment()
                return errSecDuplicateItem
            },
            update: { _, _ in
                updates.increment()
                return errSecSuccess
            },
            delete: { _ in errSecSuccess }
        )
        #expect(throws: VaultError.keychain(errSecDuplicateItem)) {
            try store.store(pkcs1DER: KeyFixture.secret(Data([1])), account: "a", protection: .password)
        }
        #expect(adds.value == 1)
        #expect(updates.value == 0)
    }

    @Test func thePasswordSwitchIsOffUntilSet() throws {
        let suite = "gate425-password-setting-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        #expect(!PasswordApprovalSetting.load(from: defaults))
        PasswordApprovalSetting.save(true, to: defaults)
        #expect(PasswordApprovalSetting.load(from: defaults))
    }

    // MARK: - Import

    @Test func aMacWithoutBiometryImportsAPasswordAppOnlyWithTheSwitchOn() async throws {
        let rig = VaultRig(biometry: false)
        await #expect(throws: VaultError.noBiometry) { try await add(rig, "7") }
        #expect(rig.biometricStore.accounts.isEmpty)
        #expect(rig.passwordConfirmations.value == 0)

        rig.passwordApproval.value = true
        let record = try await add(rig, "7")
        #expect(record.atRestMode == .password)
        #expect(rig.biometricStore.passwordAccounts == [record.keychainAccount])
        #expect(rig.passwordConfirmations.value == 1)
        #expect(rig.biometricConfirmations.value == 0)
    }

    @Test func aMacWithBiometryImportsABiometricAppWhateverTheSwitchSays() async throws {
        let rig = VaultRig(biometry: true, passwordApproval: true)
        let record = try await add(rig, "7")
        #expect(record.atRestMode == .biometric)
        #expect(rig.biometricStore.passwordAccounts.isEmpty)
        #expect(rig.biometricConfirmations.value == 1)
        #expect(rig.passwordConfirmations.value == 0)
    }

    @Test func aBiometricAppIsNotReplacedByAPasswordOne() async throws {
        let rig = VaultRig(biometry: true, passwordApproval: true)
        let biometric = try await add(rig, "7")
        rig.biometry.value = false

        await #expect(throws: VaultError.noBiometry) { try await add(rig, "7") }

        #expect(rig.passwordConfirmations.value == 0, "refused before the password is asked for")
        #expect(rig.biometricStore.accounts == [biometric.keychainAccount])
        #expect(rig.configStore.apps() == [biometric])
    }

    // MARK: - The password path never reaches a biometric key

    @Test func aPasswordUnlockReadsOnlyPasswordItems() async throws {
        let (rig, biometric, password) = try await mixed()
        let before = rig.biometricStore.loadCalls

        try await rig.vault.load(authorization: Self.password())

        #expect(Array(rig.biometricStore.loadedAccounts.dropFirst(before)) == [password.keychainAccount])
        await #expect(throws: VaultError.keyNotLoaded) { try await rig.vault.appJWT(for: biometric.id) }
        #expect(await rig.vault.passwordAppsInOrder() == [password.id])
    }

    @Test func aBiometricKeyInMemoryIsOutOfAPasswordGrantsReach() async throws {
        let (rig, biometric, password) = try await mixed()
        let source = PasswordAppJWTSource(vault: rig.vault)
        try await rig.vault.load(authorization: VaultAuthorization(context: LAContext()))
        #expect(await source.appsInOrder().isEmpty, "a biometric unlock proves nothing to the password path")

        try await rig.vault.load(authorization: Self.password())

        #expect(await source.appsInOrder() == [password.id])
        _ = try await source.appJWT(for: password.id)
        _ = try await rig.vault.appJWT(for: biometric.id)
        await #expect(throws: VaultError.keyNotLoaded) { try await source.appJWT(for: biometric.id) }
    }

    @Test func rewritingARecordToPasswordOpensNothing() async throws {
        let rig = VaultRig(biometry: true, passwordApproval: true)
        let record = try await add(rig, "7")
        let rewritten = GitHubAppRecord(
            id: record.id, appID: record.appID, alias: nil, atRestMode: .password,
            keychainAccount: record.keychainAccount
        )
        rig.configStore.saveApps([rewritten])
        rig.biometry.value = false
        await rig.vault.drop()

        await #expect(throws: VaultError.authorizationRequired) {
            try await rig.vault.load(authorization: Self.password())
        }
        let source = PasswordAppJWTSource(vault: rig.vault)
        #expect(await source.appsInOrder().isEmpty)
        await #expect(throws: VaultError.keyNotLoaded) { try await source.appJWT(for: record.id) }
    }

    // MARK: - The switch

    @Test func turningTheSwitchOffRefusesPasswordApps() async throws {
        let (rig, biometric, password) = try await mixed()
        #expect(await rig.vault.approvalFactor(appID: password.appID) == .password)
        #expect(await rig.vault.approvalFactor(appID: nil) == .password)
        #expect(await rig.vault.approvalFactor(appID: biometric.appID) == .biometric)

        rig.passwordApproval.value = false

        #expect(await rig.vault.approvalFactor(appID: password.appID) == nil)
        #expect(await rig.vault.approvalFactor(appID: nil) == nil)
        await #expect(throws: VaultError.authorizationRequired) {
            try await rig.vault.load(authorization: Self.password())
        }

        rig.biometry.value = true
        #expect(await rig.vault.approvalFactor(appID: password.appID) == nil)
        #expect(await rig.vault.approvalFactor(appID: nil) == .biometric)
        #expect(await rig.vault.appsInOrder() == [biometric.id])
        try await rig.vault.load(authorization: VaultAuthorization(context: LAContext()))
        await #expect(throws: VaultError.keyNotLoaded) { try await rig.vault.appJWT(for: password.id) }
    }

    @Test func withBiometryAPasswordAppIsApprovedByTouchID() async throws {
        let (rig, _, password) = try await mixed()
        rig.biometry.value = true
        #expect(await rig.vault.approvalFactor(appID: password.appID) == .biometric)
    }

    // MARK: - The shared rule

    @Test func theRuleForEverySecretType() throws {
        let touchID = ApprovalProtection(biometry: true, passwordApproval: false)
        let switchOn = ApprovalProtection(biometry: false, passwordApproval: true)
        let switchOff = ApprovalProtection(biometry: false, passwordApproval: false)

        #expect(try touchID.newItemMode() == .biometric)
        #expect(try ApprovalProtection(biometry: true, passwordApproval: true).newItemMode() == .biometric)
        #expect(try switchOn.newItemMode() == .password)
        #expect(throws: VaultError.noBiometry) { try switchOff.newItemMode() }

        #expect(switchOn.factor(for: [.password]) == .password)
        #expect(switchOff.factor(for: [.password]) == nil)
        #expect(switchOn.factor(for: [.biometric]) == .biometric)
        #expect(!switchOn.opens(.biometric, with: .password))
        #expect(switchOn.opens(.password, with: .password))
        #expect(!switchOff.opens(.password, with: .password))
        #expect(!touchID.opens(.password, with: .biometric), "the switch is off")

        #expect(switchOn.asksPassword(for: .password))
        #expect(!switchOn.asksPassword(for: .biometric))
        #expect(!touchID.asksPassword(for: .password))
    }

    @Test func aSettingsActionNeverAsksThePasswordForABiometricItem() async throws {
        let asked = CallCounter()
        let confirmation = SettingsConfirmation(
            protection: ApprovalProtection(biometry: false, passwordApproval: true),
            confirmWithBiometry: { nil },
            confirmWithPassword: {
                asked.increment()
                return Self.password()
            }
        )

        await #expect(throws: VaultError.noBiometry) { try await confirmation.forItem(.biometric) }
        await #expect(throws: VaultError.noBiometry) {
            _ = try await confirmation.forImport(replacing: .biometric)
        }
        #expect(asked.value == 0)
        #expect(try await confirmation.forImport(replacing: nil).mode == .password)
        #expect(asked.value == 1)
    }

    @Test func aNewPasswordItemThatCannotBeReadBackIsRemoved() {
        let confirmation = SettingsConfirmation(
            protection: ApprovalProtection(biometry: false, passwordApproval: true),
            confirmWithBiometry: { nil }, confirmWithPassword: { nil }
        )
        let removed = CallCounter()

        #expect(throws: VaultError.authorizationRequired) {
            try confirmation.storeNew(
                .password, store: {}, readBack: { throw VaultError.authorizationRequired },
                remove: { removed.increment() }
            )
        }
        #expect(removed.value == 1)
    }

    @Test func aStoredRecordWithoutAModeIsBiometric() throws {
        var record = BrokerTests.clusterRecord(BrokerTests.clusterA)
        record.atRestMode = .password
        let data = try JSONEncoder().encode(record)
        #expect(try JSONDecoder().decode(KubernetesClusterRecord.self, from: data).atRestMode == .password)

        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["atRestMode"] = nil
        let older = try JSONSerialization.data(withJSONObject: object)
        #expect(try JSONDecoder().decode(KubernetesClusterRecord.self, from: older).atRestMode == .biometric)
    }

    @Test func everyImporterStoresAPasswordItemOnAPasswordMacAndNothingWithTheSwitchOff() async throws {
        let suite = "gate425-password-sources-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let keys = MemoryKeyStore()
        let allowed = MutableBox(true)
        let password: () async -> VaultAuthorization? = { Self.password() }

        var infisical = InfisicalIdentityImporter(
            secretSource: KeychainInfisicalSecretSource(store: keys),
            identityStore: InfisicalIdentityStore(defaults: defaults),
            biometryAvailable: { false }, confirmWithBiometry: { nil }, endIdentityGrants: {}
        )
        infisical.passwordApproval = { allowed.value }
        infisical.confirmWithPassword = password
        var aws = R2ProfileImporter(
            secretSource: KeychainR2SecretSource(store: keys),
            profileStore: R2ProfileStore(defaults: defaults),
            biometryAvailable: { false }, confirmWithBiometry: { nil }, endProfileGrants: {}
        )
        aws.passwordApproval = { allowed.value }
        aws.confirmWithPassword = password
        var kv = KVSourceImporter(
            secretSource: KeychainKVSecretSource(store: keys),
            sourceStore: KVSourceStore(defaults: defaults),
            biometryAvailable: { false }, confirmWithBiometry: { nil }
        )
        kv.passwordApproval = { allowed.value }
        kv.confirmWithPassword = password

        func addInfisical() async throws -> InfisicalIdentityRecord {
            try await infisical.importIdentity(
                host: "https://app.infisical.com", clientId: "client",
                clientSecret: KubernetesFixtures.secret("synthetic-client-secret"),
                organizationSlug: nil, alias: "mini-ci"
            )
        }
        func addAWS() async throws -> R2ProfileRecord {
            try await aws.importProfile(
                alias: "mini-aws", accessKeyId: "SYNTHETICKEYID",
                secretAccessKey: KubernetesFixtures.secret("synthetic-secret-access-key")
            )
        }
        func addKV() async throws -> KVSourceRecord {
            try await kv.importSource(name: "mini-kv", fields: [(key: "TOKEN", value: "synthetic")])
        }

        let records: [any ProtectedRecord] = [try await addInfisical(), try await addAWS(), try await addKV()]

        #expect(records.map(\.atRestMode) == [.password, .password, .password])
        #expect(keys.passwordAccounts == Set(records.map(\.keychainAccount)))
        #expect(keys.accounts == keys.passwordAccounts)

        allowed.value = false
        let stored = keys.accounts
        await #expect(throws: (any Error).self) { try await addInfisical() }
        await #expect(throws: (any Error).self) { try await addAWS() }
        await #expect(throws: (any Error).self) { try await addKV() }
        #expect(keys.accounts == stored)
    }

    // MARK: - Every other source at the broker (#578)

    nonisolated private static let passwordMac: @Sendable () -> ApprovalProtection = {
        ApprovalProtection(biometry: false, passwordApproval: true)
    }

    private static func cluster(_ mode: VaultAtRestMode) -> KubernetesClusterRecord {
        var record = BrokerTests.clusterRecord(BrokerTests.clusterA, alias: "mini-k8s")
        record.atRestMode = mode
        return record
    }

    private static func identity(_ mode: VaultAtRestMode) -> InfisicalIdentityRecord {
        var record = BrokerTests.identityRecord(BrokerTests.identityA)
        record.atRestMode = mode
        return record
    }

    @Test func kubernetesInfisicalAndAWSAreApprovedByPassword() async throws {
        let cluster = Self.cluster(.password)
        let identity = Self.identity(.password)
        var draft = R2BrokerTests.profileRecord(R2BrokerTests.profileA)
        draft.atRestMode = .password
        let profile = draft
        let h = BrokerHarness(
            identities: { [identity] }, clusters: { [cluster] }, profiles: { [profile] },
            protection: Self.passwordMac
        )

        _ = try await h.kubernetes().get()
        _ = try await h.infisical().get()
        _ = try await h.awsCredential().get()
        _ = try await h.kubernetes().get()

        #expect(h.authorizer.requests.map(\.factor) == [.password, .password, .password])
        #expect(await h.broker.snapshot().grants.map(\.approvedVia) == [.password, .password, .password])
        #expect(h.kubernetesSecrets.loads == 1, "the password grant covers the next password request")
    }

    @Test func withTheSwitchOffAPasswordClusterIsRefused() async {
        let cluster = Self.cluster(.password)
        let h = BrokerHarness(
            clusters: { [cluster] },
            protection: { ApprovalProtection(biometry: false, passwordApproval: false) }
        )

        let result = await h.kubernetes()

        guard case .failure(let failure) = result else {
            Issue.record("a grant was issued")
            return
        }
        #expect(failure.code == .noAuthorizer)
        #expect(failure.message.contains("password approval is off"))
        #expect(h.kubernetesSecrets.loads == 0)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func aBiometricClusterStaysTouchIDOnAMacWithoutIt() async {
        let cluster = Self.cluster(.biometric)
        let h = BrokerHarness(script: .unavailable, clusters: { [cluster] }, protection: Self.passwordMac)

        let result = await h.kubernetes()

        #expect(h.authorizer.requests.map(\.factor) == [.biometric])
        guard case .failure(let failure) = result else {
            Issue.record("a grant was issued")
            return
        }
        #expect(failure.code == .noBiometry)
        #expect(h.kubernetesSecrets.loads == 0)
    }

    @Test func aPasswordClusterGrantNeverServesATouchIDRequest() async throws {
        let cluster = Self.cluster(.password)
        let biometry = MutableBox(false)
        let h = BrokerHarness(
            clusters: { [cluster] },
            protection: { ApprovalProtection(biometry: biometry.value, passwordApproval: true) }
        )
        _ = try await h.kubernetes().get()

        biometry.value = true
        _ = try await h.kubernetes().get()

        #expect(h.authorizer.requests.map(\.factor) == [.password, .biometric])
        #expect(await h.broker.snapshot().grants.map(\.approvedVia) == [.touchID])
        #expect(h.kubernetesSecrets.loads == 2)
    }

    // MARK: - GitHub at the broker

    @Test func aPasswordApprovalUnlocksAgainAndBindsTheGrantToPasswordApps() async throws {
        let h = BrokerHarness()
        _ = try await h.token(BrokerTests.claudePeer).get()
        #expect(await h.keys.loadFactors == [.biometric])
        await h.keys.setFactor(.password)

        _ = try await h.token(BrokerTests.claudePeer, owner: "globex").get()

        #expect(h.authorizer.requests.map(\.factor) == [.biometric, .password])
        #expect(await h.keys.loadFactors == [.biometric, .password], "a key already in memory is read again")
        #expect(h.minters.factors == [.biometric, .password])
        #expect(await h.broker.snapshot().grants.map(\.approvedVia).contains(.password))
    }

    @Test func aPasswordGrantNeverServesOrWidensIntoATouchIDOne() async throws {
        let h = BrokerHarness()
        await h.keys.setFactor(.password)
        _ = try await h.token(BrokerTests.claudePeer).get()
        _ = try await h.token(BrokerTests.claudePeer).get()
        #expect(h.authorizer.callCount == 1, "a password grant covers a password request")

        await h.keys.setFactor(.biometric)
        _ = try await h.token(BrokerTests.claudePeer).get()

        #expect(h.authorizer.callCount == 2)
        let grants = await h.broker.snapshot().grants
        #expect(grants.map(\.approvedVia) == [.touchID])
        #expect(h.minters.factors == [.password, .biometric])
    }

    @Test func aPasswordAppWithTheSwitchOffIsNoAuthorizer() async {
        let h = BrokerHarness()
        await h.keys.setFactor(nil)

        let result = await h.token(BrokerTests.claudePeer)

        guard case .failure(let failure) = result else {
            Issue.record("a grant was issued")
            return
        }
        #expect(failure.code == .noAuthorizer)
        #expect(failure.message.contains("password approval is off"))
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.keys.loads == 0)
    }

    // MARK: - Biometry, the switch and a live grant

    @Test func aPasswordNeverOpensAnythingOnceBiometryIsThere() async throws {
        let rig = VaultRig(biometry: false, passwordApproval: true)
        try await add(rig, "7")
        await rig.vault.drop()
        rig.biometry.value = true

        await #expect(throws: VaultError.authorizationRequired) {
            try await rig.vault.load(authorization: Self.password())
        }
        #expect(!ApprovalProtection(biometry: true, passwordApproval: true).opens(.password, with: .password))
        #expect(ApprovalProtection(biometry: true, passwordApproval: true).opens(.password, with: .biometric))
    }

    @Test func biometryReturningBeforeAllowRefusesThePassword() async {
        let cluster = Self.cluster(.password)
        let biometry = MutableBox(false)
        let h = BrokerHarness(
            clusters: { [cluster] },
            protection: { ApprovalProtection(biometry: biometry.value, passwordApproval: true) }
        )
        h.authorizer.onFirstAuthorize = { biometry.value = true }

        let result = await h.kubernetes()

        #expect(h.authorizer.requests.map(\.factor) == [.password])
        guard case .failure(let failure) = result else {
            Issue.record("a grant was issued")
            return
        }
        #expect(failure.code == .denied)
        #expect(h.kubernetesSecrets.loads == 0)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func withTheSwitchOffALivePasswordGrantIsNotExtended() async throws {
        let cluster = Self.cluster(.password)
        let allowed = MutableBox(true)
        let h = BrokerHarness(
            clusters: { [cluster] },
            protection: { ApprovalProtection(biometry: false, passwordApproval: allowed.value) }
        )
        let first = try await h.kubernetes(ttlHours: 2).get()
        h.clock.advance(seconds: 60)
        allowed.value = false

        let second = try await h.kubernetes(ttlHours: 8).get()

        #expect(h.authorizer.callCount == 1, "the live grant still runs")
        #expect(second.grantExpiresAt == first.grantExpiresAt)
        #expect(await h.broker.snapshot().grants.map(\.expiresAt) == [first.grantExpiresAt])
    }

    // MARK: - Words

    @Test func aPasswordAppSaysPassword() async throws {
        let rig = VaultRig(biometry: false, passwordApproval: true)
        let record = try await add(rig, "7")
        #expect(UIFormatting.atRestModeLabel(record.atRestMode) == "Password")
        #expect(UIFormatting.githubSourceSubtitle(app: record, checkedAt: nil).contains("Password"))
        #expect(UIFormatting.grantApprovedViaText(via: .password, issuedAt: Date(), ttlSeconds: 60).hasPrefix("Password"))
        #expect(UIFormatting.vaultErrorSentence(VaultError.authorizationRequired, factor: .password)
            == "Password authorization failed.")

        let report = await GitHubAppCheck.run(
            id: record.id, vault: rig.vault,
            client: GitHubAPIClient(session: GitHubAPIClient.makeSession()),
            factor: .password, confirm: { nil }, hasLiveGrant: { false }
        )
        #expect(report?.summaryLine.contains("password") == true)
        #expect(report?.summaryLine.contains("Touch ID") == false)
    }

    // MARK: - Helpers

    @discardableResult
    private func add(_ rig: VaultRig, _ appID: String) async throws -> GitHubAppRecord {
        try await rig.importer().importKey(pem: KeyFixture.pemSecret(), appID: appID, alias: nil)
    }

    /// A biometric App added with Touch ID, then biometry gone and a password App added. No key in
    /// memory.
    private func mixed() async throws -> (VaultRig, GitHubAppRecord, GitHubAppRecord) {
        let rig = VaultRig(biometry: true)
        let biometric = try await add(rig, "1")
        rig.biometry.value = false
        rig.passwordApproval.value = true
        let password = try await add(rig, "2")
        await rig.vault.drop()
        return (rig, biometric, password)
    }

    private static func password() -> VaultAuthorization {
        VaultAuthorization(context: LAContext(), factor: .password)
    }

    private static func request(subject: GrantSubject?, factor: VaultAtRestMode?) -> AuthorizationRequest {
        AuthorizationRequest(
            id: UUID(), clientProduct: "claude", clientName: "Claude Code", processChain: "claude",
            agentPID: nil, owner: "acme", repositories: ["*"], permissions: [:], ttlHours: 1,
            unverifiedReason: nil, subject: subject, factor: factor
        )
    }
}
