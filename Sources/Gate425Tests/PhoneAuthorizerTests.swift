import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

/// The phone as an `Authorizer`, the phone-sealed vault, the import routes,
/// host's cancellation and binding code, and the lapse rule for the seal's records. Fakes for the
/// phone host and the key stores; the host-level cases run the real coordinator on a fake transport.
@MainActor
struct PhoneAuthorizerTests {

    // MARK: - Shipping Mac legs

    @Test func shippingAuthorizerIsTouchIDOnly() {
        #expect(MacAuthorizer.phoneLegEnabled == false)
        let legs = MacAuthorizer.legs(
            local: ScriptedAuthorizer { .unavailable },
            phone: ScriptedAuthorizer { .unavailable }
        )
        #expect(legs.count == 1)
    }

    // MARK: - Phone-sealed import and load

    @Test func phoneSealedImportThenReleaseLoadsAKeyThatSignsAVerifiableJWT() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let rig = VaultRig(biometry: false, clock: { now })
        let phone = FakePhone()
        let importer = rig.importer(phone: phone)
        let pem = KeyFixture.pemSecret()

        let app = try await importer.importKey(pem: pem, appID: "42", alias: "app")

        #expect(pem.isZeroed)
        #expect(phone.grantContexts.map(\.title) == [GitHubKeyImporter.confirmationTitle])
        let enrolled = try #require(phone.enrolled.first)
        #expect(enrolled.id == PhoneSealedSecret.id)
        #expect(enrolled.bytes.count == PhoneSealedKey.keyByteCount)
        #expect(enrolled.bytes != Data(repeating: 0, count: PhoneSealedKey.keyByteCount))
        let sealed = try #require(rig.sealed.stored)
        #expect(sealed.range(of: KeyFixture.rsa2048) == nil, "the DER is in the sealed box in the clear")
        #expect(rig.biometricStore.stored == nil)
        #expect(rig.configStore.apps().map(\.atRestMode) == [.phoneSealed])
        #expect(await rig.vault.isConfigured())
        #expect(await rig.vault.keyState() == .phoneSealedLocked)
        #expect(rig.endAllCount.value == 1)

        // The phone releases exactly the enrolled K.
        phone.releaseScript = .returns(enrolled.bytes)
        let authorizer = PhoneAuthorizer(phone: phone, keys: rig.vault)
        let outcome = await authorizer.authorize(Self.request)
        guard case .verified(.phone(let key)) = outcome else {
            Issue.record("expected a phone unlock, got \(outcome)")
            return
        }
        #expect(phone.releaseCount == 1)
        #expect(phone.grantContexts.count == 1, "a release is the approval; no second grant request")
        #expect(phone.toppedUp == [enrolled.bytes])

        try await rig.vault.load(phoneKey: key)
        #expect(key.isZeroed)
        #expect(await rig.vault.keyState() == .loaded)

        let jwt = try await rig.vault.appJWT(for: app.id)
        let parts = jwt.split(separator: ".").map(String.init)
        try #require(parts.count == 3)
        #expect(KeyFixture.base64URLDecodeString(parts[1]) == #"{"iat":1799999940,"exp":1800000540,"iss":"42"}"#)
        let signature = try #require(KeyFixture.base64URLDecode(parts[2]))
        #expect(KeyFixture.verify(message: parts[0] + "." + parts[1], signature: signature))
    }

    @Test func vaultStepsZeroThePEMAndK() async throws {
        let rig = VaultRig(biometry: false)
        let pem = KeyFixture.pemSecret()
        let prepared = try await rig.vault.preparePhoneSealedImport(pem: pem, appID: "7", alias: "app")
        #expect(pem.isZeroed)
        #expect(!prepared.key.isZeroed)
        #expect(rig.sealed.stored == nil, "prepare stores nothing")
        try await rig.vault.commitPhoneSealedImport(prepared)
        #expect(prepared.key.isZeroed)
        #expect(rig.sealed.stored == prepared.sealed)
    }

    @Test func aWrongKDoesNotOpenTheSealedKey() async throws {
        let rig = VaultRig(biometry: false)
        try await rig.importer(phone: FakePhone()).importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        let wrong = try PhoneSealedKey.generateKey()
        await #expect(throws: VaultError.authorizationRequired) { try await rig.vault.load(phoneKey: wrong) }
        #expect(wrong.isZeroed)
        #expect(await rig.vault.isKeyLoaded == false)
    }

    @Test func failedCommitDeletesTheBoxAndTheNewRecords() async throws {
        let rig = VaultRig(biometry: false)
        rig.sealed.loadFailure = .keychain(-1)
        let phone = FakePhone()
        await #expect(throws: VaultError.keychain(-1)) {
            try await rig.importer(phone: phone).importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        }
        #expect(rig.sealed.stored == nil)
        #expect(phone.removed == [PhoneSealedSecret.id])
        #expect(rig.configStore.apps().isEmpty)
    }

    @Test func refusedEnrollmentKeepsEarlierRecordsAndStoresNothing() async throws {
        let rig = VaultRig(biometry: false)
        let phone = FakePhone()
        phone.enrollError = .limitReached(maximum: 20)
        await #expect(throws: PhoneApprovalHost.EnrollError.limitReached(maximum: 20)) {
            try await rig.importer(phone: phone).importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        }
        #expect(phone.removed.isEmpty)
        #expect(rig.sealed.stored == nil)
        #expect(rig.endAllCount.value == 0)
    }

    // MARK: - Mismatched unlocks

    @Test func eachModeRefusesTheOtherModesUnlock() async throws {
        let biometric = VaultRig(biometry: true)
        try await biometric.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "7", alias: "app", authorization: VaultAuthorization(context: LAContext())
        )
        let k = try PhoneSealedKey.generateKey()
        await #expect(throws: VaultError.unlockMismatch) { try await biometric.vault.load(phoneKey: k) }
        #expect(k.isZeroed)
        #expect(await biometric.vault.isKeyLoaded == false)

        let sealed = VaultRig(biometry: false)
        try await sealed.importer(phone: FakePhone()).importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        let authorization = VaultAuthorization(context: LAContext())
        await #expect(throws: VaultError.unlockMismatch) { try await sealed.vault.load(authorization: authorization) }
        #expect(authorization.isInvalidated)
        #expect(sealed.biometricStore.loadCalls == 0, "the biometric item is never read in phone mode")
        #expect(await sealed.vault.isKeyLoaded == false)
    }

    @Test func brokerMapsAMismatchToAClearFailure() async throws {
        let keys = FakeKeySource()
        await keys.setLoadError(.unlockMismatch)
        let broker = Self.broker(outcome: { .verified(.phone(KeyFixture.secret(Data(repeating: 1, count: 32)))) }, keys: keys)
        let failure = try #require(await Self.token(broker).failure)
        #expect(failure.code == .internalError)
        #expect(failure.message.contains("re-import"))
        #expect(await keys.phoneKeyWipedOnLoad == [false])
    }

    @Test func brokerLoadsWithAPhoneKeyAndTheKeyIsZeroedAfter() async throws {
        let keys = FakeKeySource()
        let k = KeyFixture.secret(Data(repeating: 7, count: 32))
        let broker = Self.broker(outcome: { .verified(.phone(k)) }, keys: keys)
        _ = try await Self.token(broker).get()
        #expect(await keys.loads == 1)
        #expect(await keys.phoneKeyWipedOnLoad == [false])
        #expect(k.isZeroed)
    }

    // MARK: - Approval only

    @Test func loadedKeyIsApprovedWithoutKeyMaterial() async {
        let phone = FakePhone()
        let authorizer = PhoneAuthorizer(phone: phone, keys: FixedKeyState(.loaded))
        let outcome = await authorizer.authorize(Self.request)
        guard case .verified(.approvalOnly) = outcome else {
            Issue.record("expected approval only, got \(outcome)")
            return
        }
        #expect(phone.releaseCount == 0)
        let context = try? #require(phone.grantContexts.first)
        #expect(context?.title == "GitHub acme (gate425)")
        #expect(context?.requester == "Claude Code (claude)")
        #expect(context?.ttlMinutes == 240)
        #expect(context?.reason.hasPrefix(Self.request.summary) == true)
        #expect(context?.reason.hasSuffix("agent says (unverified): fix the build") == true)
    }

    @Test func approvalOnlyWithTheKeyAlreadyLoadedIssuesTheGrant() async throws {
        let keys = FakeKeySource()
        let biometric = VaultAuthorization(context: LAContext())
        let first = Self.broker(outcome: { .verified(.biometric(biometric)) }, keys: keys)
        _ = try await Self.token(first).get()
        #expect(await keys.isKeyLoaded)
        let second = Self.broker(outcome: { .verified(.approvalOnly) }, keys: keys)
        _ = try await Self.token(second).get()
        #expect(await keys.loads == 1, "an approval-only unlock never loads")
    }

    @Test func approvalOnlyWithoutALoadedKeyFailsCleanly() async throws {
        let keys = FakeKeySource()
        let broker = Self.broker(outcome: { .verified(.approvalOnly) }, keys: keys)
        let failure = try #require(await Self.token(broker).failure)
        #expect(failure.code == .internalError)
        #expect(failure.message.contains("Retry"))
        #expect(await keys.loads == 0)
        #expect(await broker.snapshot().grants.isEmpty)
        #expect(await broker.snapshot().pendingAuthorizations.isEmpty)
    }

    // MARK: - Unavailable

    @Test func noPhoneMeansUnavailable() async {
        let phone = FakePhone()
        phone.reachable = false
        phone.releasable = false
        for state in [VaultKeyState.loaded, .phoneSealedLocked, .biometricLocked, .notConfigured] {
            let outcome = await PhoneAuthorizer(phone: phone, keys: FixedKeyState(state)).authorize(Self.request)
            guard case .unavailable = outcome else {
                Issue.record("\(state): expected unavailable, got \(outcome)")
                continue
            }
        }
        #expect(phone.grantContexts.isEmpty)
        #expect(phone.releaseCount == 0)
    }

    @Test func biometricKeyNotLoadedIsLeftToTouchID() async {
        let phone = FakePhone()
        let outcome = await PhoneAuthorizer(phone: phone, keys: FixedKeyState(.biometricLocked)).authorize(Self.request)
        guard case .unavailable = outcome else {
            Issue.record("expected unavailable, got \(outcome)")
            return
        }
        #expect(phone.grantContexts.isEmpty, "an approval here would win the race and then fail the grant")
    }

    @Test func releaseFailuresMapToOutcomes() {
        let cases: [(PhoneApprovalHost.ReleaseError, String)] = [
            (.denied, "denied"), (.failed("bad signature"), "denied"), (.keyInvalidated, "denied"),
            (.staleEnrollmentRemoved, "denied"), (.unavailable, "unavailable"),
            (.notDelivered, "timeout"), (.expired, "timeout"),
        ]
        for (error, expected) in cases {
            let name: String = switch PhoneAuthorizer.outcome(for: error) {
            case .verified: "verified"
            case .denied: "denied"
            case .unavailable: "unavailable"
            case .timeout: "timeout"
            }
            #expect(name == expected, "\(error)")
        }
    }

    // MARK: - Cancellation

    @Test func aFasterLegCancelsThePhoneRelease() async {
        let phone = FakePhone()
        phone.releaseScript = .hangs
        let race = FirstOfAuthorizer(legs: [
            PhoneAuthorizer(phone: phone, keys: FixedKeyState(.phoneSealedLocked)),
            DelayedApprovalOnly(),
        ])
        let outcome = await race.authorize(Self.request)
        guard case .verified(.approvalOnly) = outcome else {
            Issue.record("expected the fast leg to win, got \(outcome)")
            return
        }
        for _ in 0..<200 where phone.cancelledReleases == 0 {
            try? await Task.sleep(for: .milliseconds(10))
        }
        #expect(phone.cancelledReleases == 1)
    }

    @Test func cancellingAGrantRequestWithdrawsItOnThePhone() async throws {
        let rig = HostRig()
        let task = Task { await rig.host.requestGrant(Self.context) }
        let request = try #require(await rig.waitForRequest())
        #expect(rig.host.bindingCode == ApprovalCrypto.bindingCode(canonical: try #require(request.canonical)))
        task.cancel()
        #expect(await task.value == .denied)
        let cancels = rig.transport.sent(.cancel)
        #expect(cancels.map(\.requestID) == [request.requestID])
        #expect(rig.host.bindingCode == nil)
    }

    @Test func cancellingAReleaseWithdrawsItOnThePhone() async throws {
        let rig = HostRig()
        try rig.host.enrollSecret(SecureBytes(Data(repeating: 9, count: 32)), id: PhoneSealedSecret.id)
        #expect(rig.host.canReleaseSecret(id: PhoneSealedSecret.id))
        let task = Task { try await rig.host.releaseSecret(id: PhoneSealedSecret.id, context: Self.context) }
        let request = try #require(await rig.waitForRequest())
        let code = ApprovalCrypto.bindingCode(canonical: try #require(request.canonical))
        #expect(rig.host.bindingCode == "Test phone: \(code)")
        task.cancel()
        await #expect(throws: PhoneApprovalHost.ReleaseError.self) { try await task.value }
        #expect(rig.transport.sent(.cancel).map(\.requestID) == [request.requestID])
        #expect(rig.host.bindingCode == nil)
    }

    @Test func aCancelledCallerSendsNothing() async {
        let rig = HostRig()
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await rig.host.requestGrant(Self.context)
        }
        #expect(await task.value == .denied)
        #expect(rig.transport.sent(.request).isEmpty)
    }

    // MARK: - Import routes

    @Test func importRouteTable() {
        #expect(KeyImportRoute.choose(biometryAvailable: true, phoneCanHoldSecret: true) == .biometric)
        #expect(KeyImportRoute.choose(biometryAvailable: true, phoneCanHoldSecret: false) == .biometric)
        #expect(KeyImportRoute.choose(biometryAvailable: false, phoneCanHoldSecret: true) == .phone)
        #expect(KeyImportRoute.choose(biometryAvailable: false, phoneCanHoldSecret: false) == .unavailable)
    }

    @Test func touchIDMacImportsBiometricAndDropsAnyPhoneSeal() async throws {
        let rig = VaultRig(biometry: true)
        let phone = FakePhone()
        try await rig.importer(phone: phone).importKey(pem: KeyFixture.pemSecret(), appID: "7", alias: "app")
        #expect(rig.biometricConfirmations.value == 1)
        #expect(phone.grantContexts.isEmpty)
        #expect(phone.enrolled.isEmpty)
        #expect(phone.removed == [PhoneSealedSecret.id])
        #expect(rig.biometricStore.stored == KeyFixture.rsa2048)
        #expect(rig.configStore.apps().map(\.atRestMode) == [.biometric])
        #expect(rig.endAllCount.value == 1)
    }

    @Test func macWithNeitherRefusesWithNoBiometry() async {
        let rig = VaultRig(biometry: false)
        let phone = FakePhone()
        phone.capable = false
        let pem = KeyFixture.pemSecret()
        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer(phone: phone).importKey(pem: pem, appID: "7", alias: "app")
        }
        #expect(pem.isZeroed)
        #expect(phone.grantContexts.isEmpty)
        #expect(rig.sealed.stored == nil)
        #expect(rig.biometricStore.stored == nil)
    }

    @Test func phoneRefusalOrSilenceStoresNothing() async {
        let cases: [(PhoneVerdict, String)] = [
            (.denied, String(reflecting: VaultError.cancelled)),
            (.unavailable, String(reflecting: GitHubKeyImportError.phoneNotReachable)),
            (.timeout, String(reflecting: GitHubKeyImportError.phoneTimedOut)),
        ]
        for (verdict, expected) in cases {
            let rig = VaultRig(biometry: false)
            let phone = FakePhone()
            phone.grantVerdict = verdict
            let pem = KeyFixture.pemSecret()
            do {
                try await rig.importer(phone: phone).importKey(pem: pem, appID: "7", alias: "app")
                Issue.record("\(verdict): import succeeded")
            } catch {
                #expect(String(reflecting: error) == expected, "\(verdict)")
            }
            #expect(pem.isZeroed, "\(verdict)")
            #expect(phone.enrolled.isEmpty, "\(verdict)")
            #expect(rig.sealed.stored == nil, "\(verdict)")
            #expect(rig.endAllCount.value == 0, "\(verdict)")
        }
    }

    // MARK: - Lapse

    @Test func theSealsRecordsNeverLapse() {
        final class TestClock: @unchecked Sendable {
            var date = Date(timeIntervalSince1970: 1_800_000_000)
        }
        let clock = TestClock()
        let signer = SoftwareApprovalSigner()
        let agreement = SoftwareUnlockKey()
        let approver = PairedApprover(
            approverID: UUID(), deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date(),
            agreementPublicKeyX963: agreement.publicKeyX963, trustKey: Data(repeating: 0x42, count: 32)
        )
        let unlockStore = InMemoryPhoneUnlockEnrollmentStore()
        let coordinator = PhoneApprovalCoordinator(
            transport: PhoneApprovalHostTests.FakeTransport(), store: InMemoryPairedApproverStore(approvers: [approver]),
            unlockStore: unlockStore, unlockUsage: InMemoryUnlockSecretUsageStore(),
            macID: "mac-id", macName: "gate425 on Test Mac",
            now: { clock.date }
        )
        let other = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
        let secret = SecureBytes(Data(repeating: 3, count: 32))
        #expect(coordinator.enrollUnlock(secret: secret, databaseID: PhoneSealedSecret.id) == .enrolled(count: 1))
        #expect(coordinator.enrollUnlock(secret: secret, databaseID: other) == .enrolled(count: 1))
        clock.date = clock.date.addingTimeInterval(UnlockSecretExpiry.lifetime * 10)
        #expect(coordinator.currentUnlockEnrollments(databaseID: PhoneSealedSecret.id).count == 1)
        #expect(coordinator.currentUnlockEnrollments(databaseID: other).isEmpty, "other secrets keep the default 7 days")
        // A clock moved backwards does not drop the seal either.
        clock.date = Date(timeIntervalSince1970: 1_000_000_000)
        #expect(coordinator.currentUnlockEnrollments(databaseID: PhoneSealedSecret.id).count == 1)
    }

    // MARK: - Shared fixtures

    static let request = AuthorizationRequest(
        id: UUID(),
        clientProduct: "claude",
        clientName: "Claude Code",
        processChain: "/x/claude",
        agentPID: 1,
        owner: "acme",
        repositories: ["*"],
        permissions: ["contents": "write"],
        ttlHours: 4,
        unverifiedReason: "fix the build"
    )

    @Test func infisicalRequestDoesNotStartThePhoneLeg() async {
        let phone = FakePhone()
        phone.releaseScript = .returns(Data(repeating: 7, count: 32))
        phone.grantVerdict = .approved
        let keys = CountingKeyState()
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: "claude",
            clientName: "Claude Code",
            processChain: "/x/claude",
            agentPID: 1,
            owner: "prod",
            repositories: [],
            permissions: [:],
            ttlHours: 4,
            unverifiedReason: nil,
            subject: .infisical(identityID: UUID())
        )
        let outcome = await FirstOfAuthorizer(legs: [
            ScriptedAuthorizer { .unavailable },
            PhoneAuthorizer(phone: phone, keys: keys),
        ]).authorize(request)
        guard case .unavailable = outcome else {
            Issue.record("expected unavailable, got \(outcome)")
            return
        }
        #expect(phone.releaseCount == 0)
        #expect(phone.grantContexts.isEmpty)
        #expect(keys.callCount == 0)

        let githubPhone = FakePhone()
        let githubKeys = CountingKeyState()
        _ = await PhoneAuthorizer(phone: githubPhone, keys: githubKeys).authorize(Self.request)
        #expect(githubKeys.callCount == 1)
        #expect(githubPhone.releaseCount == 1)
    }

    static let context = PhoneApprovalRequestContext(
        title: "GitHub acme (gate425)", requester: "Claude Code (claude)", reason: "test", ttlMinutes: 240
    )

    nonisolated static func broker(outcome: @escaping @Sendable () -> AuthorizationOutcome, keys: FakeKeySource) -> Broker {
        let clock = FakeClock()
        let minters = FakeMinterFactory(clock: clock)
        return Broker(
            policy: BrokerTests.policy,
            authorizer: ScriptedAuthorizer(outcome: outcome),
            keySource: keys,
            makeMinter: { minters.make() },
            audit: FakeAuditSink(),
            clock: clock,
            ttlRange: { .standard },
            approvalTimeout: 10
        )
    }

    nonisolated static func token(_ broker: Broker) async -> Result<GitHubTokenReply, BrokerFailure> {
        await broker.githubToken(
            ValidatedGitHubTokenArguments(owner: "acme", repo: "gate425", repos: nil, permissions: nil, ttlHours: nil),
            reason: "test",
            peer: BrokerTests.claudePeer
        )
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}

// MARK: - Fakes

/// The phone host, scripted. Records what it was asked; K is copied out as `Data` (test only).
@MainActor
final class FakePhone: PhoneApproving {
    enum ReleaseScript {
        case returns(Data)
        case fails(PhoneApprovalHost.ReleaseError)
        /// Waits until the calling task is cancelled, then fails with `denied`.
        case hangs
    }

    var reachable = true
    var capable = true
    var releasable = true
    var grantVerdict: PhoneVerdict = .approved
    var releaseScript: ReleaseScript = .fails(.unavailable)
    var enrollError: PhoneApprovalHost.EnrollError?

    private(set) var grantContexts: [PhoneApprovalRequestContext] = []
    private(set) var enrolled: [(id: String, bytes: Data)] = []
    private(set) var toppedUp: [Data] = []
    private(set) var removed: [String] = []
    private(set) var releaseCount = 0
    private(set) var cancelledReleases = 0

    var hasReachablePhone: Bool { reachable }
    var canHoldSecret: Bool { capable }
    func canReleaseSecret(id: String) -> Bool { releasable }

    func requestGrant(_ context: PhoneApprovalRequestContext) async -> PhoneVerdict {
        grantContexts.append(context)
        return grantVerdict
    }

    func enrollSecret(_ bytes: SecureBytes, id: String) throws {
        if let enrollError { throw enrollError }
        enrolled.append((id, bytes.withUnsafeBytes { Data($0) }))
    }

    func releaseSecret(id: String, context: PhoneApprovalRequestContext) async throws -> SecureBytes {
        releaseCount += 1
        switch releaseScript {
        case .returns(let data):
            return SecureBytes(data)
        case .fails(let error):
            throw error
        case .hangs:
            let gate = FakeGate()
            _ = await gate.wait()
            cancelledReleases += 1
            throw PhoneApprovalHost.ReleaseError.denied
        }
    }

    func topUpSecret(_ bytes: SecureBytes, id: String) {
        toppedUp.append(bytes.withUnsafeBytes { Data($0) })
    }

    func removeSecret(id: String) {
        removed.append(id)
    }
}

final class CountingKeyState: VaultKeyStateSource, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    var callCount: Int { lock.withLock { calls } }
    func keyState() async -> VaultKeyState {
        lock.withLock { calls += 1 }
        return .phoneSealedLocked
    }
}

struct FixedKeyState: VaultKeyStateSource {
    let state: VaultKeyState
    init(_ state: VaultKeyState) { self.state = state }
    func keyState() async -> VaultKeyState { state }
}

struct ScriptedAuthorizer: Authorizer {
    let outcome: @Sendable () -> AuthorizationOutcome
    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome { outcome() }
}

/// Verifies with an approval-only unlock after a short delay, so the other leg is already asking.
struct DelayedApprovalOnly: Authorizer {
    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        try? await Task.sleep(for: .milliseconds(50))
        return .verified(.approvalOnly)
    }
}

final class PhoneTestCounter: @unchecked Sendable {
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

/// Sealed boxes by account.
final class MemorySealedKeyStore: SealedKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var loads = 0
    private var failure: VaultError?
    /// The one stored box; `nil` when none (or several) are stored.
    var stored: Data? { lock.withLock { items.count == 1 ? items.values.first : nil } }
    var accounts: Set<String> { lock.withLock { Set(items.keys) } }
    var loadCalls: Int { lock.withLock { loads } }
    var loadFailure: VaultError? {
        get { lock.withLock { failure } }
        set { lock.withLock { failure = newValue } }
    }
    func seed(_ data: Data, account: String) { lock.withLock { items[account] = data } }

    func store(sealed: Data, account: String) throws { lock.withLock { items[account] = sealed } }

    func load(account: String) throws -> Data {
        try lock.withLock {
            loads += 1
            if let failure { throw failure }
            guard let item = items[account] else { throw VaultError.notConfigured }
            return item
        }
    }

    func delete(account: String) throws { lock.withLock { items[account] = nil } }
    func exists(account: String) throws -> Bool { lock.withLock { items[account] != nil } }
}

/// A `Vault` over in-memory stores and a throwaway UserDefaults suite, plus an importer factory.
@MainActor
struct VaultRig {
    let biometricStore: MemoryKeyStore
    let sealed: MemorySealedKeyStore
    let defaults: UserDefaults
    let configStore: VaultConfigStore
    let vault: Vault
    let biometry: Bool
    let endAllCount = PhoneTestCounter()
    let biometricConfirmations = PhoneTestCounter()

    /// `prepare` runs on the empty defaults and stores before the vault exists (an earlier build's
    /// state, for the migration).
    init(
        biometry: Bool,
        clock: @escaping @Sendable () -> Date = { Date() },
        prepare: (UserDefaults, MemoryKeyStore, MemorySealedKeyStore) -> Void = { _, _, _ in }
    ) {
        let suite = "gate425-phone-authorizer-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let biometricStore = MemoryKeyStore()
        let sealed = MemorySealedKeyStore()
        prepare(defaults, biometricStore, sealed)
        self.biometricStore = biometricStore
        self.sealed = sealed
        self.defaults = defaults
        configStore = VaultConfigStore(defaults: defaults)
        self.biometry = biometry
        vault = Vault(
            store: biometricStore, sealedStore: sealed, configStore: configStore,
            biometryAvailable: { biometry }, clock: clock
        )
    }

    func importer(phone: any PhoneApproving) -> GitHubKeyImporter {
        let biometry = self.biometry
        let endAll = endAllCount
        let confirmations = biometricConfirmations
        return GitHubKeyImporter(
            vault: vault,
            phone: phone,
            biometryAvailable: { biometry },
            confirmWithBiometry: {
                confirmations.increment()
                return VaultAuthorization(context: LAContext())
            },
            endAllGrants: { endAll.increment() }
        )
    }
}

/// The real host and coordinator on `PhoneApprovalHostTests.FakeTransport`, one phone attached.
@MainActor
struct HostRig {
    let transport = PhoneApprovalHostTests.FakeTransport()
    let host: PhoneApprovalHost

    init() {
        let signer = SoftwareApprovalSigner()
        let agreement = SoftwareUnlockKey()
        let approver = PairedApprover(
            approverID: UUID(), deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date(),
            agreementPublicKeyX963: agreement.publicKeyX963, trustKey: Data(repeating: 0x42, count: 32)
        )
        let coordinator = PhoneApprovalCoordinator(
            transport: transport, store: InMemoryPairedApproverStore(approvers: [approver]),
            unlockStore: InMemoryPhoneUnlockEnrollmentStore(),
            macID: "mac-id", macName: "gate425 on Test Mac", requestWindow: 120,
            now: { Date() },
            clock: PhoneApprovalHostTests.ManualClock(), linkClock: PhoneApprovalHostTests.ManualClock()
        )
        coordinator.start()
        transport.openSession(ApprovalConnectionID(), as: approver)
        host = PhoneApprovalHost(coordinator: coordinator)
    }

    func waitForRequest() async -> ApprovalEnvelope? {
        for _ in 0..<500 {
            if let request = transport.sent(.request).last { return request }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return nil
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
