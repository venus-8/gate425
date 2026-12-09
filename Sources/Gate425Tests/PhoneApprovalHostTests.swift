import CryptoKit
import LocalAuthentication
import Testing
@testable import Gate425

/// Coordinator-level phone-approval host tests against a fake transport.
/// Grant / delivery / pairing cases and the Mac-flow cases of
/// `PhoneUnlockTests` that part A left out. No real network, no real keychain.
@MainActor
struct PhoneApprovalHostTests {

    // MARK: - Fakes

    final class FakeTransport: ApprovalHostTransport {
        var onOpen: ((ApprovalConnectionID, ApprovalPeerKind) -> Void)?
        var onClose: ((ApprovalConnectionID) -> Void)?
        var onEnvelope: ((ApprovalConnectionID, ApprovalEnvelope) -> Void)?
        var onFailure: ((String) -> Void)?
        var onPairingFailure: ((String) -> Void)?
        private(set) var started = 0
        private(set) var stopped = 0
        private(set) var pairingStarted = 0
        private(set) var pairingStopped = 0
        private(set) var isPairingListening = false
        private(set) var sessionKeys: [ApprovalSessionKey] = []
        private(set) var sent: [(connection: ApprovalConnectionID, envelope: ApprovalEnvelope)] = []
        private(set) var closed: [ApprovalConnectionID] = []

        func start(macID: String, macName: String, sessionKeys: [ApprovalSessionKey]) {
            started += 1
            self.sessionKeys = sessionKeys
        }
        func updateSessionKeys(_ keys: [ApprovalSessionKey]) { sessionKeys = keys }
        func stop() {
            stopped += 1
            isPairingListening = false
        }
        private(set) var lastPairingAcceptedMacClients = false

        func startPairing(acceptingMacClients: Bool = false) {
            pairingStarted += 1
            lastPairingAcceptedMacClients = acceptingMacClients
            isPairingListening = true
        }
        func stopPairing() {
            if isPairingListening { pairingStopped += 1 }
            isPairingListening = false
        }
        func send(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
            sent.append((connection, envelope))
        }
        func sendThenClose(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
            sent.append((connection, envelope))
            close(connection)
        }
        func close(_ connection: ApprovalConnectionID) {
            closed.append(connection)
            onClose?(connection)
        }

        func connect(identity: String?) -> ApprovalConnectionID {
            let id = ApprovalConnectionID()
            onOpen?(id, .session(identity: identity))
            return id
        }
        func connectPairing() -> ApprovalConnectionID {
            let id = ApprovalConnectionID()
            onOpen?(id, .pairing)
            return id
        }
        func deliver(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
            onEnvelope?(connection, envelope)
        }
        func sent(_ kind: ApprovalEnvelope.Kind) -> [ApprovalEnvelope] {
            sent.map(\.envelope).filter { $0.type == kind }
        }
        func lastSent(to connection: ApprovalConnectionID) -> ApprovalEnvelope? {
            sent.last { $0.connection == connection }?.envelope
        }

        func openSession(_ connection: ApprovalConnectionID, as approver: PairedApprover, macID: String = "mac-id", attach: Bool = true) {
            onOpen?(connection, .session(identity: approver.approverID.uuidString))
            guard attach,
                  let hello = lastSent(to: connection), hello.type == .hello,
                  let challenge = hello.attachChallenge, let trustKey = approver.trustKey
            else { return }
            onEnvelope?(connection, ApprovalSessionProof.attachEnvelope(
                approverID: approver.approverID, trustKey: trustKey, challenge: challenge, macID: macID, deviceName: nil
            ))
        }
    }

    final class ManualClock: PhoneApprovalClock {
        final class Item: PhoneApprovalScheduledAction {
            let date: Date
            var action: (@MainActor () -> Void)?
            init(date: Date, action: @escaping @MainActor () -> Void) {
                self.date = date
                self.action = action
            }
            func cancel() { action = nil }
        }

        var now = Date(timeIntervalSince1970: 1_800_000_000)
        private let monotonicBase = ContinuousClock.now
        private var monotonicElapsed: TimeInterval = 0
        var monotonicNow: ContinuousClock.Instant { monotonicBase.advanced(by: .seconds(monotonicElapsed)) }
        private var items: [Item] = []
        var pendingCount: Int { items.filter { $0.action != nil }.count }

        func schedule(at date: Date, _ action: @escaping @MainActor () -> Void) -> any PhoneApprovalScheduledAction {
            let item = Item(date: date, action: action)
            items.append(item)
            return item
        }

        func advance(by seconds: TimeInterval) {
            let target = now.addingTimeInterval(seconds)
            while let next = items.filter({ $0.action != nil && $0.date <= target }).min(by: { $0.date < $1.date }) {
                let reached = max(now, next.date)
                monotonicElapsed += reached.timeIntervalSince(now)
                now = reached
                let action = next.action
                next.action = nil
                action?()
            }
            monotonicElapsed += target.timeIntervalSince(now)
            now = target
            items.removeAll { $0.action == nil }
        }
    }

    struct Rig {
        let transport: FakeTransport
        let store: InMemoryPairedApproverStore
        let unlockStore: InMemoryPhoneUnlockEnrollmentStore
        let coordinator: PhoneApprovalCoordinator
        let host: PhoneApprovalHost
        let signer: SoftwareApprovalSigner
        let agreement: SoftwareUnlockKey
        let approver: PairedApprover
        let connection: ApprovalConnectionID?
        let linkClock: ManualClock
    }

    private let secretID = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    private let secret = Data("correct horse battery staple".utf8)
    private let context = PhoneApprovalRequestContext(
        title: "Sample.psum", requester: "gate425 pid 1", reason: "read", ttlMinutes: 15
    )

    private func pairedApprover(
        signer: SoftwareApprovalSigner,
        agreement: SoftwareUnlockKey = SoftwareUnlockKey(),
        trustKey: Data? = Data(repeating: 0x42, count: 32),
        approverID: UUID = UUID()
    ) -> PairedApprover {
        PairedApprover(
            approverID: approverID, deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date(),
            agreementPublicKeyX963: agreement.publicKeyX963, trustKey: trustKey
        )
    }

    @discardableResult
    private func attachSession(_ transport: FakeTransport, as approver: PairedApprover, name: String? = nil) throws -> ApprovalConnectionID {
        let id = transport.connect(identity: approver.approverID.uuidString)
        let hello = try #require(transport.lastSent(to: id))
        #expect(hello.type == .hello)
        #expect(hello.macID == "mac-id")
        transport.deliver(ApprovalSessionProof.attachEnvelope(
            approverID: approver.approverID, trustKey: try #require(approver.trustKey),
            challenge: try #require(hello.attachChallenge), macID: "mac-id", deviceName: name
        ), from: id)
        return id
    }

    private func makeRig(
        paired: Bool,
        enabled: Bool? = nil,
        window: UInt64 = 120,
        clock: ManualClock? = nil,
        now: (@MainActor () -> Date)? = nil,
        withAgreementKey: Bool = true
    ) -> Rig {
        let signer = SoftwareApprovalSigner()
        let agreement = SoftwareUnlockKey()
        let stored = PairedApprover(
            approverID: UUID(), deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date(),
            agreementPublicKeyX963: withAgreementKey ? agreement.publicKeyX963 : nil,
            trustKey: Data(repeating: 0x42, count: 32)
        )
        let transport = FakeTransport()
        let store = InMemoryPairedApproverStore(approvers: paired ? [stored] : [])
        let unlockStore = InMemoryPhoneUnlockEnrollmentStore()
        let linkClock = ManualClock()
        let requestClock = clock ?? ManualClock()
        let coordinator = PhoneApprovalCoordinator(
            transport: transport, store: store, unlockStore: unlockStore,
            macID: "mac-id", macName: "gate425 on Test Mac", requestWindow: window,
            now: now ?? { Date() },
            clock: requestClock, linkClock: linkClock
        )
        if let enabled { coordinator.setEnabled(enabled) }
        coordinator.start()
        var connection: ApprovalConnectionID?
        if paired {
            connection = try? attachSession(transport, as: stored)
        }
        return Rig(
            transport: transport, store: store, unlockStore: unlockStore,
            coordinator: coordinator, host: PhoneApprovalHost(coordinator: coordinator),
            signer: signer, agreement: agreement, approver: stored, connection: connection, linkClock: linkClock
        )
    }

    private func waitUntil(_ condition: @MainActor () -> Bool) async {
        for _ in 0..<500 where !condition() {
            try? await Task.sleep(for: .milliseconds(5))
        }
        #expect(condition())
    }

    private func verdict(
        for request: ApprovalEnvelope, rig: Rig, decision: ApprovalDecision, signedFor: ApprovalDecision? = nil
    ) throws -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .verdict)
        envelope.requestID = request.requestID
        envelope.approverID = rig.approver.approverID
        envelope.decision = ApprovalEnvelope.decisionName(decision)
        if decision == .approve || signedFor != nil {
            envelope.signature = try rig.signer.sign(
                canonical: request.canonical!, decision: signedFor ?? decision, context: LAContext()
            )
        }
        return envelope
    }

    private func shown(_ request: ApprovalEnvelope) -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .shown)
        envelope.requestID = request.requestID
        return envelope
    }

    // MARK: - Grant requests

    @Test func grantApprovalIsApproved() async throws {
        let rig = makeRig(paired: true)
        var shownCode: String?
        var ctx = context
        ctx.onConfirmationCode = { shownCode = $0 }
        let task = Task { await rig.host.requestGrant(ctx) }
        await waitUntil { !rig.transport.sent(.request).isEmpty }

        let request = rig.transport.sent(.request)[0]
        let decoded = try ApprovalRequest(canonical: request.canonical!)
        #expect(decoded.databaseName == "Sample.psum")
        #expect(decoded.ttlMinutes == 15)
        #expect(shownCode == ApprovalCrypto.bindingCode(canonical: request.canonical!))

        rig.transport.deliver(try verdict(for: request, rig: rig, decision: .approve), from: try #require(rig.connection))
        #expect(await task.value == .approved)
    }

    @Test func forgedApprovalIsDenied() async throws {
        let rig = makeRig(paired: true)
        let task = Task { await rig.host.requestGrant(context) }
        await waitUntil { !rig.transport.sent(.request).isEmpty }
        let request = rig.transport.sent(.request)[0]
        rig.transport.deliver(
            try verdict(for: request, rig: rig, decision: .approve, signedFor: .deny),
            from: try #require(rig.connection)
        )
        #expect(await task.value == .denied)
    }

    @Test func noPhoneIsUnavailable() async {
        let rig = makeRig(paired: false)
        #expect(await rig.host.requestGrant(context) == .unavailable)
        #expect(rig.transport.started == 0)
    }

    @Test func requestWithoutShownTimesOutAsNotDelivered() async throws {
        let clock = ManualClock()
        let rig = makeRig(paired: true, clock: clock)
        let task = Task { await rig.host.requestGrant(context) }
        await waitUntil { !rig.transport.sent(.request).isEmpty }

        clock.advance(by: 4.9)
        #expect(rig.transport.sent(.cancel).isEmpty)

        clock.advance(by: 0.2)
        #expect(await task.value == .timeout)
        #expect(rig.transport.sent(.cancel).count == 1)
        #expect(rig.coordinator.table.pendingCount == 0)
        #expect(clock.pendingCount == 0)
    }

    @Test func shownStartsFaceIDWindowThenExpires() async throws {
        let clock = ManualClock()
        let rig = makeRig(paired: true, clock: clock)
        let task = Task { await rig.host.requestGrant(context) }
        await waitUntil { !rig.transport.sent(.request).isEmpty }
        let request = rig.transport.sent(.request)[0]

        clock.advance(by: 3)
        rig.transport.deliver(shown(request), from: try #require(rig.connection))
        clock.advance(by: 50)
        #expect(rig.transport.sent(.cancel).isEmpty)

        clock.advance(by: 10.1)
        #expect(await task.value == .timeout)
        #expect(rig.transport.sent(.cancel).count == 1)
        #expect(rig.coordinator.table.pendingCount == 0)
    }

    @Test func approvalAfterShownLeavesNoTimer() async throws {
        let clock = ManualClock()
        let rig = makeRig(paired: true, clock: clock)
        let task = Task { await rig.host.requestGrant(context) }
        await waitUntil { !rig.transport.sent(.request).isEmpty }
        let request = rig.transport.sent(.request)[0]
        let connection = try #require(rig.connection)
        rig.transport.deliver(shown(request), from: connection)
        rig.transport.deliver(try verdict(for: request, rig: rig, decision: .approve), from: connection)

        #expect(await task.value == .approved)
        #expect(clock.pendingCount == 0)
        clock.advance(by: 120)
        #expect(rig.transport.sent(.cancel).isEmpty)
    }

    // MARK: - Pairing

    private struct PhoneSide {
        let signing = SoftwareApprovalSigner()
        let agreement = SoftwareUnlockKey()
        let approverID = UUID()
        var name = "Test phone"

        var identity: PairingPhoneIdentity {
            PairingPhoneIdentity(
                approverID: approverID, deviceName: name,
                signingPublicKeyX963: signing.publicKeyX963, agreementPublicKeyX963: agreement.publicKeyX963
            )
        }
    }

    @discardableResult
    private func runAttempt(_ rig: Rig, phone: PhoneSide = PhoneSide(), macMatches: Bool = true) throws -> PairingGrantPayload? {
        var initiator = SASPairingInitiator(identity: phone.identity)
        let connection = rig.transport.connectPairing()
        rig.transport.deliver(try initiator.start().envelope, from: connection)
        guard let keysEnvelope = rig.transport.lastSent(to: connection),
              let keys = SASPairingMessage(envelope: keysEnvelope),
              case .sendAndCompare(let reveal, let phoneCode) = try initiator.advance(keys)
        else { return nil }
        rig.transport.deliver(reveal.envelope, from: connection)
        guard case .open(let window) = rig.coordinator.pairing else {
            Issue.record("the window closed before the comparison")
            return nil
        }
        #expect(window.code == phoneCode.grouped)
        guard case .send(let confirm) = try initiator.personAnswered(matches: true) else { return nil }
        rig.transport.deliver(confirm.envelope, from: connection)
        if macMatches { rig.linkClock.advance(by: ApprovalPairing.matchGuardSeconds) }
        rig.coordinator.answerPairingCode(matches: macMatches)
        guard let answer = rig.transport.lastSent(to: connection).flatMap(SASPairingMessage.init(envelope:)) else { return nil }
        #expect(rig.transport.closed.contains(connection))
        guard case .grant = answer, case .paired(let grant) = try initiator.advance(answer) else { return nil }
        return grant
    }

    @Test func noPairingOutsideAWindow() {
        let rig = makeRig(paired: false, enabled: true)
        #expect(rig.transport.pairingStarted == 0)
        #expect(rig.coordinator.pairing == .idle)
        let connection = rig.transport.connectPairing()
        var initiator = SASPairingInitiator(identity: PhoneSide().identity)
        rig.transport.deliver(try! initiator.start().envelope, from: connection)
        #expect(rig.transport.closed.contains(connection))
        #expect(rig.transport.sent.filter { $0.connection == connection }.isEmpty)
        #expect(rig.coordinator.approvers.isEmpty)
    }

    @Test func matchingNumbersPairThePhone() throws {
        let rig = makeRig(paired: false, enabled: true)
        rig.coordinator.openPairingWindow()
        #expect(rig.transport.pairingStarted == 1)
        guard case .open(let opened) = rig.coordinator.pairing else {
            Issue.record("no window")
            return
        }
        #expect(opened.code == nil)

        let phone = PhoneSide()
        let grant = try #require(try runAttempt(rig, phone: phone))
        let stored = try #require(rig.store.approvers.first)
        #expect(stored.approverID == phone.approverID)
        #expect(stored.publicKeyX963 == phone.signing.publicKeyX963)
        #expect(stored.agreementPublicKeyX963 == phone.agreement.publicKeyX963)
        #expect(stored.trustKey == grant.trustKey)
        #expect(grant.macID == "mac-id")
        #expect(rig.coordinator.pairing == .idle)
        #expect(rig.transport.pairingStopped == 1)
        #expect(rig.transport.sessionKeys.map(\.identity) == [phone.approverID.uuidString])
        #expect(rig.coordinator.pairingNotice == "“Test phone” is paired.")

        try attachSession(rig.transport, as: stored)
        #expect(rig.coordinator.isConnected(phone.approverID))
    }

    @Test func doesNotMatchCostsATry() throws {
        let rig = makeRig(paired: false, enabled: true)
        rig.coordinator.openPairingWindow()
        #expect(try runAttempt(rig, macMatches: false) == nil)
        guard case .open(let window) = rig.coordinator.pairing else {
            Issue.record("window should stay open with tries left")
            return
        }
        #expect(window.remainingAttempts == ApprovalPairingWindow.attemptLimit - 1)
        #expect(rig.store.approvers.isEmpty)
    }

    // MARK: - Unlock Mac flow

    private func phoneApproves(_ envelope: ApprovalEnvelope, rig: Rig) throws -> ApprovalEnvelope {
        let canonical = try #require(envelope.canonical)
        let request = try UnlockRequest(canonical: canonical)
        let response = try PhoneUnlockCrypto.response(
            to: request, canonical: canonical,
            sharedSecret: try rig.agreement.sharedSecret(withX963: request.enrollmentPublicKey, context: LAContext()),
            phoneAgreementPublicKey: rig.agreement.publicKeyX963
        )
        var verdict = ApprovalEnvelope(type: .verdict)
        verdict.requestID = request.requestID
        verdict.approverID = rig.approver.approverID
        verdict.decision = "approve"
        verdict.signature = try rig.signer.signUnlock(canonical: canonical, response: response, context: LAContext())
        verdict.unlockResponse = response
        return verdict
    }

    private func waitForRequest(_ rig: Rig) async -> ApprovalEnvelope? {
        for _ in 0..<500 {
            if let request = rig.transport.sent.map(\.envelope).last(where: { $0.type == .request }) {
                return request
            }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return nil
    }

    @Test func enrollingBeyondTheLimitIsRefused() {
        let rig = makeRig(paired: true)
        let maximum = ApprovalPairing.maximumPhoneUnlockDatabases
        for index in 0..<maximum {
            #expect(rig.coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: "db-\(index)") == .enrolled(count: 1))
        }
        #expect(rig.unlockStore.enrolledDatabaseIDs().count == maximum)
        #expect(rig.coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: "db-extra") == .limitReached(maximum: maximum))
        #expect(rig.unlockStore.enrollments(databaseID: "db-extra").isEmpty)
        #expect(rig.coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: "db-0") == .enrolled(count: 1))
        rig.coordinator.disableUnlock(databaseID: "db-1")
        #expect(rig.coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: "db-extra") == .enrolled(count: 1))
    }

    @Test func unlockReleasesTheSecretAndRotatesTheRecord() async throws {
        let rig = makeRig(paired: true)
        #expect(rig.coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: secretID) == .enrolled(count: 1))
        let before = try #require(rig.unlockStore.enrollments(databaseID: secretID).first)
        var code: String?
        let task = Task {
            await rig.coordinator.unlockWithPhone(
                databaseID: secretID, databaseName: "Sample.psum",
                enrollments: rig.unlockStore.enrollments(databaseID: secretID),
                onCode: { _, shown in code = shown }
            )
        }
        let envelope = try #require(await waitForRequest(rig))
        #expect(code == ApprovalCrypto.bindingCode(canonical: envelope.canonical!))
        rig.transport.deliver(try phoneApproves(envelope, rig: rig), from: try #require(rig.connection))

        #expect(await task.value == .unlocked(SecureBytes(secret)))
        let after = try #require(rig.unlockStore.enrollments(databaseID: secretID).first)
        #expect(after.enrollmentPublicKey != before.enrollmentPublicKey)
        #expect(after.salt != before.salt)
    }

    @Test func hostReleaseSecretReturnsBytes() async throws {
        let rig = makeRig(paired: true)
        try rig.host.enrollSecret(SecureBytes(secret), id: secretID)
        let task = Task {
            try await rig.host.releaseSecret(id: secretID, context: context)
        }
        let envelope = try #require(await waitForRequest(rig))
        rig.transport.deliver(try phoneApproves(envelope, rig: rig), from: try #require(rig.connection))
        let bytes = try await task.value
        #expect(bytes == SecureBytes(secret))
    }

    @Test func phoneRecordUnusedForSevenDaysIsDeleted() {
        final class TestClock: @unchecked Sendable {
            var date = Date(timeIntervalSince1970: 1_800_000_000)
            func advance(days: Double) { date = date.addingTimeInterval(days * 86_400) }
        }
        let clock = TestClock()
        let usage = InMemoryUnlockSecretUsageStore()
        let signer = SoftwareApprovalSigner()
        let agreement = SoftwareUnlockKey()
        let approver = PairedApprover(
            approverID: UUID(), deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date(),
            agreementPublicKeyX963: agreement.publicKeyX963, trustKey: Data(repeating: 0x42, count: 32)
        )
        let unlockStore = InMemoryPhoneUnlockEnrollmentStore()
        let coordinator = PhoneApprovalCoordinator(
            transport: FakeTransport(), store: InMemoryPairedApproverStore(approvers: [approver]),
            unlockStore: unlockStore, unlockUsage: usage,
            macID: "mac-id", macName: "gate425 on Test Mac",
            now: { clock.date }
        )
        #expect(coordinator.enrollUnlock(secret: SecureBytes(secret), databaseID: secretID) == .enrolled(count: 1))

        clock.date = clock.date.addingTimeInterval(UnlockSecretExpiry.lifetime - 1)
        #expect(coordinator.currentUnlockEnrollments(databaseID: secretID).count == 1)

        clock.date = clock.date.addingTimeInterval(1)
        #expect(coordinator.currentUnlockEnrollments(databaseID: secretID).isEmpty)
        #expect(unlockStore.allEnrollments().isEmpty)
        #expect(usage.date(forKey: UnlockSecretExpiry.lapsedKey(databaseID: secretID)) != nil)
    }

    @Test func liveMacIDIsStableInDefaults() {
        let defaults = UserDefaults(suiteName: "app.gate425.phone-approval.test.\(UUID().uuidString)")!
        let first = PhoneApprovalHost.live(defaults: defaults)
        let second = PhoneApprovalHost.live(defaults: defaults)
        #expect(first.macID.isEmpty == false)
        #expect(first.macID == second.macID)
        #expect(defaults.string(forKey: "approval.macID") == first.macID)
    }
}
