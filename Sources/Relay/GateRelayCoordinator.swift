import Foundation
import Observation
import os

/// Gate-side remote-relay pairing and session listener.
///
/// Separate from `PhoneApprovalCoordinator`: Bonjour types and store differ; NWApprovalHost is
/// parameterized for `_gate425-*` services and `pk=mac-client`. No UI in this unit (E3).
@MainActor
@Observable
final class GateRelayCoordinator {
    private static let attachSeconds: TimeInterval = 10
    private static let idleSeconds: TimeInterval = 45
    private static let pairingStepSeconds: TimeInterval = ApprovalPairing.listenerStepSeconds
    private static let logger = Logger(subsystem: "app.gate425", category: "relay")

    /// Open pairing window fields the Settings UI binds.
    struct PairingWindowState: Equatable {
        let deadline: Date
        let remainingAttempts: Int
        /// 8 digits as `dddd dddd`; nil while waiting for the other Mac.
        let code: String?
        let comparisonDeadline: Date?
        /// Local Match tapped; waiting for the other Mac to finish.
        let answered: Bool
        /// Initiator name from confirm (before grant); nil until that message arrives.
        let peerName: String?
    }

    enum PairingState: Equatable {
        case idle
        case open(PairingWindowState)
    }

    @ObservationIgnored private let transport: any ApprovalHostTransport
    @ObservationIgnored private let store: any PairedRelayStoring
    @ObservationIgnored private let broker: any RelayBrokerDispatching
    @ObservationIgnored private let linkClock: any PhoneApprovalClock
    @ObservationIgnored private let now: @MainActor () -> Date

    let macID: String
    let macName: String

    private(set) var relays: [PairedRelay]
    private(set) var pairing: PairingState = .idle
    /// How the last pairing window or attempt ended, for Settings.
    private(set) var pairingNotice: String?
    /// Relay ids with a verified session attach right now. Empty when none are connected.
    private(set) var connectedRelayIDs: Set<UUID> = []
    @ObservationIgnored var onPairingCode: (@MainActor (String) -> Void)?

    @ObservationIgnored private var transportRunning = false
    @ObservationIgnored private var pairingWindow: ApprovalPairingWindow?
    @ObservationIgnored private var pairingGeneration = 0
    @ObservationIgnored private var pairingExpiry: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var pairingStepTimer: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var pairingComparisonTimer: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var pairingAttempt: PairingAttempt?
    @ObservationIgnored private var pairingConnections: Set<ApprovalConnectionID> = []
    @ObservationIgnored private var lastPublishedPairingCode: String?

    @ObservationIgnored private var openConnections: Set<ApprovalConnectionID> = []
    @ObservationIgnored private var attached: [ApprovalConnectionID: UUID] = [:]
    @ObservationIgnored private var sessionIdentities: [ApprovalConnectionID: UUID] = [:]
    @ObservationIgnored private var attachChallenges: [ApprovalConnectionID: Data] = [:]
    @ObservationIgnored private var attachDeadlines: [ApprovalConnectionID: any PhoneApprovalScheduledAction] = [:]
    @ObservationIgnored private var idleTimers: [ApprovalConnectionID: any PhoneApprovalScheduledAction] = [:]

    private struct PairingAttempt {
        let connection: ApprovalConnectionID
        var listener: SASPairingListener
        let generation: Int
        var comparisonDeadline: Date?
        var codeShownAt: ContinuousClock.Instant?
        var answered = false
    }

    init(
        transport: any ApprovalHostTransport,
        store: any PairedRelayStoring,
        broker: any RelayBrokerDispatching,
        macID: String,
        macName: String,
        linkClock: any PhoneApprovalClock = SystemPhoneApprovalClock(),
        now: @escaping @MainActor () -> Date = { Date() }
    ) {
        self.transport = transport
        self.store = store
        self.broker = broker
        self.macID = macID
        self.macName = macName
        self.linkClock = linkClock
        self.now = now
        self.relays = store.load()
        transport.onOpen = { [weak self] id, kind in self?.connectionOpened(id, kind: kind) }
        transport.onClose = { [weak self] id in self?.connectionClosed(id) }
        transport.onEnvelope = { [weak self] id, envelope in self?.received(envelope, from: id) }
        transport.onFailure = { message in Self.logger.error("relay session: \(message, privacy: .public)") }
        transport.onPairingFailure = { [weak self] message in
            Self.logger.error("relay pairing: \(message, privacy: .public)")
            self?.closePairingWindow()
        }
    }

    var sessionKeys: [ApprovalSessionKey] {
        relays.map { ApprovalSessionKey(identity: $0.relayID.uuidString, key: $0.trustKey) }
    }

    func start() {
        reconcileTransport()
    }

    func stop() {
        closePairingWindow()
        if transportRunning {
            transport.stop()
            transportRunning = false
        }
        openConnections.removeAll()
        attached.removeAll()
        sessionIdentities.removeAll()
        attachChallenges.removeAll()
        attachDeadlines.values.forEach { $0.cancel() }
        attachDeadlines.removeAll()
        idleTimers.values.forEach { $0.cancel() }
        idleTimers.removeAll()
        publishConnectedRelayIDs()
    }

    /// Opens a 120 s / 3-try pairing window on `_gate425-pair._tcp` for a `macClient` peer.
    func openPairingWindow() {
        guard relays.count < ApprovalPairing.maximumPairedRelays else {
            Self.logger.notice("relay pairing: window not opened, limit reached paired=\(self.relays.count)")
            return
        }
        if pairingWindow != nil {
            closePairingWindow()
        }
        pairingNotice = nil
        let window = ApprovalPairingWindow.open(at: linkClock.now)
        pairingWindow = window
        pairingGeneration += 1
        let generation = pairingGeneration
        transport.startPairing(acceptingMacClients: true)
        pairingExpiry = linkClock.schedule(at: window.deadline) { [weak self] in
            self?.pairingWindowExpired(generation: generation)
        }
        publishPairingWindow()
        Self.logger.notice("relay pairing: window opened")
    }

    func confirmPairing(matches: Bool) {
        answerPairingCode(matches: matches)
    }

    func cancelPairing() {
        guard pairingWindow != nil else { return }
        closePairingWindow()
        pairingNotice = nil
    }

    func removeRelay(_ relayID: UUID) {
        guard let index = relays.firstIndex(where: { $0.relayID == relayID }) else { return }
        var updated = relays
        updated.remove(at: index)
        guard store.save(updated) else { return }
        relays = updated
        // Close live connections for this relay and end its grants before the listener drops.
        for (connection, id) in attached where id == relayID {
            transport.close(connection)
        }
        let hostToken = relayID.uuidString
        Task { await broker.endGrants(forHost: hostToken) }
        reconcileTransport()
    }

    // MARK: - Transport lifecycle

    /// Session listener only when at least one relay is paired. Empty keys tear down the session
    /// listener without calling `stop()` so an open pairing window stays up.
    private func reconcileTransport() {
        if relays.isEmpty {
            if transportRunning {
                transport.updateSessionKeys([])
            }
            return
        }
        if transportRunning {
            transport.updateSessionKeys(sessionKeys)
        } else {
            transport.start(macID: macID, macName: macName, sessionKeys: sessionKeys)
            transportRunning = true
        }
    }

    // MARK: - Pairing

    private func closePairingWindow() {
        pairingGeneration += 1
        pairingWindow = nil
        pairingExpiry?.cancel()
        pairingExpiry = nil
        if let attempt = takePairingAttempt() {
            transport.close(attempt.connection)
        }
        transport.stopPairing()
        pairing = .idle
        lastPublishedPairingCode = nil
    }

    private func pairingWindowExpired(generation: Int) {
        guard generation == pairingGeneration, let window = pairingWindow else { return }
        guard pairingAttempt == nil else { return }
        _ = window
        closePairingWindow()
        pairingNotice = String(localized: "The pairing window expired. Choose Pair Mac… to start again.")
    }

    private func publishPairingWindow() {
        guard let window = pairingWindow, !window.isClosed || pairingAttempt != nil else {
            pairing = .idle
            return
        }
        let shownCode = pairingAttempt?.listener.code?.grouped
        if shownCode != nil { pairingNotice = nil }
        pairing = .open(PairingWindowState(
            deadline: window.deadline,
            remainingAttempts: window.remainingAttempts,
            code: shownCode,
            comparisonDeadline: pairingAttempt?.comparisonDeadline,
            answered: pairingAttempt?.answered ?? false,
            peerName: pairingAttempt?.listener.pendingPeerName
        ))
        if let shownCode, shownCode != lastPublishedPairingCode {
            lastPublishedPairingCode = shownCode
            onPairingCode?(shownCode)
        }
    }

    private func pairingConnectionOpened(_ id: ApprovalConnectionID) {
        pairingConnections.insert(id)
        guard let window = pairingWindow else {
            transport.close(id)
            return
        }
        guard pairingAttempt == nil else {
            transport.close(id)
            return
        }
        guard window.isOpen(at: linkClock.now) else {
            closePairingWindow()
            transport.close(id)
            return
        }
        var listener: SASPairingListener
        do {
            listener = try SASPairingListener(macID: macID, macName: macName, pairedAt: now())
        } catch {
            transport.close(id)
            return
        }
        listener.acceptedPeerKind = .macClient
        pairingAttempt = PairingAttempt(connection: id, listener: listener, generation: pairingGeneration)
        armPairingStep(id)
        publishPairingWindow()
    }

    private func armPairingStep(_ id: ApprovalConnectionID) {
        pairingStepTimer?.cancel()
        pairingStepTimer = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.pairingStepSeconds)) { [weak self] in
            guard let self, self.pairingAttempt?.connection == id else { return }
            if let attempt = self.takePairingAttempt() {
                self.transport.close(id)
                self.settle(attempt, charged: attempt.listener.publicKey != nil, granted: false)
            }
        }
    }

    private func armPairingComparison(_ id: ApprovalConnectionID) {
        pairingStepTimer?.cancel()
        pairingStepTimer = nil
        pairingComparisonTimer?.cancel()
        let deadline = linkClock.now.addingTimeInterval(ApprovalPairing.comparisonSeconds)
        pairingAttempt?.comparisonDeadline = deadline
        pairingAttempt?.codeShownAt = linkClock.monotonicNow
        pairingComparisonTimer = linkClock.schedule(at: deadline) { [weak self] in
            guard let self, self.pairingAttempt?.connection == id else { return }
            if let attempt = self.takePairingAttempt() {
                self.transport.close(id)
                self.settle(attempt, charged: true, granted: false)
            }
        }
    }

    private func takePairingAttempt() -> PairingAttempt? {
        pairingStepTimer?.cancel()
        pairingStepTimer = nil
        pairingComparisonTimer?.cancel()
        pairingComparisonTimer = nil
        let attempt = pairingAttempt
        pairingAttempt = nil
        return attempt
    }

    private func receivedPairing(_ envelope: ApprovalEnvelope, from id: ApprovalConnectionID) {
        guard var attempt = pairingAttempt, attempt.connection == id, var window = pairingWindow else {
            transport.close(id)
            return
        }
        guard let message = SASPairingMessage(envelope: envelope) else {
            refusePairing(reason: .malformed)
            return
        }
        do {
            let step = try attempt.listener.advance(message, charging: &window, at: linkClock.now)
            pairingWindow = window
            pairingAttempt = attempt
            perform(step, on: id)
        } catch let error as SASPairingError {
            pairingWindow = window
            pairingAttempt = attempt
            endPairing(with: error)
        } catch {
            pairingWindow = window
            pairingAttempt = attempt
            refusePairing(reason: .malformed)
        }
    }

    private func answerPairingCode(matches: Bool) {
        guard var attempt = pairingAttempt, attempt.listener.code != nil else { return }
        if matches {
            let guardEnd = attempt.codeShownAt.map { $0 + .seconds(ApprovalPairing.matchGuardSeconds) }
            if guardEnd.map({ linkClock.monotonicNow < $0 }) ?? true {
                return
            }
        }
        do {
            let step = try attempt.listener.personAnswered(matches: matches)
            if matches { attempt.answered = true }
            pairingAttempt = attempt
            perform(step, on: attempt.connection)
        } catch let error as SASPairingError {
            pairingAttempt = attempt
            endPairing(with: error)
        } catch {
            pairingAttempt = attempt
            refusePairing(reason: .malformed)
        }
    }

    private func perform(_ step: SASPairingListener.Step, on id: ApprovalConnectionID) {
        switch step {
        case .send(let reply):
            armPairingStep(id)
            transport.send(reply.envelope, to: id)
            publishPairingWindow()
        case .compare:
            armPairingComparison(id)
            publishPairingWindow()
        case .waiting:
            publishPairingWindow()
        case .paired:
            // Approver grant on a macClient window: refuse.
            refusePairing(reason: .malformed)
        case .pairedClient(let grant, let record):
            admit(record, grant: grant)
        }
    }

    /// Persist before sending the grant.
    private func admit(_ record: PairedNetworkClient, grant: SASPairingMessage) {
        guard relays.count < ApprovalPairing.maximumPairedRelays else {
            Self.logger.notice("relay pairing: refused, limit reached paired=\(self.relays.count)")
            refusePairing(reason: .atCapacity)
            return
        }
        guard !relays.contains(where: { $0.relayID == record.clientID }) else {
            refusePairing(reason: .malformed)
            return
        }
        let relay = PairedRelay(record)
        let updated = relays + [relay]
        guard store.save(updated) else {
            refusePairing(reason: .senderFault)
            return
        }
        relays = updated
        guard let attempt = takePairingAttempt() else { return }
        transport.sendThenClose(grant.envelope, to: attempt.connection)
        Self.logger.notice("relay pairing: granted relayID=\(record.clientID.uuidString, privacy: .public)")
        settle(attempt, charged: true, granted: true, deviceName: record.deviceName)
        reconcileTransport()
    }

    private func endPairing(with error: SASPairingError) {
        guard let attempt = takePairingAttempt() else { return }
        if let refusal = SASPairingListener.refusal(for: error, olderPeerText: "Update Gate425 on this Mac.") {
            transport.sendThenClose(refusal, to: attempt.connection)
        } else {
            transport.close(attempt.connection)
        }
        let failure: String
        switch error {
        case .codeMismatch:
            failure = String(localized: "Pairing ended: you said the numbers do not match.")
        case .peerRefused(.mismatch):
            failure = String(localized: "Pairing ended: the other device says the numbers do not match.")
        default:
            failure = String(localized: "The pairing attempt failed.")
        }
        settle(attempt, charged: attempt.listener.publicKey != nil, granted: false, failureReason: failure)
    }

    private func refusePairing(reason: SASPairingFailureReason) {
        guard let attempt = takePairingAttempt() else { return }
        transport.sendThenClose(SASPairingMessage.failure(reason).envelope, to: attempt.connection)
        settle(
            attempt,
            charged: attempt.listener.publicKey != nil,
            granted: false,
            failureReason: String(localized: "The pairing attempt failed.")
        )
    }

    private func settle(
        _ attempt: PairingAttempt,
        charged: Bool,
        granted: Bool,
        deviceName: String? = nil,
        failureReason: String? = nil
    ) {
        _ = charged
        if granted {
            closePairingWindow()
            if let deviceName, !deviceName.isEmpty {
                pairingNotice = String(localized: "“\(deviceName)” is paired.")
            } else {
                pairingNotice = String(localized: "Mac is paired.")
            }
            return
        }
        publishPairingWindow()
        let reason = failureReason ?? String(localized: "The pairing attempt failed.")
        if let window = pairingWindow, !window.isOpen(at: linkClock.now) {
            closePairingWindow()
            pairingNotice = [
                reason,
                String(localized: "The pairing window closed. Choose Pair Mac… to start again."),
            ].joined(separator: " ")
        } else if let window = pairingWindow {
            let left = String(window.remainingAttempts)
            pairingNotice = [reason, String(localized: "Tries left: \(left).")].joined(separator: " ")
        } else {
            pairingNotice = reason
        }
        _ = attempt
    }

    // MARK: - Session

    private func connectionOpened(_ id: ApprovalConnectionID, kind: ApprovalPeerKind) {
        switch kind {
        case .pairing:
            pairingConnectionOpened(id)
        case .session(let identity):
            sessionConnectionOpened(id, identity: identity)
        }
    }

    private func sessionConnectionOpened(_ id: ApprovalConnectionID, identity: String?) {
        guard let identity, let relayID = UUID(uuidString: identity),
              relays.contains(where: { $0.relayID == relayID })
        else {
            Self.logger.error("relay session: refused unknown TLS identity")
            transport.close(id)
            return
        }
        openConnections.insert(id)
        sessionIdentities[id] = relayID
        let challenge = ApprovalPairingCrypto.randomTrustKey()
        attachChallenges[id] = challenge
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = macID
        hello.macName = macName
        hello.attachChallenge = challenge
        hello.relayLargeFrames = true
        transport.send(hello, to: id)
        attachDeadlines[id] = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.attachSeconds)) { [weak self] in
            guard let self, self.attachDeadlines.removeValue(forKey: id) != nil else { return }
            self.transport.close(id)
        }
        armIdle(id)
    }

    private func armIdle(_ id: ApprovalConnectionID) {
        idleTimers.removeValue(forKey: id)?.cancel()
        idleTimers[id] = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.idleSeconds)) { [weak self] in
            guard let self, self.idleTimers.removeValue(forKey: id) != nil else { return }
            self.transport.close(id)
        }
    }

    private func connectionClosed(_ id: ApprovalConnectionID) {
        if pairingConnections.remove(id) != nil {
            if pairingAttempt?.connection == id, let attempt = takePairingAttempt() {
                settle(attempt, charged: attempt.listener.publicKey != nil, granted: false)
            }
            return
        }
        openConnections.remove(id)
        attached[id] = nil
        sessionIdentities[id] = nil
        attachChallenges[id] = nil
        attachDeadlines.removeValue(forKey: id)?.cancel()
        idleTimers.removeValue(forKey: id)?.cancel()
        publishConnectedRelayIDs()
    }

    private func received(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        if pairingConnections.contains(connection) {
            receivedPairing(envelope, from: connection)
            return
        }
        guard openConnections.contains(connection) else { return }
        armIdle(connection)
        if envelope.type == .ping {
            transport.send(ApprovalEnvelope(type: .pong), to: connection)
            return
        }
        switch envelope.type {
        case .attach:
            receivedAttach(envelope, from: connection)
        case .relayCall:
            receivedRelayCall(envelope, from: connection)
        default:
            break
        }
    }

    private func receivedAttach(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        guard let claimed = sessionIdentities[connection],
              let challenge = attachChallenges[connection],
              envelope.approverID == claimed,
              let proof = envelope.attachProof,
              let trustKey = relays.first(where: { $0.relayID == claimed })?.trustKey,
              ApprovalSessionProof.isValid(proof, trustKey: trustKey, challenge: challenge, approverID: claimed, macID: macID)
        else {
            Self.logger.error("relay attach: bad proof; closing")
            transport.close(connection)
            return
        }
        guard envelope.role == ApprovalRelayWire.role else {
            Self.logger.error("relay attach: wrong role; closing")
            transport.close(connection)
            return
        }
        attachDeadlines.removeValue(forKey: connection)?.cancel()
        for (older, id) in attached where id == claimed && older != connection {
            attached[older] = nil
            transport.close(older)
        }
        if envelope.relayLargeFrames == true {
            transport.enableRelayHostFrames(connection)
        }
        attached[connection] = claimed
        publishConnectedRelayIDs()
        Self.logger.notice("relay attach: verified relayID=\(claimed.uuidString, privacy: .public)")
    }

    /// Mirrors ``attached`` into the observable set the main window binds.
    private func publishConnectedRelayIDs() {
        let next = Set(attached.values)
        if connectedRelayIDs != next {
            connectedRelayIDs = next
        }
    }

    private func receivedRelayCall(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        // Only an attached relay may call; never take host from the frame.
        guard let relayID = attached[connection],
              let paired = relays.first(where: { $0.relayID == relayID })
        else {
            transport.close(connection)
            return
        }
        guard let callID = envelope.callID,
              let op = envelope.relayOp,
              ApprovalRelayWire.ops.contains(op),
              let wireIdentity = ApprovalRelayWire.identity(from: envelope),
              let peer = RelayBrokerBridge.peer(from: wireIdentity)
        else {
            replyError(callID: envelope.callID, code: "bad_request", message: "Malformed relayCall.", to: connection)
            return
        }
        guard (envelope.relayArgs?.count ?? 0) <= AgentFrame.requestCap else {
            replyError(callID: callID, code: "protocol_error",
                       message: "Relay arguments exceed the \(AgentFrame.requestCap)-byte limit.", to: connection)
            return
        }
        let hostToken = paired.relayID.uuidString
        let relayName = paired.name
        let deadline = RelayApprovalBudget()
        Task {
            await RelayApprovalBudget.$current.withValue(deadline) {
                await self.dispatch(
                    op: op,
                    callID: callID,
                    envelope: envelope,
                    peer: peer,
                    hostToken: hostToken,
                    relayName: relayName,
                    relayID: relayID,
                    to: connection
                )
            }
        }
    }

    private func dispatch(
        op: String,
        callID: String,
        envelope: ApprovalEnvelope,
        peer: AgentPeer,
        hostToken: String,
        relayName: String,
        relayID: UUID,
        to connection: ApprovalConnectionID
    ) async {
        // #373: every relayed call and its outcome on the gate, so a refusal seen on the relay
        // Mac can be matched here by id. host_status polls every minute and is not traced.
        let started = ContinuousClock.now
        let traced = op != "host_status"
        if traced {
            Self.logger.notice(
                "relay dispatch: call id=\(callID, privacy: .public) op=\(op, privacy: .public) relay=\(relayName, privacy: .public) client=\(peer.client.displayName, privacy: .public)"
            )
        }
        let outcome: DispatchOutcome
        switch op {
        case "catalog":
            let result = await broker.catalog(for: peer.client, host: hostToken)
            outcome = .success(result)
        case "status":
            let result = await broker.status(for: peer.client, host: hostToken)
            outcome = .success(result)
        case "host_status":
            // Mini main window: every live grant for this relayID. Peer is ignored; host
            // comes only from the pairing record. No tokens.
            let result = await broker.status(forHost: hostToken)
            outcome = .success(result)
        case "github_token":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedGitHubTokenArguments
            do {
                arguments = try ValidatedGitHubTokenArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code.rawValue, message: error.message)
                break
            }
            switch await broker.githubToken(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "infisical_token":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedInfisicalTokenArguments
            do {
                arguments = try ValidatedInfisicalTokenArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.infisicalToken(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "infisical_secrets":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedInfisicalSecretsArguments
            do {
                arguments = try ValidatedInfisicalSecretsArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.infisicalSecrets(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "kubernetes_token":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedKubernetesTokenArguments
            do {
                arguments = try ValidatedKubernetesTokenArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.kubernetesToken(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "kv_env":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedKVEnvArguments
            do {
                arguments = try ValidatedKVEnvArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.kvEnv(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "aws_credential":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedAwsCredentialArguments
            do {
                arguments = try ValidatedAwsCredentialArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.awsCredential(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
#if !GATE425_STORE
        case "wallet_address":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let walletAddressArgs: ValidatedWalletAddressArguments
            do {
                walletAddressArgs = try ValidatedWalletAddressArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.walletAddress(
                arguments: walletAddressArgs,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        case "wallet_send":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let walletSendArgs: ValidatedWalletSendArguments
            do {
                walletSendArgs = try ValidatedWalletSendArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.walletSend(
                arguments: walletSendArgs,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
#endif
        case "repositories":
            guard let args = RelayBrokerBridge.args(from: envelope.relayArgs) else {
                outcome = .failure(code: "bad_request", message: "Malformed args.")
                break
            }
            let arguments: ValidatedRepositoriesArguments
            do {
                arguments = try ValidatedRepositoriesArguments.parse(args)
            } catch {
                outcome = .failure(code: error.code, message: error.message)
                break
            }
            switch await broker.repositories(
                arguments: arguments,
                reason: envelope.relayReason,
                peer: peer,
                host: hostToken,
                relayName: relayName
            ) {
            case .success(let result):
                outcome = .success(result)
            case .failure(let failure):
                outcome = .failure(code: failure.code.rawValue, message: failure.message)
            }
        default:
            outcome = .failure(code: "bad_request", message: "Unknown op.")
        }

        // If the relay was removed (or unpaired) while we waited, drop any grant keyed to it
        // and do not answer the relay.
        guard relays.contains(where: { $0.relayID == relayID }) else {
            await broker.endGrants(forHost: hostToken)
            Self.logger.notice("relay dispatch: dropped, relay no longer paired relayID=\(relayID.uuidString, privacy: .public)")
            return
        }
        let elapsed = started.duration(to: .now)
        let ms = elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000
        switch outcome {
        case .success(let result):
            if traced {
                Self.logger.notice(
                    "relay dispatch: answered id=\(callID, privacy: .public) op=\(op, privacy: .public) ok total=\(ms)ms"
                )
            }
            replySuccess(callID: callID, result: result, to: connection)
        case .failure(let code, let message):
            Self.logger.error(
                "relay dispatch: answered id=\(callID, privacy: .public) op=\(op, privacy: .public) error code=\(code, privacy: .public) message=\(message, privacy: .public) total=\(ms)ms"
            )
            replyError(callID: callID, code: code, message: message, to: connection)
        }
    }

    private enum DispatchOutcome {
        case success(AgentJSON)
        case failure(code: String, message: String)
    }

    private func replySuccess(callID: String, result: AgentJSON, to connection: ApprovalConnectionID) {
        let limit = transport.replyLimit(connection)
        guard let data = RelayBrokerBridge.encodeResult(result) else {
            replyError(callID: callID, code: "internal_error", message: "Could not encode relay result.", to: connection)
            return
        }
        guard data.count <= AgentFrame.responseCap,
              let envelope = ApprovalRelayWire.relayReply(callID: callID, result: data, limit: limit)
        else {
            let cap = data.count > AgentFrame.responseCap ? AgentFrame.responseCap : limit.bytes
            replyError(callID: callID, code: "protocol_error", message: "Relay reply exceeds the \(cap)-byte limit.", to: connection)
            return
        }
        transport.send(envelope, to: connection)
    }

    private func replyError(callID: String?, code: String, message: String, to connection: ApprovalConnectionID) {
        let limit = transport.replyLimit(connection)
        guard let callID, let envelope = ApprovalRelayWire.relayReply(
            callID: callID, errorCode: code, message: message, limit: limit
        ) ?? ApprovalRelayWire.relayReply(
            callID: callID, errorCode: "protocol_error",
            message: "Relay error exceeds the \(limit.bytes)-byte limit.", limit: limit
        ) else {
            // A missing or unencodable correlation ID cannot carry even the fallback.
            transport.close(connection)
            return
        }
        transport.send(envelope, to: connection)
    }
}
