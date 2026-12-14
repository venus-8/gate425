import Foundation
import Network
import Observation
import os

/// Mini-side relay: pairing initiator, session client, reachability.
///
/// Keeps a session up on its own while paired in relay mode. Unreachable failures from an agent
/// call still resolve within ``unreachableSeconds``; an attached `github_token` waits up to the
/// approval wait plus slack.
@MainActor
@Observable
final class RelayClientCoordinator {
    static let unreachableSeconds: TimeInterval = 5
    /// Allow two five-second connection phases and five seconds for local socket work.
    static let attachedCallSeconds: TimeInterval =
        ApprovalWait.maximumSeconds + ApprovalWait.clientSlackSeconds - 3 * unreachableSeconds
    /// First retry delay after a failed maintain attempt; doubles up to ``maxBackoffSeconds``.
    static let initialBackoffSeconds: TimeInterval = 2
    static let maxBackoffSeconds: TimeInterval = 60

    private static let logger = Logger(subsystem: "app.gate425", category: "relay-client")

    enum PairingUIState: Equatable {
        case idle
        case searching
        case code(gateName: String, code: String)
        case done(gateName: String)
        case failed(String)
    }

    enum Reachability: Equatable {
        case unpaired
        case connecting
        case connected
        case unreachable
    }

    @ObservationIgnored private let store: any PairedGateServerStoring
    @ObservationIgnored private let browser: any RelayMacBrowsing
    @ObservationIgnored private let links: any RelayClientLinkFactory
    @ObservationIgnored private let linkClock: any PhoneApprovalClock
    @ObservationIgnored private let now: @MainActor () -> Date
    @ObservationIgnored private let deviceName: String
    let ownMacID: String

    private(set) var pairedGate: PairedGateServer?
    private(set) var pairing: PairingUIState = .idle
    private(set) var reachability: Reachability = .unpaired

    /// Agent token ops waiting on the gate right now. Newest last; UI reverses if needed.
    private(set) var waitingCalls: [RelayForwardedCall] = []
    /// Finished forwarded token ops this app run, newest first, capped at ``recentCallsCap``.
    private(set) var recentCalls: [RelayForwardedCall] = []
    /// Live grants the gate holds for this relay, from `host_status`.
    private(set) var hostGrants: [RelayHostGrantRow] = []

    static let recentCallsCap = 20

    @ObservationIgnored private var discovered: [RelayDiscoveredGate] = []
    @ObservationIgnored private var pairingAttempt: RelayClientPairing?
    @ObservationIgnored private var pairingEndpoint: NWEndpoint?
    @ObservationIgnored private var pairingDeadline: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var pairingComparisonDeadline: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var session: RelayClientSession?
    @ObservationIgnored private var connecting = false
    @ObservationIgnored private var connectWaiters: [CheckedContinuation<RelayClientSession, any Error>] = []
    @ObservationIgnored private var heartbeatTimer: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var maintainEnabled = false
    @ObservationIgnored private var maintainTask: Task<Void, Never>?
    @ObservationIgnored private var retryTimer: (any PhoneApprovalScheduledAction)?
    @ObservationIgnored private var backoffSeconds: TimeInterval = RelayClientCoordinator.initialBackoffSeconds

    /// Seam for tests: when set, ``call`` / maintain use this instead of browsing/connecting.
    @ObservationIgnored var sessionOverride: RelayClientSession?

    /// Nesting depth of ``connectNewSession`` resolve wrappers on ``browser.onResults`` (0 = base only).
    /// Each attempt installs one wrapper and must restore on settle.
    @ObservationIgnored private(set) var onResultsResolveDepth = 0

    init(
        store: any PairedGateServerStoring,
        browser: any RelayMacBrowsing,
        links: any RelayClientLinkFactory,
        ownMacID: String,
        deviceName: String,
        linkClock: any PhoneApprovalClock = SystemPhoneApprovalClock(),
        now: @escaping @MainActor () -> Date = { Date() }
    ) {
        self.store = store
        self.browser = browser
        self.links = links
        self.ownMacID = ownMacID
        self.deviceName = deviceName
        self.linkClock = linkClock
        self.now = now
        self.pairedGate = store.load()
        self.reachability = pairedGate == nil ? .unpaired : .unreachable
        browser.onResults = { [weak self] gates in
            self?.discovered = gates
            self?.browserUpdated()
        }
    }

    /// Enables maintain: connect now if a gate is paired (launch / mode switch to relay).
    func start() {
        maintainEnabled = true
        Self.logger.notice("client: maintain enabled")
        kickMaintain(reason: "start")
    }

    /// Stops maintain, pairing, and any live session (mode switch to gate / app quit).
    func stop() {
        maintainEnabled = false
        maintainTask?.cancel()
        maintainTask = nil
        cancelRetry()
        cancelPairing()
        tearDownSession(updateReachability: false)
        browser.stop()
        Self.logger.notice("client: maintain stopped")
    }

    // MARK: - Pairing

    /// Browse `_gate425-pair._tcp` and pair with the first (or named) open window.
    func beginPairing() {
        cancelPairing()
        guard pairedGate == nil else {
            pairing = .failed("Already paired. Unpair first.")
            return
        }
        pairing = .searching
        browser.start()
        pairingDeadline = linkClock.schedule(
            at: linkClock.now.addingTimeInterval(ApprovalPairingWindow.duration)
        ) { [weak self] in
            self?.pairingTimedOut(beforeCode: true)
        }
        // If a pairing window is already visible, connect now.
        browserUpdated()
    }

    func confirmPairing(matches: Bool) {
        pairingAttempt?.answer(matches: matches)
    }

    func cancelPairing() {
        pairingDeadline?.cancel()
        pairingDeadline = nil
        pairingComparisonDeadline?.cancel()
        pairingComparisonDeadline = nil
        pairingAttempt?.cancel()
        pairingAttempt = nil
        pairingEndpoint = nil
        if case .searching = pairing { /* keep browser for a moment */ }
        if case .code = pairing { /* */ }
        pairing = .idle
        // Stop browse when not needed for a live session or maintain attempt.
        if session == nil, !connecting { browser.stop() }
    }

    func unpair() {
        maintainEnabled = false
        maintainTask?.cancel()
        maintainTask = nil
        cancelRetry()
        cancelPairing()
        tearDownSession(updateReachability: false)
        _ = store.save(nil)
        pairedGate = nil
        reachability = .unpaired
        waitingCalls = []
        hostGrants = []
        browser.stop()
        Self.logger.notice("client: unpaired")
    }

    // MARK: - Calls

    /// Forwards one agent op. Completes with `gate_unreachable` within 5 s when the gate cannot
    /// be reached; while attached, waits up to ``attachedCallSeconds``.
    ///
    /// Token ops (`github_token` / `infisical_token`) are recorded in ``waitingCalls`` /
    /// ``recentCalls`` for the relay main window. Catalog / status / `host_status` are not.
    func call(
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) async -> Result<AgentJSON, RelayForwardFailure> {
        guard let gate = pairedGate else {
            let failure = RelayForwardFailure(
                code: .gateUnreachable,
                message: Self.unreachableMessage(gateName: nil)
            )
            return .failure(failure)
        }
        let callID = UUID().uuidString
        let recordsLog = Self.shouldRecordInLog(op: op)
        if recordsLog {
            beginForwardedCall(
                id: callID,
                op: op,
                args: args,
                identity: identity,
                reason: reason
            )
        }
        do {
            let session = try await ensureSession(for: gate)
            let result: Result<AgentJSON, RelayForwardFailure> = await withCheckedContinuation { continuation in
                var settled = false
                let budget = Self.attachedCallSeconds
                let deadline = linkClock.schedule(
                    at: linkClock.now.addingTimeInterval(budget)
                ) { [weak session] in
                    // A responsive session can still miss a call deadline.
                    guard !settled else { return }
                    settled = true
                    session?.cancelCall(callID: callID, with: .noAnswer)
                    continuation.resume(returning: .failure(RelayForwardFailure(
                        code: .timeout,
                        message: "The gate did not return this call in time. Its outcome is unknown."
                    )))
                }
                session.call(
                    callID: callID,
                    op: op,
                    args: args,
                    identity: identity,
                    reason: reason
                ) { result in
                    guard !settled else { return }
                    settled = true
                    deadline.cancel()
                    switch result {
                    case .success(let reply):
                        if let error = reply.error {
                            let code = AgentErrorCode(rawValue: error.code) ?? .internalError
                            continuation.resume(returning: .failure(RelayForwardFailure(
                                code: code,
                                message: error.message
                            )))
                        } else if let data = reply.result,
                                  let json = try? JSONDecoder().decode(AgentJSON.self, from: data)
                        {
                            continuation.resume(returning: .success(json))
                        } else if reply.result == nil {
                            continuation.resume(returning: .success(.object([:])))
                        } else {
                            continuation.resume(returning: .failure(RelayForwardFailure(
                                code: .protocolError,
                                message: "The gate's reply was not valid JSON."
                            )))
                        }
                    case .failure(.requestTooLarge(let limit)):
                        continuation.resume(returning: .failure(RelayForwardFailure(
                            code: .protocolError,
                            message: "Relay request exceeds the \(limit)-byte limit."
                        )))
                    case .failure(.malformed):
                        continuation.resume(returning: .failure(RelayForwardFailure(
                            code: .protocolError, message: "Malformed relay message."
                        )))
                    case .failure:
                        continuation.resume(returning: .failure(RelayForwardFailure(
                            code: .gateUnreachable,
                            message: Self.unreachableMessage(gateName: gate.gateName)
                        )))
                    }
                }
            }
            if recordsLog {
                finishForwardedCall(id: callID, result: result)
            }
            return result
        } catch {
            let failure = RelayForwardFailure(
                code: .gateUnreachable,
                message: Self.unreachableMessage(gateName: gate.gateName)
            )
            if recordsLog {
                finishForwardedCall(id: callID, result: .failure(failure))
            }
            return .failure(failure)
        }
    }

    /// Fetches live grants for this relay via `host_status` when connected. Clears when unpaired.
    /// When not connected, keeps the last list and does not hop (avoids cancelling maintain
    /// backoff via ``ensureSession``). Not recorded in the forwarded-call log.
    func refreshHostGrants() async {
        guard pairedGate != nil else {
            hostGrants = []
            return
        }
        guard reachability == .connected else {
            return
        }
        let identity = RelayWireIdentity(
            key: "gate425.relay-ui",
            kind: "application",
            displayName: "Gate425",
            detail: nil,
            pid: nil
        )
        switch await call(op: "host_status", args: nil, identity: identity, reason: nil) {
        case .success(let json):
            hostGrants = Self.parseHostGrants(json)
        case .failure:
            // Keep the last successful list when the hop fails mid-refresh.
            break
        }
    }

    /// Test seam: seed waiting / recent / host grants without a live hop.
    func replaceForwardedLogForTests(
        waiting: [RelayForwardedCall] = [],
        recent: [RelayForwardedCall] = [],
        hostGrants: [RelayHostGrantRow] = []
    ) {
        waitingCalls = waiting
        recentCalls = recent
        self.hostGrants = hostGrants
    }

    /// Test seam: set reachability without a live hop (refresh / UI tests).
    func setReachabilityForTests(_ value: Reachability) {
        reachability = value
    }

    /// Whether a live attached session exists (for local `ping`).
    var isGateReachable: Bool {
        if let session, session.isAttached { return true }
        return reachability == .connected
    }

    nonisolated static func unreachableMessage(gateName: String?) -> String {
        let name = gateName?.isEmpty == false ? gateName! : "the gate"
        return "\(name) is unreachable: it may be asleep or off the network."
    }

    // MARK: - Maintain

    /// Test seam: same success path as ``pairingFinished(.paired)`` without a SAS exchange.
    func finishPairingForTests(_ server: PairedGateServer) {
        pairingFinished(.paired(server))
    }

    private func kickMaintain(reason: String) {
        guard maintainEnabled, let gate = pairedGate else { return }
        if let session, session.isAttached {
            reachability = .connected
            return
        }
        if connecting || maintainTask != nil { return }
        cancelRetry()
        reachability = .connecting
        Self.logger.notice("client: maintain attempt (\(reason, privacy: .public))")
        maintainTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.maintainTask = nil }
            do {
                _ = try await self.ensureSession(for: gate)
                guard !Task.isCancelled else { return }
                self.backoffSeconds = Self.initialBackoffSeconds
                Self.logger.notice("client: maintain connected")
            } catch {
                guard !Task.isCancelled else { return }
                // ensureSession already set unreachable and scheduled retry when maintain is on.
                Self.logger.notice(
                    "client: maintain failed (\(String(describing: error), privacy: .public))"
                )
            }
        }
    }

    private func scheduleRetry() {
        guard maintainEnabled, pairedGate != nil else { return }
        cancelRetry()
        let delay = backoffSeconds
        Self.logger.notice("client: maintain retry in \(delay, privacy: .public)s")
        retryTimer = linkClock.schedule(
            at: linkClock.now.addingTimeInterval(delay)
        ) { [weak self] in
            guard let self else { return }
            self.retryTimer = nil
            self.backoffSeconds = min(self.backoffSeconds * 2, Self.maxBackoffSeconds)
            self.kickMaintain(reason: "retry")
        }
    }

    private func cancelRetry() {
        retryTimer?.cancel()
        retryTimer = nil
    }

    // MARK: - Internals

    private func browserUpdated() {
        if case .searching = pairing, pairingAttempt == nil {
            if let candidate = discovered.first(where: { $0.service == .pairing }) {
                connectPairing(to: candidate)
            }
        }
    }

    private func connectPairing(to gate: RelayDiscoveredGate) {
        guard pairingAttempt == nil else { return }
        pairingEndpoint = gate.endpoint
        let link = links.makePairingLink(endpoint: gate.endpoint)
        let attempt = RelayClientPairing(
            link: link,
            deviceName: deviceName,
            now: { [now] in now() },
            onCode: { [weak self] code in
                self?.showCode(gateName: gate.name, code: code)
            },
            onFinish: { [weak self] outcome in
                self?.pairingFinished(outcome)
            }
        )
        pairingAttempt = attempt
        attempt.start()
    }

    private func showCode(gateName: String, code: PairingSAS) {
        pairingDeadline?.cancel()
        pairingDeadline = nil
        pairing = .code(gateName: gateName, code: code.grouped)
        pairingComparisonDeadline = linkClock.schedule(
            at: linkClock.now.addingTimeInterval(ApprovalPairing.comparisonSeconds)
        ) { [weak self] in
            self?.pairingTimedOut(beforeCode: false)
        }
    }

    private func pairingTimedOut(beforeCode: Bool) {
        pairingAttempt?.timeOut()
        if pairingAttempt == nil {
            pairing = .failed(beforeCode ? "No gate answered in time." : "Pairing timed out.")
            if session == nil, !connecting { browser.stop() }
        }
    }

    private func pairingFinished(_ outcome: RelayClientPairing.Outcome) {
        pairingDeadline?.cancel()
        pairingDeadline = nil
        pairingComparisonDeadline?.cancel()
        pairingComparisonDeadline = nil
        pairingAttempt = nil
        if session == nil, !connecting { browser.stop() }
        switch outcome {
        case .paired(let server):
            guard store.save(server) else {
                pairing = .failed("Could not save the pairing.")
                return
            }
            pairedGate = server
            pairing = .done(gateName: server.gateName)
            maintainEnabled = true
            kickMaintain(reason: "paired")
        case .failed(let error):
            pairing = .failed(String(describing: error))
        case .malformed:
            pairing = .failed("Malformed pairing exchange.")
        case .connectionClosed:
            pairing = .failed("Connection closed.")
        case .noAnswer:
            pairing = .failed("No gate answered in time.")
        case .timedOut:
            pairing = .failed("Pairing timed out.")
        }
    }

    private func ensureSession(for gate: PairedGateServer) async throws -> RelayClientSession {
        if let sessionOverride {
            reachability = .connected
            return sessionOverride
        }
        if let session, session.isAttached { return session }
        if connecting {
            return try await withCheckedThrowingContinuation { continuation in
                connectWaiters.append(continuation)
            }
        }
        cancelRetry()
        connecting = true
        reachability = .connecting
        Self.logger.notice("client: connecting to gateMacID=\(gate.gateMacID, privacy: .public)")
        defer {
            connecting = false
        }
        do {
            let attached = try await connectNewSession(for: gate)
            let waiters = connectWaiters
            connectWaiters = []
            for waiter in waiters { waiter.resume(returning: attached) }
            return attached
        } catch {
            let waiters = connectWaiters
            connectWaiters = []
            for waiter in waiters { waiter.resume(throwing: error) }
            if pairedGate != nil, session?.isAttached != true {
                reachability = .unreachable
                // Agent call and maintain share this path; a failed attempt must not drop the
                // maintain retry (cancelRetry at entry would otherwise leave the mini stuck).
                if maintainEnabled {
                    scheduleRetry()
                }
            }
            throw error
        }
    }

    private func connectNewSession(for gate: PairedGateServer) async throws -> RelayClientSession {
        tearDownSession(updateReachability: false)

        // Resolve session endpoint within unreachableSeconds.
        browser.start()
        let endpoint: NWEndpoint = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<NWEndpoint, any Error>) in
            var settled = false
            // Re-check current browse results and watch updates.
            // Install a resolve wrapper; restore `previous` on settle so retries
            // do not nest without bound.
            let previous = browser.onResults
            onResultsResolveDepth += 1
            let browserRef = browser
            let restoreOnResults: () -> Void = { [weak self] in
                browserRef.onResults = previous
                self?.onResultsResolveDepth -= 1
            }
            let deadline = linkClock.schedule(
                at: linkClock.now.addingTimeInterval(Self.unreachableSeconds)
            ) {
                guard !settled else { return }
                settled = true
                restoreOnResults()
                continuation.resume(throwing: RelayClientFailure.noAnswer)
            }
            let tryResolve: () -> Void = { [weak self] in
                guard let self, !settled else { return }
                if let found = self.discovered.first(where: {
                    $0.service == .session && $0.macID == gate.gateMacID
                }) {
                    settled = true
                    deadline.cancel()
                    restoreOnResults()
                    continuation.resume(returning: found.endpoint)
                }
            }
            browser.onResults = { [weak self] gates in
                self?.discovered = gates
                previous?(gates)
                tryResolve()
            }
            tryResolve()
        }

        let link = links.makeSessionLink(
            endpoint: endpoint,
            relayID: gate.relayID,
            trustKey: gate.trustKey
        )
        let session = RelayClientSession(
            link: link,
            server: gate,
            deviceName: deviceName,
            now: { [now] in now() }
        )
        self.session = session
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            var settled = false
            let deadline = linkClock.schedule(
                at: linkClock.now.addingTimeInterval(Self.unreachableSeconds)
            ) {
                guard !settled else { return }
                settled = true
                session.close()
                continuation.resume(throwing: RelayClientFailure.noAnswer)
            }
            session.start { result in
                guard !settled else { return }
                settled = true
                deadline.cancel()
                switch result {
                case .success:
                    continuation.resume()
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }
        }
        reachability = .connected
        armHeartbeat()
        return session
    }

    private func armHeartbeat() {
        heartbeatTimer?.cancel()
        heartbeatTimer = linkClock.schedule(at: linkClock.now.addingTimeInterval(15)) { [weak self] in
            guard let self else { return }
            self.session?.heartbeat(now: self.linkClock.now)
            if self.session?.isEnded == true {
                Self.logger.notice("client: session ended (heartbeat)")
                self.tearDownSession(updateReachability: true)
                self.scheduleRetry()
            } else {
                self.armHeartbeat()
            }
        }
    }

    private func tearDownSession(updateReachability: Bool) {
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        session?.close()
        session = nil
        if updateReachability, pairedGate != nil, !connecting {
            reachability = .unreachable
        }
        if case .idle = pairing, !connecting { browser.stop() }
    }

    // MARK: - Forwarded-call log

    private static func shouldRecordInLog(op: String) -> Bool {
        op == AgentOp.githubToken || op == AgentOp.infisicalToken || op == AgentOp.infisicalSecrets
            || op == AgentOp.kubernetesToken || op == AgentOp.awsCredential
            || op == AgentOp.walletAddress || op == AgentOp.walletSend || op == AgentOp.kvEnv
    }

    private func beginForwardedCall(
        id: String,
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) {
        let entry = RelayForwardedCall(
            id: id,
            clientLabel: UIFormatting.relayClientLabel(identity: identity),
            providerLabel: UIFormatting.relayProviderLabel(op: op),
            op: op,
            summary: UIFormatting.relayRequestSummary(op: op, args: args),
            reason: AgentReasonText.sanitize(reason),
            startedAt: now(),
            outcome: nil,
            endedAt: nil
        )
        waitingCalls.append(entry)
    }

    private func finishForwardedCall(
        id: String,
        result: Result<AgentJSON, RelayForwardFailure>
    ) {
        guard let index = waitingCalls.firstIndex(where: { $0.id == id }) else { return }
        var entry = waitingCalls.remove(at: index)
        switch result {
        case .success:
            entry.outcome = .served
        case .failure(let failure):
            entry.outcome = RelayCallOutcome.from(errorCode: failure.code)
        }
        entry.endedAt = now()
        recentCalls.insert(entry, at: 0)
        if recentCalls.count > Self.recentCallsCap {
            recentCalls = Array(recentCalls.prefix(Self.recentCallsCap))
        }
    }

    /// Parses `GrantSummary.statusJSON` into relay host-grant rows.
    nonisolated static func parseHostGrants(_ json: AgentJSON) -> [RelayHostGrantRow] {
        guard case .object(let root) = json,
              case .array(let grants)? = root["grants"]
        else { return [] }
        return grants.compactMap { item -> RelayHostGrantRow? in
            guard case .object(let object) = item,
                  case .string(let idRaw)? = object["grant_id"],
                  let id = UUID(uuidString: idRaw),
                  case .string(let owner)? = object["owner"],
                  case .string(let expiresRaw)? = object["grant_expires_at"],
                  let expiresAt = try? Date(expiresRaw, strategy: .iso8601)
            else { return nil }
            let provider: AuditProvider
            if case .string(let raw)? = object["provider"],
               let parsed = AuditProvider(rawValue: raw)
            {
                provider = parsed
            } else {
                provider = .github
            }
            let clientProduct: String
            if case .string(let client)? = object["client"] {
                clientProduct = client
            } else {
                clientProduct = "unattributed"
            }
            return RelayHostGrantRow(
                id: id,
                provider: provider,
                callerClassLabel: UIFormatting.relayCallerClassLabel(clientProduct: clientProduct),
                ownerOrIdentity: owner,
                expiresAt: expiresAt
            )
        }
    }
}
