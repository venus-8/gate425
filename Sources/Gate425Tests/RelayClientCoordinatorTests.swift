import Foundation
import Network
import Testing
@testable import Gate425

/// Session call behaviour for the mini-side relay client. In-memory links; no real network.
@MainActor
struct RelayClientCoordinatorTests {

    final class FakeLink: RelayClientLink {
        var onReady: (() -> Void)?
        var onEnvelope: ((ApprovalEnvelope) -> Void)?
        var onClose: (() -> Void)?
        private(set) var sent: [ApprovalEnvelope] = []
        private(set) var started = false
        private(set) var startCount = 0
        private(set) var closed = false
        var autoReady = true
        var offerLargeFrames: Bool?
        private(set) var largeFramesEnabled = false
        func enableRelayClientFrames() { largeFramesEnabled = true }
        /// When set, ``start`` delivers a hello so ``RelayClientSession`` attaches.
        var autoAttachMacID: String?

        func start() {
            started = true
            startCount += 1
            if autoReady { onReady?() }
            if let macID = autoAttachMacID {
                var hello = ApprovalEnvelope(type: .hello)
                hello.relayLargeFrames = offerLargeFrames
                hello.macID = macID
                hello.macName = "gate"
                hello.attachChallenge = Data(repeating: 0x02, count: 32)
                onEnvelope?(hello)
            }
        }

        func send(_ envelope: ApprovalEnvelope) {
            sent.append(envelope)
        }

        func close() {
            closed = true
            onClose?()
        }

        func deliver(_ envelope: ApprovalEnvelope) {
            onEnvelope?(envelope)
        }
    }

    final class FakeLinks: RelayClientLinkFactory {
        var pairingLink = FakeLink()
        var sessionLink = FakeLink()
        private(set) var sessionLinkMakeCount = 0

        func makePairingLink(endpoint: NWEndpoint) -> any RelayClientLink { pairingLink }
        func makeSessionLink(endpoint: NWEndpoint, relayID: UUID, trustKey: Data) -> any RelayClientLink {
            sessionLinkMakeCount += 1
            return sessionLink
        }
    }

    private func sessionGate(_ server: PairedGateServer) -> RelayDiscoveredGate {
        RelayDiscoveredGate(
            macID: server.gateMacID,
            name: server.gateName,
            service: .session,
            endpoint: NWEndpoint.hostPort(host: "127.0.0.1", port: 9)
        )
    }

    private func makeMaintainHarness(
        server: PairedGateServer,
        discover: Bool = true
    ) -> (RelayClientCoordinator, FakeRelayMacBrowser, FakeLinks, ManualClock) {
        let clock = ManualClock()
        let browser = FakeRelayMacBrowser()
        if discover {
            browser.gatesOnStart = [sessionGate(server)]
        }
        let links = FakeLinks()
        links.sessionLink.autoAttachMacID = server.gateMacID
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: browser,
            links: links,
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: clock
        )
        return (coordinator, browser, links, clock)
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
        private(set) var items: [Item] = []
        func schedule(at date: Date, _ action: @escaping @MainActor () -> Void) -> any PhoneApprovalScheduledAction {
            let item = Item(date: date, action: action)
            items.append(item)
            return item
        }
        func fireDue() {
            let due = items.filter { $0.date <= now && $0.action != nil }
            for item in due {
                let action = item.action
                item.action = nil
                action?()
            }
        }
        func advance(_ seconds: TimeInterval) {
            now = now.addingTimeInterval(seconds)
            monotonicElapsed += seconds
            fireDue()
        }
    }

    private func makeServer() -> PairedGateServer {
        PairedGateServer(
            gateMacID: "gate-mac",
            gateName: "gate425 on MacBook",
            relayID: UUID(),
            trustKey: Data(repeating: 0x33, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    @Test func unreachableWhenNoGatePaired() async {
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        let result = await coordinator.call(
            op: "catalog",
            args: nil,
            identity: RelayWireIdentity(
                key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
            ),
            reason: nil
        )
        guard case .failure(let failure) = result else {
            Issue.record("expected failure")
            return
        }
        #expect(failure.code == .gateUnreachable)
        #expect(failure.message.contains("unreachable"))
    }

    @Test func unreachableWhenBrowseMissesWithinDeadline() async {
        let server = makeServer()
        let clock = ManualClock()
        let browser = FakeRelayMacBrowser()
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: browser,
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: clock
        )
        let task = Task {
            await coordinator.call(
                op: "status",
                args: nil,
                identity: RelayWireIdentity(
                    key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
                ),
                reason: nil
            )
        }
        // Let ensureSession schedule the 5 s deadline, then fire it.
        await Task.yield()
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        let result = await task.value
        guard case .failure(let failure) = result else {
            Issue.record("expected failure")
            return
        }
        #expect(failure.code == .gateUnreachable)
        #expect(failure.message.contains(server.gateName))
    }

    @Test func sessionCallRoundTripWithFakeLink() throws {
        let server = makeServer()
        let link = FakeLink()
        let session = RelayClientSession(link: link, server: server, deviceName: "mini")

        var attached = false
        session.start { result in
            if case .success = result { attached = true }
        }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.macName = server.gateName
        hello.attachChallenge = Data(repeating: 0x02, count: 32)
        link.deliver(hello)
        #expect(attached)
        #expect(link.sent.contains { $0.type == .attach && $0.role == ApprovalRelayWire.role })

        var replyResult: AgentJSON?
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude",
            detail: nil,
            pid: 9
        )
        session.call(
            callID: "c1",
            op: "status",
            args: nil,
            identity: identity,
            reason: "check"
        ) { result in
            if case .success(let reply) = result, let data = reply.result {
                replyResult = try? JSONDecoder().decode(AgentJSON.self, from: data)
            }
        }
        let call = try #require(link.sent.last { $0.type == .relayCall })
        #expect(call.callID == "c1")
        #expect(call.relayOp == "status")
        #expect(call.relayReason == "check")
        #expect(ApprovalRelayWire.identity(from: call)?.key == identity.key)

        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: "c1",
            result: try JSONEncoder().encode(AgentJSON.object(["grants": .array([])]))
        ))
        link.deliver(reply)
        #expect(replyResult == .object(["grants": .array([])]))
    }

    @Test func dropMidCallFailsInFlight() {
        let server = makeServer()
        let link = FakeLink()
        let session = RelayClientSession(link: link, server: server, deviceName: "mini")
        session.start { _ in }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.attachChallenge = Data(repeating: 0x03, count: 32)
        link.deliver(hello)

        var failure: RelayClientFailure?
        session.call(
            callID: "c2",
            op: "github_token",
            args: nil,
            identity: RelayWireIdentity(
                key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
            ),
            reason: nil
        ) { result in
            if case .failure(let error) = result { failure = error }
        }
        session.failInFlight(.connectionClosed)
        #expect(failure == .connectionClosed)
    }

    @Test func unreachableDeadlineConstantIsFiveSeconds() {
        #expect(RelayClientCoordinator.unreachableSeconds == 5)
    }

    /// Two concurrent calls on one session; replies arrive in reverse order.
    @Test func concurrentCallsCompleteWithRepliesInReverseOrder() throws {
        let server = makeServer()
        let link = FakeLink()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let session = RelayClientSession(
            link: link, server: server, deviceName: "mini", now: { now }
        )
        session.start { _ in }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.attachChallenge = Data(repeating: 0x11, count: 32)
        link.deliver(hello)
        #expect(session.isAttached)

        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
        )
        var first: AgentJSON?
        var second: AgentJSON?
        session.call(callID: "a", op: "github_token", args: nil, identity: identity, reason: nil) { result in
            if case .success(let reply) = result, let data = reply.result {
                first = try? JSONDecoder().decode(AgentJSON.self, from: data)
            }
        }
        session.call(callID: "b", op: "github_token", args: nil, identity: identity, reason: nil) { result in
            if case .success(let reply) = result, let data = reply.result {
                second = try? JSONDecoder().decode(AgentJSON.self, from: data)
            }
        }
        #expect(session.pendingCallCount == 2)

        let replyB = try #require(ApprovalRelayWire.relayReply(
            callID: "b",
            result: try JSONEncoder().encode(AgentJSON.object(["token": .string("tok-b")]))
        ))
        let replyA = try #require(ApprovalRelayWire.relayReply(
            callID: "a",
            result: try JSONEncoder().encode(AgentJSON.object(["token": .string("tok-a")]))
        ))
        link.deliver(replyB)
        #expect(second == .object(["token": .string("tok-b")]))
        #expect(first == nil)
        #expect(session.pendingCallCount == 1)
        link.deliver(replyA)
        #expect(first == .object(["token": .string("tok-a")]))
        #expect(session.pendingCallCount == 0)
        _ = now
    }

    /// A 60 s approval wait succeeds when heartbeats get pongs; stall does not kill attached.
    @Test func longApprovalWaitSurvivesHeartbeatsWithPongs() throws {
        let server = makeServer()
        let link = FakeLink()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let session = RelayClientSession(
            link: link, server: server, deviceName: "mini", now: { now }
        )
        session.start { _ in }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.attachChallenge = Data(repeating: 0x12, count: 32)
        link.deliver(hello)

        var replyResult: AgentJSON?
        session.call(
            callID: "slow",
            op: "github_token",
            args: nil,
            identity: RelayWireIdentity(
                key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
            ),
            reason: nil
        ) { result in
            if case .success(let reply) = result, let data = reply.result {
                replyResult = try? JSONDecoder().decode(AgentJSON.self, from: data)
            }
        }

        for _ in 0..<4 {
            now = now.addingTimeInterval(15)
            session.heartbeat(now: now)
            #expect(!session.isEnded)
            #expect(link.sent.last?.type == .ping)
            link.deliver(ApprovalEnvelope(type: .pong))
        }
        #expect(session.pendingCallCount == 1)

        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: "slow",
            result: try JSONEncoder().encode(AgentJSON.object(["token": .string("late")]))
        ))
        link.deliver(reply)
        #expect(replyResult == .object(["token": .string("late")]))
        #expect(session.isAttached)
    }

    /// A missed pong ends the session and fails every pending call.
    @Test func missedPongEndsSessionAndFailsPendingCalls() {
        let server = makeServer()
        let link = FakeLink()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let session = RelayClientSession(
            link: link, server: server, deviceName: "mini", now: { now }
        )
        session.start { _ in }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.attachChallenge = Data(repeating: 0x13, count: 32)
        link.deliver(hello)

        var failureA: RelayClientFailure?
        var failureB: RelayClientFailure?
        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
        )
        session.call(callID: "p1", op: "status", args: nil, identity: identity, reason: nil) { result in
            if case .failure(let error) = result { failureA = error }
        }
        session.call(callID: "p2", op: "catalog", args: nil, identity: identity, reason: nil) { result in
            if case .failure(let error) = result { failureB = error }
        }

        now = now.addingTimeInterval(15)
        session.heartbeat(now: now)
        #expect(link.sent.last?.type == .ping)
        now = now.addingTimeInterval(15)
        session.heartbeat(now: now)
        #expect(session.isEnded)
        #expect(failureA == .noAnswer)
        #expect(failureB == .noAnswer)
        #expect(session.pendingCallCount == 0)
    }

    /// Stall limit still applies while awaiting hello.
    @Test func awaitingHelloStillTimesOutOnStall() {
        let server = makeServer()
        let link = FakeLink()
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let session = RelayClientSession(
            link: link, server: server, deviceName: "mini", now: { now }
        )
        var attachFailure: RelayClientFailure?
        session.start { result in
            if case .failure(let error) = result { attachFailure = error }
        }
        now = now.addingTimeInterval(RelayClientSession.stallLimit + 1)
        session.heartbeat(now: now)
        #expect(session.isEnded)
        #expect(attachFailure == .noAnswer)
    }

    /// Full relay↔gate exchange through GateRelayCoordinator over a paired in-memory pipe.
    @Test func fullExchangeThroughGateCoordinator() async throws {
        let relayID = UUID()
        let trustKey = Data(repeating: 0x44, count: 32)
        let gateMacID = "gate-mac"
        let paired = PairedRelay(
            relayID: relayID,
            name: "mini",
            trustKey: trustKey,
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let server = PairedGateServer(
            gateMacID: gateMacID,
            gateName: "gate425 on MacBook",
            relayID: relayID,
            trustKey: trustKey,
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )

        let gateTransport = GateRelayCoordinatorTests.FakeTransport()
        let broker = GateRelayCoordinatorTests.FakeBroker()
        broker.tokenResult = .success(.object(["token": .string("ghs_pipe")]))
        let gate = GateRelayCoordinator(
            transport: gateTransport,
            store: InMemoryPairedRelayStore(relays: [paired]),
            broker: broker,
            macID: gateMacID,
            macName: "gate425 on MacBook",
            linkClock: GateRelayCoordinatorTests.ManualClock()
        )
        gate.start()

        let clientLink = FakeLink()
        let connectionID = gateTransport.connect(identity: relayID.uuidString)

        let session = RelayClientSession(link: clientLink, server: server, deviceName: "mini")
        var attachOK = false
        session.start { result in
            if case .success = result { attachOK = true }
        }

        let hello = try #require(gateTransport.lastSent(to: connectionID))
        #expect(hello.type == .hello)
        clientLink.deliver(hello)

        let attach = try #require(clientLink.sent.last { $0.type == .attach })
        gateTransport.onEnvelope?(connectionID, attach)
        #expect(attachOK)

        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude",
            detail: nil,
            pid: 7
        )
        var callResult: AgentJSON?
        let args = try JSONEncoder().encode(AgentJSON.object([
            "owner": .string("globex"),
            "repo": .string("gate425"),
            "permissions": .object(["contents": .string("read")]),
        ]))
        session.call(
            callID: "pipe-1",
            op: "github_token",
            args: args,
            identity: identity,
            reason: "build"
        ) { result in
            if case .success(let reply) = result, let data = reply.result {
                callResult = try? JSONDecoder().decode(AgentJSON.self, from: data)
            }
        }
        let call = try #require(clientLink.sent.last { $0.type == .relayCall })
        gateTransport.onEnvelope?(connectionID, call)

        for _ in 0..<50 {
            if gateTransport.sent.contains(where: { $0.envelope.type == .relayReply }) { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let reply = try #require(gateTransport.sent.last { $0.envelope.type == .relayReply }?.envelope)
        clientLink.deliver(reply)

        #expect(callResult == .object(["token": .string("ghs_pipe")]))
        #expect(broker.tokenCalls.count == 1)
        #expect(broker.tokenCalls[0].host == relayID.uuidString)
        #expect(broker.tokenCalls[0].reason == "build")
        #expect(broker.tokenCalls[0].clientKey == identity.key)
    }

    // MARK: - Autoconnect

    @Test func startWithStoredGateAttemptsSessionAndConnects() async {
        let server = makeServer()
        let (coordinator, _, links, _) = makeMaintainHarness(server: server)
        #expect(coordinator.reachability == .unreachable)

        coordinator.start()
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability != .connected {
            await Task.yield()
        }

        #expect(coordinator.reachability == .connected)
        #expect(links.sessionLinkMakeCount == 1)
        #expect(links.sessionLink.startCount == 1)
        #expect(coordinator.isGateReachable)
    }

    @Test func pairingFinishedAttemptsSessionWithoutAgentCall() async {
        let server = makeServer()
        let clock = ManualClock()
        let browser = FakeRelayMacBrowser()
        browser.gatesOnStart = [sessionGate(server)]
        let links = FakeLinks()
        links.sessionLink.autoAttachMacID = server.gateMacID
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(),
            browser: browser,
            links: links,
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: clock
        )
        #expect(coordinator.reachability == .unpaired)

        coordinator.finishPairingForTests(server)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability != .connected {
            await Task.yield()
        }

        #expect(coordinator.pairedGate == server)
        #expect(coordinator.reachability == .connected)
        #expect(links.sessionLinkMakeCount == 1)
    }

    @Test func failedAttemptSetsUnreachableThenRetriesAfterBackoff() async {
        let server = makeServer()
        let (coordinator, browser, links, clock) = makeMaintainHarness(server: server, discover: false)
        // First attempt: browse misses → unreachable within 5 s.
        coordinator.start()
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability != .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .connecting)
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability == .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .unreachable)
        #expect(links.sessionLinkMakeCount == 0)

        // After initial backoff, retry finds the gate.
        browser.gatesOnStart = [sessionGate(server)]
        clock.advance(RelayClientCoordinator.initialBackoffSeconds)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability != .connected {
            await Task.yield()
        }
        #expect(coordinator.reachability == .connected)
        #expect(links.sessionLinkMakeCount == 1)
    }

    /// Failed resolve attempts must restore ``browser.onResults`` so the chain stays at depth 0
    /// between attempts (and at most 1 while one attempt is live).
    @Test func failedAttemptsDoNotNestOnResultsHandlers() async {
        let server = makeServer()
        let (coordinator, _, _, clock) = makeMaintainHarness(server: server, discover: false)
        coordinator.start()

        var nextBackoff = RelayClientCoordinator.initialBackoffSeconds
        for attempt in 1...5 {
            await Task.yield()
            for _ in 0..<40 where coordinator.reachability != .connecting {
                await Task.yield()
            }
            #expect(coordinator.reachability == .connecting)
            #expect(coordinator.onResultsResolveDepth == 1)

            clock.advance(RelayClientCoordinator.unreachableSeconds)
            await Task.yield()
            for _ in 0..<40 where coordinator.reachability == .connecting {
                await Task.yield()
            }
            #expect(coordinator.reachability == .unreachable)
            #expect(coordinator.onResultsResolveDepth == 0)

            if attempt < 5 {
                clock.advance(nextBackoff)
                nextBackoff = min(nextBackoff * 2, RelayClientCoordinator.maxBackoffSeconds)
            }
        }
        #expect(coordinator.onResultsResolveDepth == 0)
    }

    @Test func agentCallDuringAttemptJoinsSameSession() async throws {
        let server = makeServer()
        let clock = ManualClock()
        let browser = FakeRelayMacBrowser()
        // Do not auto-publish: both maintain and call wait on the same browse.
        let links = FakeLinks()
        links.sessionLink.autoAttachMacID = server.gateMacID
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: browser,
            links: links,
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: clock
        )
        coordinator.start()
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability != .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .connecting)

        let callTask = Task {
            await coordinator.call(
                op: "status",
                args: nil,
                identity: RelayWireIdentity(
                    key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
                ),
                reason: nil
            )
        }
        // Let the call join the in-flight ensureSession waiters.
        await Task.yield()
        await Task.yield()

        browser.publish([sessionGate(server)])
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability != .connected {
            await Task.yield()
        }
        #expect(coordinator.reachability == .connected)
        #expect(links.sessionLinkMakeCount == 1)

        // Complete the agent call with a reply (do not wait on the 180 s budget).
        for _ in 0..<40 where links.sessionLink.sent.contains(where: { $0.type == .relayCall }) == false {
            await Task.yield()
        }
        let call = try #require(links.sessionLink.sent.last { $0.type == .relayCall })
        let callID = try #require(call.callID)
        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: callID,
            result: try JSONEncoder().encode(AgentJSON.object([:]))
        ))
        links.sessionLink.deliver(reply)
        let result = await callTask.value
        guard case .success = result else {
            Issue.record("expected success after joined session")
            return
        }
    }

    /// A failed agent `call` must not drop a pending maintain retry.
    @Test func failedAgentCallKeepsMaintainRetry() async {
        let server = makeServer()
        let (coordinator, browser, links, clock) = makeMaintainHarness(server: server, discover: false)
        coordinator.start()
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability != .connecting {
            await Task.yield()
        }
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability == .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .unreachable)

        // Retry is pending. An agent call cancels it at ensureSession entry and also fails.
        let callTask = Task {
            await coordinator.call(
                op: "status",
                args: nil,
                identity: RelayWireIdentity(
                    key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
                ),
                reason: nil
            )
        }
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability != .connecting {
            await Task.yield()
        }
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        let callResult = await callTask.value
        guard case .failure = callResult else {
            Issue.record("expected gate_unreachable from the agent call")
            return
        }
        #expect(coordinator.reachability == .unreachable)
        #expect(links.sessionLinkMakeCount == 0)

        // Maintain retry must still be scheduled and fire kickMaintain.
        browser.gatesOnStart = [sessionGate(server)]
        clock.advance(RelayClientCoordinator.initialBackoffSeconds)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability != .connected {
            await Task.yield()
        }
        #expect(coordinator.reachability == .connected)
        #expect(links.sessionLinkMakeCount == 1)
    }

    @Test func unpairStopsRetries() async {
        let server = makeServer()
        let (coordinator, browser, links, clock) = makeMaintainHarness(server: server, discover: false)
        coordinator.start()
        await Task.yield()
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability == .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .unreachable)

        coordinator.unpair()
        #expect(coordinator.reachability == .unpaired)
        browser.gatesOnStart = [sessionGate(server)]
        clock.advance(RelayClientCoordinator.initialBackoffSeconds)
        await Task.yield()
        #expect(links.sessionLinkMakeCount == 0)
        #expect(coordinator.reachability == .unpaired)
    }

    @Test func stopStopsRetries() async {
        let server = makeServer()
        let (coordinator, browser, links, clock) = makeMaintainHarness(server: server, discover: false)
        coordinator.start()
        await Task.yield()
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        await Task.yield()
        for _ in 0..<20 where coordinator.reachability == .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .unreachable)

        coordinator.stop()
        browser.gatesOnStart = [sessionGate(server)]
        clock.advance(RelayClientCoordinator.initialBackoffSeconds)
        await Task.yield()
        #expect(links.sessionLinkMakeCount == 0)
    }

    @Test func settingsTabsHideRemoteMacsInRelayMode() {
        let gateTabs = SettingsTab.visibleTabs(mode: .gate)
        let relayTabs = SettingsTab.visibleTabs(mode: .relay)
        #expect(gateTabs == [.sources, .grants, .iPhone, .gate, .mcp])
        #expect(relayTabs == gateTabs)
        #expect(SettingsTab.resolvedRawValue("remoteMacs") == SettingsTab.gate.rawValue)
        #expect(SettingsTab.resolvedRawValue("r2") == SettingsTab.sources.rawValue)
        #expect(SettingsTab.resolvedRawValue("githubApp") == SettingsTab.sources.rawValue)
    }

    // MARK: - Forwarded-call log

    private func attachedOverrideSession(
        server: PairedGateServer,
        link: FakeLink
    ) -> RelayClientSession {
        let session = RelayClientSession(link: link, server: server, deviceName: "mini")
        session.start { _ in }
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = server.gateMacID
        hello.macName = server.gateName
        hello.attachChallenge = Data(repeating: 0x42, count: 32)
        link.deliver(hello)
        return session
    }

    private func githubArgsJSON(owner: String, repo: String, permissions: [String: String]) throws -> Data {
        var perms: [String: AgentJSON] = [:]
        for (key, level) in permissions { perms[key] = .string(level) }
        return try JSONEncoder().encode(AgentJSON.object([
            "owner": .string(owner),
            "repo": .string(repo),
            "permissions": .object(perms),
        ]))
    }

    @Test func forwardedTokenCallRecordsWaitingThenRecentServed() async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session

        let args = try githubArgsJSON(
            owner: "acme",
            repo: "gate425",
            permissions: ["contents": "read"]
        )
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude Code",
            detail: nil,
            pid: 9
        )
        let task = Task {
            await coordinator.call(
                op: AgentOp.githubToken,
                args: args,
                identity: identity,
                reason: "relay live check"
            )
        }
        for _ in 0..<40 where coordinator.waitingCalls.isEmpty {
            await Task.yield()
        }
        #expect(coordinator.waitingCalls.count == 1)
        let waiting = try #require(coordinator.waitingCalls.first)
        #expect(waiting.clientLabel == "claude")
        #expect(waiting.providerLabel == "GitHub")
        #expect(waiting.summary == "gate425 · contents: read")
        #expect(waiting.reason == "relay live check")
        #expect(waiting.outcome == nil)

        let call = try #require(link.sent.last { $0.type == .relayCall })
        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: call.callID!,
            result: try JSONEncoder().encode(AgentJSON.object(["token": .string("t")]))
        ))
        link.deliver(reply)
        let result = await task.value
        guard case .success = result else {
            Issue.record("expected success")
            return
        }
        #expect(coordinator.waitingCalls.isEmpty)
        #expect(coordinator.recentCalls.count == 1)
        #expect(coordinator.recentCalls[0].outcome == .served)
    }

    @Test(arguments: [
        [AgentOp.walletAddress, "wallet-address", "sandbox"],
        [AgentOp.walletSend, "wallet-send", "sandbox"],
        [AgentOp.walletAddress, "wallet-address", "default"],
    ])
    func forwardedWalletCallKeepsOperationLabel(example: [String]) async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session
        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: nil
        )
        let op = example[0]
        let summary = example[2]
        let args = summary == "default" ? nil : try AgentJSONCoding.encode(AgentJSON.object([
            "wallet": .string(summary),
            "rpc_url": .string("https://rpc.example"),
        ]))
        let task = Task {
            await coordinator.call(op: op, args: args, identity: identity, reason: nil)
        }
        for _ in 0..<40 where coordinator.waitingCalls.isEmpty { await Task.yield() }
        let call = try #require(link.sent.last { $0.type == .relayCall })
        let callID = try #require(call.callID)
        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: callID, result: try AgentJSONCoding.encode(AgentJSON.object([:]))
        ))
        link.deliver(reply)
        _ = try await task.value.get()

        let recent = try #require(coordinator.recentCalls.first)
        #expect(recent.op == op)
        #expect(recent.summary == summary)
        #expect(recent.outcome == .served)
        #expect(UIFormatting.relayRecentDetailLine(op: recent.op, summary: recent.summary)
            == "\(example[1]) · \(summary)")
    }

    @Test func forwardedTokenCallRecordsDeniedAndUnreachable() async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session
        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: nil
        )

        let denyTask = Task {
            await coordinator.call(
                op: AgentOp.githubToken, args: nil, identity: identity, reason: nil
            )
        }
        for _ in 0..<40 where coordinator.waitingCalls.isEmpty { await Task.yield() }
        let denyCall = try #require(link.sent.last { $0.type == .relayCall })
        let denyReply = try #require(ApprovalRelayWire.relayReply(
            callID: denyCall.callID!, errorCode: "denied", message: "Owner denied."
        ))
        link.deliver(denyReply)
        let denyResult = await denyTask.value
        guard case .failure(let denyFailure) = denyResult else {
            Issue.record("expected deny")
            return
        }
        #expect(denyFailure.code == .denied)
        #expect(coordinator.recentCalls.first?.outcome == .denied)

        let unreachableTask = Task {
            await coordinator.call(
                op: AgentOp.infisicalToken, args: nil, identity: identity, reason: nil
            )
        }
        for _ in 0..<40 where coordinator.waitingCalls.isEmpty { await Task.yield() }
        session.failInFlight(.connectionClosed)
        let unreachableResult = await unreachableTask.value
        guard case .failure(let unreachableFailure) = unreachableResult else {
            Issue.record("expected unreachable")
            return
        }
        #expect(unreachableFailure.code == .gateUnreachable)
        #expect(coordinator.waitingCalls.isEmpty)
        #expect(coordinator.recentCalls.count == 2)
        #expect(coordinator.recentCalls[0].outcome == .gateUnreachable)
        #expect(coordinator.recentCalls[0].providerLabel == "Infisical")
    }

    @Test func catalogAndStatusAreNotRecordedInForwardedLog() async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session
        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "c", detail: nil, pid: nil
        )
        let task = Task {
            await coordinator.call(op: AgentOp.catalog, args: nil, identity: identity, reason: nil)
        }
        await Task.yield()
        #expect(coordinator.waitingCalls.isEmpty)
        let call = try #require(link.sent.last { $0.type == .relayCall })
        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: call.callID!,
            result: try JSONEncoder().encode(AgentJSON.object(["client": .string("claude")]))
        ))
        link.deliver(reply)
        _ = await task.value
        #expect(coordinator.waitingCalls.isEmpty)
        #expect(coordinator.recentCalls.isEmpty)
    }

    @Test func recentCallsCapKeepsNewestTwenty() async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session
        let identity = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: nil
        )
        #expect(RelayClientCoordinator.recentCallsCap == 20)

        for index in 0..<21 {
            let task = Task {
                await coordinator.call(
                    op: AgentOp.githubToken, args: nil, identity: identity, reason: "n\(index)"
                )
            }
            for _ in 0..<40 where coordinator.waitingCalls.isEmpty { await Task.yield() }
            let call = try #require(link.sent.last { $0.type == .relayCall })
            let reply = try #require(ApprovalRelayWire.relayReply(
                callID: call.callID!,
                result: try JSONEncoder().encode(AgentJSON.object(["token": .string("t\(index)")]))
            ))
            link.deliver(reply)
            _ = await task.value
        }
        #expect(coordinator.waitingCalls.isEmpty)
        #expect(coordinator.recentCalls.count == 20)
        #expect(coordinator.recentCalls.first?.reason == "n20")
        #expect(coordinator.recentCalls.last?.reason == "n1")
    }

    @Test func parseHostGrantsReadsStatusJSON() throws {
        let githubID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let infisicalID = UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")!
        let expires = Date(timeIntervalSince1970: 1_800_003_600)
        let json = GrantSummary.statusJSON([
            GrantSummary(
                id: githubID,
                clientProduct: "claude",
                clientName: "Claude Code",
                owner: "acme",
                issuedAt: Date(timeIntervalSince1970: 1_800_000_000),
                expiresAt: expires,
                repositories: ["*"],
                permissions: ["contents": "read"],
                processChain: "Claude Code",
                unverifiedReason: nil,
                approvedVia: .touchID,
                ttlHours: 4
            ),
            GrantSummary(
                id: infisicalID,
                clientProduct: "claude",
                clientName: "Claude Code",
                owner: "prod-ci",
                issuedAt: Date(timeIntervalSince1970: 1_800_000_000),
                expiresAt: expires,
                repositories: [],
                permissions: [:],
                processChain: "Claude Code",
                unverifiedReason: nil,
                approvedVia: .touchID,
                ttlHours: 4,
                provider: .infisical
            ),
        ])
        let rows = RelayClientCoordinator.parseHostGrants(json)
        #expect(rows.count == 2)
        let github = try #require(rows.first { $0.id == githubID })
        #expect(github.provider == .github)
        #expect(github.callerClassLabel == "AI agents")
        #expect(github.ownerOrIdentity == "acme")
        #expect(github.expiresAt == expires)
        let infisical = try #require(rows.first { $0.id == infisicalID })
        #expect(infisical.provider == .infisical)
        #expect(infisical.callerClassLabel == "AI agents")
        #expect(infisical.ownerOrIdentity == "prod-ci")
        #expect(infisical.expiresAt == expires)
    }

    @Test func refreshHostGrantsSkipsWhenNotConnectedAndDoesNotCancelRetry() async {
        let server = makeServer()
        let (coordinator, browser, links, clock) = makeMaintainHarness(server: server, discover: false)
        let keptGrant = RelayHostGrantRow(
            id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
            provider: .github,
            callerClassLabel: "AI agents",
            ownerOrIdentity: "acme",
            expiresAt: Date(timeIntervalSince1970: 1_800_003_600)
        )
        coordinator.replaceForwardedLogForTests(hostGrants: [keptGrant])
        coordinator.start()
        await Task.yield()
        clock.advance(RelayClientCoordinator.unreachableSeconds)
        await Task.yield()
        for _ in 0..<40 where coordinator.reachability == .connecting {
            await Task.yield()
        }
        #expect(coordinator.reachability == .unreachable)
        let makesBefore = links.sessionLinkMakeCount
        let sentBefore = links.sessionLink.sent.count

        await coordinator.refreshHostGrants()
        #expect(links.sessionLink.sent.count == sentBefore)
        #expect(links.sessionLinkMakeCount == makesBefore)
        #expect(coordinator.hostGrants == [keptGrant])

        coordinator.setReachabilityForTests(.connecting)
        await coordinator.refreshHostGrants()
        #expect(links.sessionLink.sent.count == sentBefore)
        #expect(links.sessionLinkMakeCount == makesBefore)
        #expect(coordinator.hostGrants == [keptGrant])

        // Maintain retry must still be armed (refresh must not have cancelRetry'd it).
        browser.gatesOnStart = [sessionGate(server)]
        clock.advance(RelayClientCoordinator.initialBackoffSeconds)
        await Task.yield()
        for _ in 0..<40 where links.sessionLinkMakeCount == makesBefore {
            await Task.yield()
        }
        #expect(links.sessionLinkMakeCount > makesBefore)
    }

    @Test func refreshHostGrantsSendsHostStatusWhenConnected() async throws {
        let server = makeServer()
        let link = FakeLink()
        let session = attachedOverrideSession(server: server, link: link)
        let coordinator = RelayClientCoordinator(
            store: InMemoryPairedGateServerStore(server: server),
            browser: FakeRelayMacBrowser(),
            links: FakeLinks(),
            ownMacID: "mini",
            deviceName: "mini",
            linkClock: ManualClock()
        )
        coordinator.sessionOverride = session
        coordinator.setReachabilityForTests(.connected)

        let task = Task { await coordinator.refreshHostGrants() }
        for _ in 0..<40 where link.sent.last(where: { $0.type == .relayCall }) == nil {
            await Task.yield()
        }
        let call = try #require(link.sent.last { $0.type == .relayCall })
        #expect(call.relayOp == "host_status")
        let grantID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let expires = Date(timeIntervalSince1970: 1_800_003_600)
        let payload = GrantSummary.statusJSON([
            GrantSummary(
                id: grantID,
                clientProduct: "claude",
                clientName: "Claude Code",
                owner: "acme",
                issuedAt: Date(timeIntervalSince1970: 1_800_000_000),
                expiresAt: expires,
                repositories: ["*"],
                permissions: [:],
                processChain: "Claude Code",
                unverifiedReason: nil,
                approvedVia: .touchID,
                ttlHours: 4
            ),
        ])
        let reply = try #require(ApprovalRelayWire.relayReply(
            callID: call.callID!,
            result: try JSONEncoder().encode(payload)
        ))
        link.deliver(reply)
        await task.value
        #expect(coordinator.hostGrants.count == 1)
        #expect(coordinator.hostGrants[0].ownerOrIdentity == "acme")
        #expect(link.sent.filter { $0.type == .relayCall && $0.relayOp == "host_status" }.count == 1)
    }
}

extension RelayClientCoordinatorTests {
    @Test func queuedApprovalStillReceivesItsReply() async throws {
        try await checkReplyAfter(queue: 150, approval: 70)
    }

    @Test func longestConfiguredApprovalStillReceivesItsReply() async throws {
        try await checkReplyAfter(queue: 0, approval: 600)
    }

    private func checkReplyAfter(queue: Int, approval: Int) async throws {
        let (coordinator, _, links, clock) = makeMaintainHarness(server: makeServer())
        coordinator.start()
        defer { coordinator.stop() }
        let link = links.sessionLink
        let task = Task {
            await coordinator.call(
                op: AgentOp.githubToken, args: nil,
                identity: RelayWireIdentity(key: "fixture", kind: "agentCLI", displayName: "test"), reason: nil
            )
        }
        for _ in 0..<100 where !link.sent.contains(where: { $0.type == .relayCall }) { await Task.yield() }
        let id = try #require(link.sent.last { $0.type == .relayCall }?.callID)
        for seconds in [queue, approval] {
            for _ in 0..<(seconds / 10) {
                clock.advance(10)
                link.deliver(ApprovalEnvelope(type: .pong))
            }
        }
        let json = AgentJSON.object(["token": .string("fixture")])
        link.deliver(try #require(ApprovalRelayWire.relayReply(callID: id, result: try JSONEncoder().encode(json))))
        #expect(try await task.value.get() == json)
    }

    @Test func legacyGateRejectsLargeCallPrecisely() async throws {
        let (coordinator, _, links, _) = makeMaintainHarness(server: makeServer())
        defer { coordinator.stop() }
        let result = await coordinator.call(
            op: AgentOp.kvEnv, args: Data(repeating: 65, count: 13 * 1024),
            identity: RelayWireIdentity(key: "k", kind: "agentCLI", displayName: "test"), reason: nil
        )
        guard case .failure(let failure) = result else {
            Issue.record("expected size failure")
            return
        }
        #expect(failure.code == .protocolError)
        #expect(failure.message.contains("16384"))
        #expect(!links.sessionLink.largeFramesEnabled)
        #expect(links.sessionLink.sent.first?.relayLargeFrames == nil)
        #expect(!links.sessionLink.sent.contains { $0.type == .relayCall })
        #expect(coordinator.isGateReachable)
    }

    @Test func negotiatedSessionTimesOutOneCallAndKeepsPinging() async throws {
        #expect(RelayApprovalBudget.seconds > ApprovalWait.maximumSeconds)
        #expect(RelayApprovalBudget.seconds < RelayClientCoordinator.attachedCallSeconds)
        let total = 2 * RelayClientCoordinator.unreachableSeconds + RelayClientCoordinator.attachedCallSeconds
        #expect(Duration.seconds(total) < AgentClientTimeout.operation)

        let (coordinator, _, links, clock) = makeMaintainHarness(server: makeServer())
        defer { coordinator.stop() }
        let link = links.sessionLink
        link.offerLargeFrames = true
        let task = Task {
            await coordinator.call(
                op: AgentOp.kvEnv, args: Data(repeating: 65, count: 13 * 1024),
                identity: RelayWireIdentity(key: "k", kind: "agentCLI", displayName: "test"), reason: nil
            )
        }
        for _ in 0..<100 where !link.sent.contains(where: { $0.type == .relayCall }) { await Task.yield() }
        try #require(link.sent.contains { $0.type == .relayCall })
        #expect(link.sent.first?.relayLargeFrames == true)
        #expect(link.largeFramesEnabled)
        for _ in 0..<41 {
            clock.advance(15)
            link.deliver(ApprovalEnvelope(type: .pong))
        }
        guard case .failure(let failure) = await task.value else {
            Issue.record("expected timeout")
            return
        }
        #expect(failure.code == .timeout)
        #expect(coordinator.isGateReachable)
        #expect(!link.closed)
    }
}

struct RelayApprovalBudgetTests {
    @Test func lateVerificationCannotIssueAGrant() async throws {
        let harness = BrokerHarness(script: .gated, approvalTimeout: ApprovalWait.maximumSeconds)
        let clock = harness.clock
        let start = ContinuousClock.now
        let budget = RelayApprovalBudget { start.advanced(by: .seconds(clock.now().timeIntervalSince(clock.start))) }
        clock.advance(seconds: 590)
        let task = Task {
            await RelayApprovalBudget.$current.withValue(budget) {
                await harness.code(BrokerTests.claudePeer)
            }
        }
        try await eventually { harness.authorizer.callCount == 1 }
        let pending = try #require(await harness.broker.snapshot().pendingAuthorizations.first)
        #expect(pending.deadline == clock.start.addingTimeInterval(RelayApprovalBudget.seconds))
        clock.advance(seconds: 16)
        harness.authorizer.release()
        #expect(await task.value == .timeout)
        #expect(await harness.broker.snapshot().grants.isEmpty)
        #expect(harness.minters.all.isEmpty)
    }

    @Test func shorterBudgetDoesNotCancelAnotherApproval() async throws {
        let h = BrokerHarness(script: .gated, approvalTimeout: ApprovalWait.defaultSeconds)
        let clock = h.clock
        let start = ContinuousClock.now
        let budget = RelayApprovalBudget { start.advanced(by: .seconds(clock.now().timeIntervalSince(clock.start))) }
        clock.advance(seconds: 590)
        let first = Task { await h.code(BrokerTests.claudePeer, permissions: ["contents": "write"]) }
        try await eventually { h.authorizer.callCount == 1 }
        let code = await RelayApprovalBudget.$current.withValue(budget) {
            await h.code(BrokerTests.claudePeer, permissions: ["contents": "write", "workflows": "write"])
        }
        #expect(code == .timeout)
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.cancellations == 0)
        h.authorizer.release()
        #expect(await first.value == nil)
    }

    @Test func expiryDuringKeyLoadDropsTheKeyAndPreventsGrantInsertion() async throws {
        let h = BrokerHarness()
        let clock = h.clock
        let start = ContinuousClock.now
        let budget = RelayApprovalBudget { start.advanced(by: .seconds(clock.now().timeIntervalSince(clock.start))) }
        let gate = FakeGate()
        await h.keys.setLoadGate(gate)
        let task = Task {
            await RelayApprovalBudget.$current.withValue(budget) {
                await h.code(BrokerTests.claudePeer)
            }
        }
        try await eventually { await h.keys.loadWaits == 1 }
        clock.advance(seconds: RelayApprovalBudget.seconds)
        gate.open()
        #expect(await task.value == .timeout)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.keys.drops == 1)
        #expect(await !h.keys.isKeyLoaded)
        #expect(h.minters.all.isEmpty)
    }
}
