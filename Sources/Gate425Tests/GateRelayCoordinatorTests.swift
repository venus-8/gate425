import CryptoKit
import Foundation
import Testing
@testable import Gate425

/// Gate-side relay attach and relayCall dispatch. Fake transport; no real network.
@MainActor
struct GateRelayCoordinatorTests {

    final class FakeTransport: ApprovalHostTransport {
        var onOpen: ((ApprovalConnectionID, ApprovalPeerKind) -> Void)?
        var onClose: ((ApprovalConnectionID) -> Void)?
        var onEnvelope: ((ApprovalConnectionID, ApprovalEnvelope) -> Void)?
        var onFailure: ((String) -> Void)?
        var onPairingFailure: ((String) -> Void)?
        private(set) var started = 0
        private(set) var stopped = 0
        private(set) var sessionKeys: [ApprovalSessionKey] = []
        private(set) var sent: [(connection: ApprovalConnectionID, envelope: ApprovalEnvelope)] = []
        private(set) var closed: [ApprovalConnectionID] = []
        var onReply: ((ApprovalEnvelope) -> Void)?
        private var negotiated = Set<ApprovalConnectionID>()

        func enableRelayHostFrames(_ connection: ApprovalConnectionID) {
            negotiated.insert(connection)
        }

        func replyLimit(_ connection: ApprovalConnectionID) -> ApprovalFraming.Limit {
            negotiated.contains(connection) ? .relayReply : .standard
        }
        private(set) var pairingAcceptedMacClients = false

        func start(macID: String, macName: String, sessionKeys: [ApprovalSessionKey]) {
            started += 1
            self.sessionKeys = sessionKeys
        }
        func updateSessionKeys(_ keys: [ApprovalSessionKey]) { sessionKeys = keys }
        func stop() { stopped += 1 }
        func startPairing(acceptingMacClients: Bool = false) {
            pairingAcceptedMacClients = acceptingMacClients
        }
        func stopPairing() {}
        func send(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
            sent.append((connection, envelope))
            if envelope.type == .relayReply { onReply?(envelope) }
        }
        func sendThenClose(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
            sent.append((connection, envelope))
            close(connection)
        }
        func close(_ connection: ApprovalConnectionID) {
            closed.append(connection)
            onClose?(connection)
        }

        func lastSent(to connection: ApprovalConnectionID) -> ApprovalEnvelope? {
            sent.last { $0.connection == connection }?.envelope
        }

        func connect(identity: String?) -> ApprovalConnectionID {
            let id = ApprovalConnectionID()
            onOpen?(id, .session(identity: identity))
            return id
        }
    }

    final class FakeBroker: RelayBrokerDispatching, @unchecked Sendable {
        struct TokenCall: Equatable {
            let owner: String
            let host: String?
            let relayName: String?
            let reason: String?
            let clientKey: String
        }
        private let lock = NSLock()
        private(set) var tokenCalls: [TokenCall] = []
        private(set) var endedHosts: [String] = []
        var tokenResult: Result<AgentJSON, BrokerFailure> = .success(.object(["token": .string("t")]))
        /// When true, `githubToken` waits until `completePendingToken` resumes it.
        var holdToken = false
        private var pendingToken: CheckedContinuation<Result<AgentJSON, BrokerFailure>, Never>?
        private(set) var tokenEntered = false

        func catalog(for client: AgentClientIdentity, host: String?) async -> AgentJSON {
            .object(["client": .string(client.displayName)])
        }
        func status(for client: AgentClientIdentity, host: String?) async -> AgentJSON {
            .object(["grants": .array([])])
        }
        func status(forHost host: String) async -> AgentJSON {
            .object(["grants": .array([]), "host": .string(host)])
        }
        func githubToken(
            arguments: ValidatedGitHubTokenArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            lock.withLock {
                tokenCalls.append(TokenCall(
                    owner: arguments.owner,
                    host: host,
                    relayName: relayName,
                    reason: reason,
                    clientKey: peer.client.key
                ))
                tokenEntered = true
            }
            if holdToken {
                return await withCheckedContinuation { cont in
                    lock.withLock { pendingToken = cont }
                }
            }
            return tokenResult
        }
        func completePendingToken(_ result: Result<AgentJSON, BrokerFailure>? = nil) {
            let cont: CheckedContinuation<Result<AgentJSON, BrokerFailure>, Never>? = lock.withLock {
                let c = pendingToken
                pendingToken = nil
                return c
            }
            cont?.resume(returning: result ?? tokenResult)
        }
        func infisicalToken(
            arguments: ValidatedInfisicalTokenArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "infisical_token is not stubbed."))
        }
        func infisicalSecrets(
            arguments: ValidatedInfisicalSecretsArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "infisical_secrets is not stubbed."))
        }
        func kubernetesToken(
            arguments: ValidatedKubernetesTokenArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "kubernetes_token is not stubbed."))
        }
        struct KVCall: Equatable {
            let arguments: ValidatedKVEnvArguments
            let host: String?
            let relayName: String?
            let reason: String?
            let clientKey: String
        }
        private(set) var kvCalls: [KVCall] = []
        var kvResult: Result<AgentJSON, BrokerFailure> = .failure(
            BrokerFailure(.internalError, "kv_env is not stubbed.")
        )
        func kvEnv(
            arguments: ValidatedKVEnvArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            lock.withLock {
                kvCalls.append(KVCall(
                    arguments: arguments,
                    host: host,
                    relayName: relayName,
                    reason: reason,
                    clientKey: peer.client.key
                ))
            }
            return kvResult
        }
        struct AwsCall: Equatable {
            let arguments: ValidatedAwsCredentialArguments
            let host: String?
            let relayName: String?
            let reason: String?
            let clientKey: String
        }
        private(set) var awsCalls: [AwsCall] = []
        var awsResult: Result<AgentJSON, BrokerFailure> = .failure(
            BrokerFailure(.internalError, "aws_credential is not stubbed.")
        )
        func awsCredential(
            arguments: ValidatedAwsCredentialArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            lock.withLock {
                awsCalls.append(AwsCall(
                    arguments: arguments,
                    host: host,
                    relayName: relayName,
                    reason: reason,
                    clientKey: peer.client.key
                ))
            }
            return awsResult
        }
        func walletAddress(
            arguments: ValidatedWalletAddressArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "wallet_address is not stubbed."))
        }
        func walletSend(
            arguments: ValidatedWalletSendArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "wallet_send is not stubbed."))
        }
        func repositories(
            arguments: ValidatedRepositoriesArguments,
            reason: String?,
            peer: AgentPeer,
            host: String?,
            relayName: String?
        ) async -> Result<AgentJSON, BrokerFailure> {
            .failure(BrokerFailure(.internalError, "repositories is not stubbed."))
        }
        func endGrants(forHost host: String) async {
            lock.withLock { endedHosts.append(host) }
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
        func schedule(at date: Date, _ action: @escaping @MainActor () -> Void) -> any PhoneApprovalScheduledAction {
            let item = Item(date: date, action: action)
            items.append(item)
            return item
        }
    }

    private func makeRelay(name: String = "mini") -> PairedRelay {
        PairedRelay(
            relayID: UUID(),
            name: name,
            trustKey: Data(repeating: 0x42, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    private func attach(
        transport: FakeTransport,
        relay: PairedRelay,
        macID: String,
        role: String? = ApprovalRelayWire.role,
        badProof: Bool = false,
        largeFrames: Bool? = nil
    ) throws -> ApprovalConnectionID {
        let id = transport.connect(identity: relay.relayID.uuidString)
        let hello = try #require(transport.lastSent(to: id))
        #expect(hello.type == .hello)
        let challenge = try #require(hello.attachChallenge)
        var attach = ApprovalSessionProof.attachEnvelope(
            approverID: relay.relayID,
            trustKey: badProof ? Data(repeating: 0x99, count: 32) : relay.trustKey,
            challenge: challenge,
            macID: macID,
            deviceName: nil
        )
        #expect(hello.relayLargeFrames == true)
        #expect(transport.replyLimit(id) == .standard)
        attach.relayLargeFrames = largeFrames
        attach.role = role
        transport.onEnvelope?(id, attach)
        return id
    }

    @Test(arguments: [false, true])
    func negotiatedKVRepliesAndLegacyFallback(upgraded: Bool) async throws {
        let relay = makeRelay()
        let transport = FakeTransport()
        let broker = FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport, store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker, macID: "mac-id", macName: "gate", linkClock: ManualClock()
        )
        coordinator.start()
        defer { coordinator.stop() }

        let rejected = try attach(transport: transport, relay: relay, macID: "mac-id", badProof: true, largeFrames: true)
        #expect(transport.closed.contains(rejected))
        #expect(transport.replyLimit(rejected) == .standard)
        let id = try attach(transport: transport, relay: relay, macID: "mac-id", largeFrames: upgraded ? true : nil)
        let limit = transport.replyLimit(id)
        #expect(limit == (upgraded ? .relayReply : .standard))

        let args = ValidatedKVEnvArguments(selector: .source("fixture"), keys: ["KEY"]).wireArgs
        let call = try #require(ApprovalRelayWire.relayCall(
            callID: "kv", op: "kv_env", args: try AgentJSONCoding.encode(args),
            identity: RelayWireIdentity(key: "fixture", kind: "agentCLI", displayName: "test"), reason: "test"
        ))
        let result = KVEnvReply(
            sourceName: "fixture", uid: "kv_test", secrets: ["KEY": String(repeating: "/", count: 13 * 1024)], missing: []
        ).json
        broker.kvResult = .success(result)
        let response = await withCheckedContinuation { continuation in
            transport.onReply = { continuation.resume(returning: $0) }
            transport.onEnvelope?(id, call)
        }
        let frame = try ApprovalFraming.encode(response, limit: limit)
        var decoder = ApprovalFraming.Decoder()
        let reply = try #require(try decoder.pop(frame, limit: limit))
        #expect(reply.callID == "kv")
        if upgraded {
            let data = try #require(reply.relayResult)
            #expect(try AgentJSONCoding.decode(AgentJSON.self, from: data) == result)
        } else {
            let error = try #require(reply.relayError)
            let fields = try JSONDecoder().decode([String: String].self, from: error)
            #expect(fields["code"] == "protocol_error")
            #expect(fields["message"]?.contains("16384") == true)
        }
    }

    @Test func attachGoodProofKeepsConnection() throws {
        let relay = makeRelay()
        let transport = FakeTransport()
        let broker = FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        #expect(transport.started == 1)
        let id = try attach(transport: transport, relay: relay, macID: "mac-id")
        #expect(!transport.closed.contains(id))
    }

    @Test func connectedRelayIDsTrackAttachAndClose() throws {
        let relayA = makeRelay(name: "a")
        let relayB = makeRelay(name: "b")
        let transport = FakeTransport()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relayA, relayB]),
            broker: FakeBroker(),
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        let host = GateRelayHost(coordinator: coordinator)
        coordinator.start()
        #expect(coordinator.connectedRelayIDs.isEmpty)
        #expect(host.connectedRelayIDs.isEmpty)

        let idA = try attach(transport: transport, relay: relayA, macID: "mac-id")
        #expect(coordinator.connectedRelayIDs == [relayA.relayID])
        #expect(host.connectedRelayIDs == [relayA.relayID])

        let idB = try attach(transport: transport, relay: relayB, macID: "mac-id")
        #expect(coordinator.connectedRelayIDs == [relayA.relayID, relayB.relayID])

        transport.close(idA)
        #expect(coordinator.connectedRelayIDs == [relayB.relayID])
        #expect(host.connectedRelayIDs == [relayB.relayID])

        transport.close(idB)
        #expect(coordinator.connectedRelayIDs.isEmpty)
        #expect(host.connectedRelayIDs.isEmpty)
    }

    @Test func attachBadProofCloses() throws {
        let relay = makeRelay()
        let transport = FakeTransport()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: FakeBroker(),
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay, macID: "mac-id", badProof: true)
        #expect(transport.closed.contains(id))
    }

    @Test func attachWrongRoleCloses() throws {
        let relay = makeRelay()
        let transport = FakeTransport()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: FakeBroker(),
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay, macID: "mac-id", role: "approver")
        #expect(transport.closed.contains(id))
    }

    @Test func relayedGithubTokenReachesBrokerWithIdentityAndHost() async throws {
        let relay = makeRelay(name: "mini.local")
        let transport = FakeTransport()
        let broker = FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay, macID: "mac-id")
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude Code",
            detail: nil,
            pid: 99
        )
        let args = try JSONEncoder().encode(AgentJSON.object([
            "owner": .string("acme"),
            "repo": .string("gate425"),
            "permissions": .object(["contents": .string("read")]),
        ]))
        let call = try #require(ApprovalRelayWire.relayCall(
            callID: "call-1",
            op: "github_token",
            args: args,
            identity: identity,
            reason: "review PR"
        ))
        transport.onEnvelope?(id, call)
        try await Task.sleep(for: .milliseconds(50))
        #expect(broker.tokenCalls.count == 1)
        #expect(broker.tokenCalls.first?.owner == "acme")
        #expect(broker.tokenCalls.first?.host == relay.relayID.uuidString)
        #expect(broker.tokenCalls.first?.relayName == "mini.local")
        #expect(broker.tokenCalls.first?.reason == "review PR")
        #expect(broker.tokenCalls.first?.clientKey == "agentCLI:/opt/claude")
        let reply = transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope
        #expect(reply?.callID == "call-1")
        #expect(reply?.relayResult != nil)
    }

    @Test func frameHostFieldCannotChangeGrantHost() async throws {
        let relay = makeRelay(name: "mini.local")
        let transport = FakeTransport()
        let broker = FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay, macID: "mac-id")
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: 1
        )
        let args = try JSONEncoder().encode(AgentJSON.object([
            "owner": .string("acme"),
            "repo": .string("gate425"),
            "permissions": .object(["contents": .string("read")]),
        ]))
        var call = try #require(ApprovalRelayWire.relayCall(
            callID: "spoof", op: "github_token", args: args, identity: identity
        ))
        // A legacy/hostile peer may still send a host JSON key; the gate must ignore it.
        // ApprovalEnvelope no longer has `host`; encode a raw frame with the key and decode.
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(call)) as! [String: Any]
        json["host"] = "other-relay-name"
        let raw = try JSONSerialization.data(withJSONObject: json)
        call = try JSONDecoder().decode(ApprovalEnvelope.self, from: raw)
        transport.onEnvelope?(id, call)
        try await Task.sleep(for: .milliseconds(50))
        #expect(broker.tokenCalls.first?.host == relay.relayID.uuidString)
        #expect(broker.tokenCalls.first?.relayName == "mini.local")
        #expect(broker.tokenCalls.first?.host != "other-relay-name")
    }

    @Test func relayCallBeforeAttachIsNotDispatched() async throws {
        let relay = makeRelay()
        let transport = FakeTransport()
        let broker = FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = transport.connect(identity: relay.relayID.uuidString)
        // Hello was sent; do not attach. A relayCall must not reach the broker.
        let identity = RelayWireIdentity(
            key: "k", kind: "unattributed", displayName: "x", detail: nil, pid: nil
        )
        let call = try #require(ApprovalRelayWire.relayCall(
            callID: "early", op: "catalog", args: nil, identity: identity
        ))
        transport.onEnvelope?(id, call)
        try await Task.sleep(for: .milliseconds(50))
        #expect(broker.tokenCalls.isEmpty)
        #expect(transport.closed.contains(id))
        #expect(transport.sent.filter { $0.envelope.type == .relayReply }.isEmpty)
    }

    @Test func removeRelayEndsGrantsAndClearsSessionKeysWithoutStoppingPairing() async throws {
        let relay = makeRelay(name: "mini")
        let transport = FakeTransport()
        let broker = FakeBroker()
        let store = InMemoryPairedRelayStore(relays: [relay])
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: store,
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        #expect(transport.started == 1)
        coordinator.openPairingWindow()
        #expect(transport.pairingAcceptedMacClients == true)
        coordinator.removeRelay(relay.relayID)
        try await Task.sleep(for: .milliseconds(50))
        #expect(store.load().isEmpty)
        #expect(broker.endedHosts == [relay.relayID.uuidString])
        // Session keys cleared; full stop() would also tear down pairing — must not happen.
        #expect(transport.sessionKeys.isEmpty)
        #expect(transport.stopped == 0)
        #expect(coordinator.pairing != .idle)
        coordinator.cancelPairing()
    }

    @Test func inFlightDispatchAfterRemoveDropsReplyAndEndsGrants() async throws {
        let relay = makeRelay(name: "mini")
        let transport = FakeTransport()
        let broker = FakeBroker()
        broker.holdToken = true
        let store = InMemoryPairedRelayStore(relays: [relay])
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: store,
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay, macID: "mac-id")
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: 1
        )
        let args = try JSONEncoder().encode(AgentJSON.object([
            "owner": .string("acme"),
            "repo": .string("gate425"),
            "permissions": .object(["contents": .string("read")]),
        ]))
        let call = try #require(ApprovalRelayWire.relayCall(
            callID: "pending", op: "github_token", args: args, identity: identity
        ))
        transport.onEnvelope?(id, call)
        // Wait until the broker has entered githubToken and is holding.
        for _ in 0..<50 {
            if broker.tokenEntered { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(broker.tokenEntered)
        coordinator.removeRelay(relay.relayID)
        try await Task.sleep(for: .milliseconds(20))
        let repliesBefore = transport.sent.filter { $0.envelope.type == .relayReply }.count
        broker.completePendingToken(.success(.object(["token": .string("late")])))
        try await Task.sleep(for: .milliseconds(50))
        let repliesAfter = transport.sent.filter { $0.envelope.type == .relayReply }.count
        #expect(repliesAfter == repliesBefore)
        #expect(broker.endedHosts.contains(relay.relayID.uuidString))
    }

    @Test func openPairingSetsMacClientTXT() {
        let transport = FakeTransport()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(),
            broker: FakeBroker(),
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.openPairingWindow()
        #expect(transport.pairingAcceptedMacClients == true)
        coordinator.cancelPairing()
    }

    @Test func openPairingRefusedAtCapacity() {
        let relays = (0..<ApprovalPairing.maximumPairedRelays).map { makeRelay(name: "r\($0)") }
        let transport = FakeTransport()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: relays),
            broker: FakeBroker(),
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: ManualClock()
        )
        coordinator.openPairingWindow()
        #expect(coordinator.pairing == .idle)
        #expect(transport.pairingAcceptedMacClients == false)
    }
}
