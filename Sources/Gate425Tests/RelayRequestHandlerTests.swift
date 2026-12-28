import Foundation
import Testing
@testable import Gate425

/// Forwarding in relay mode: identity + reason, unreachable, peer identity from verified peer.
struct RelayRequestHandlerTests {

    final class FakeGateway: RelayGateway, @unchecked Sendable {
        struct ForwardCall: Equatable {
            let op: String
            let args: AgentJSON?
            let reason: String?
            let identityKey: String
            let identityKind: String
        }

        private let lock = NSLock()
        private(set) var calls: [ForwardCall] = []
        var ping = RelayPingInfo(gateName: "MacBook", reachable: true)
        var catalogResult: Result<AgentJSON, RelayForwardFailure> = .success(.object([
            "ttl_seconds": .object([:]),
            "elevation_ttl_seconds": .number(3_600),
        ]))
        var forwardResult: Result<AgentJSON, RelayForwardFailure> = .success(
            .object(["ok": .bool(true)])
        )

        func pingInfo() async -> RelayPingInfo { ping }

        func forward(
            op: String,
            args: Data?,
            identity: RelayWireIdentity,
            reason: String?
        ) async -> Result<AgentJSON, RelayForwardFailure> {
            lock.withLock {
                calls.append(ForwardCall(
                    op: op,
                    args: args.flatMap { try? JSONDecoder().decode(AgentJSON.self, from: $0) },
                    reason: reason,
                    identityKey: identity.key,
                    identityKind: identity.kind
                ))
            }
            return op == AgentOp.catalog ? catalogResult : forwardResult
        }
    }

    private let peer = AgentPeer(
        pid: 42,
        client: AgentClientIdentity(
            key: "agentCLI:/opt/claude",
            kind: .agentCLI,
            displayName: "Claude Code",
            detail: nil
        )
    )

    @Test func forwardingSendsIdentityAndReasonAndReturnsGateReply() async {
        let gateway = FakeGateway()
        gateway.forwardResult = .success(.object(["token": .string("ghs_x")]))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.githubToken, args: ["owner": .string("acme")], reason: "clone"),
            from: peer
        )
        #expect(response.ok)
        #expect(response.result == .object(["token": .string("ghs_x")]))
        #expect(gateway.calls.count == 1)
        #expect(gateway.calls[0].op == AgentOp.githubToken)
        #expect(gateway.calls[0].reason == "clone")
        #expect(gateway.calls[0].identityKey == peer.client.key)
        #expect(gateway.calls[0].identityKind == "agentCLI")
    }

    @Test func forwardingIncludesInfisicalToken() async {
        let gateway = FakeGateway()
        gateway.forwardResult = .success(.object(["token": .string("st_x")]))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.infisicalToken, args: ["identity": .string("prod")], reason: "read"),
            from: peer
        )
        #expect(response.ok)
        #expect(response.result == .object(["token": .string("st_x")]))
        #expect(gateway.calls.count == 1)
        #expect(gateway.calls[0].op == AgentOp.infisicalToken)
        #expect(gateway.calls[0].reason == "read")
        #expect(gateway.calls[0].identityKey == peer.client.key)
    }

    @Test func forwardingIncludesKubernetesToken() async {
        let gateway = FakeGateway()
        gateway.forwardResult = .success(.object(["token": .string("eyJ_x")]))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.kubernetesToken, args: ["cluster": .string("prod")], reason: "run"),
            from: peer
        )
        #expect(response.ok)
        #expect(response.result == .object(["token": .string("eyJ_x")]))
        #expect(gateway.calls.count == 1)
        #expect(gateway.calls[0].op == AgentOp.kubernetesToken)
        #expect(gateway.calls[0].reason == "run")
        #expect(gateway.calls[0].identityKey == peer.client.key)
    }

    @Test func newRelayForwardsExactSecondsToNewGate() async {
        let gateway = FakeGateway()
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.githubToken, args: ["ttl_seconds": .number(90)], reason: "short task"),
            from: peer
        )
        #expect(response.ok)
        #expect(gateway.calls.map(\.op) == [AgentOp.catalog, AgentOp.githubToken])
        #expect(gateway.calls[1].args == .object(["ttl_seconds": .number(90)]))
    }

    @Test func newRelayConvertsExactlyRepresentableSecondsForOldGate() async {
        let gateway = FakeGateway()
        gateway.catalogResult = .success(.object([
            "ttl_hours": .object([
                "min": .number(1), "default": .number(4), "max": .number(24), "policy_max": .number(24),
            ]),
            "elevation_ttl_hours": .number(1),
        ]))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.infisicalToken, args: ["ttl_seconds": .number(7_200)], reason: "two hours"),
            from: peer
        )
        #expect(response.ok)
        #expect(gateway.calls[1].args == .object(["ttl_hours": .number(2)]))
    }

    @Test func newRelayNormalizesLegacyHourRequestForNewGate() async {
        let gateway = FakeGateway()
        let response = await RelayRequestHandler(gateway: gateway).handle(
            AgentRequest(op: AgentOp.infisicalToken, args: ["ttl_hours": .number(2)], reason: "legacy caller"),
            from: peer
        )
        #expect(response.ok)
        #expect(gateway.calls[1].args == .object(["ttl_seconds": .number(7_200)]))
    }

    @Test func newRelayRefusesUnrepresentableSecondsForOldGate() async {
        let gateway = FakeGateway()
        gateway.catalogResult = .success(.object(["ttl_hours": .object([:])]))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.kubernetesToken, args: ["ttl_seconds": .number(90)], reason: "short task"),
            from: peer
        )
        #expect(!response.ok)
        #expect(response.error?.code == AgentErrorCode.badRequest.rawValue)
        #expect(response.error?.message.contains("whole-hour") == true)
        #expect(gateway.calls.map(\.op) == [AgentOp.catalog])
    }

    @Test func relayNormalizesLegacyCatalogBoundsToSeconds() async {
        let gateway = FakeGateway()
        gateway.catalogResult = .success(.object([
            "ttl_hours": .object([
                "min": .number(1), "default": .number(4), "max": .number(24), "policy_max": .number(20),
            ]),
            "elevation_ttl_hours": .number(1),
        ]))
        let response = await RelayRequestHandler(gateway: gateway).handle(
            AgentRequest(op: AgentOp.catalog, reason: "discover"),
            from: peer
        )
        #expect(response.result == .object([
            "ttl_seconds": .object([
                "min": .number(3_600), "default": .number(14_400), "max": .number(86_400), "policy_max": .number(72_000),
            ]),
            "elevation_ttl_seconds": .number(3_600),
        ]))
    }

    @Test func pingReportsGateReachabilityLocally() async {
        let gateway = FakeGateway()
        gateway.ping = RelayPingInfo(gateName: "MacBook Pro", reachable: false)
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(AgentRequest(op: AgentOp.ping), from: peer)
        #expect(response.ok)
        guard case .object(let obj) = response.result else {
            Issue.record("expected object")
            return
        }
        #expect(obj["version"] == .number(Double(AgentProtocol.version)))
        guard case .object(let gate) = obj["gate"] else {
            Issue.record("expected gate object")
            return
        }
        #expect(gate["name"] == .string("MacBook Pro"))
        #expect(gate["reachable"] == .bool(false))
        #expect(gateway.calls.isEmpty)
    }

    @Test func gateUnreachableReturnedAsWireError() async {
        let gateway = FakeGateway()
        gateway.catalogResult = .failure(RelayForwardFailure(
            code: .gateUnreachable,
            message: RelayClientCoordinator.unreachableMessage(gateName: "MacBook")
        ))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(AgentRequest(op: AgentOp.catalog), from: peer)
        #expect(!response.ok)
        #expect(response.error?.code == AgentErrorCode.gateUnreachable.rawValue)
        #expect(response.error?.message.contains("MacBook") == true)
        #expect(response.error?.message.contains("asleep") == true)
    }

    @Test func modeAwareRoutesByMode() async {
        final class ModeBox: @unchecked Sendable {
            var mode: AppMode = .relay
        }
        let gateway = FakeGateway()
        gateway.forwardResult = .success(.object(["relayed": .bool(true)]))
        let relay = RelayRequestHandler(gateway: gateway)
        let gate = PingAgentRequestHandler()
        let box = ModeBox()
        let handler = ModeAwareRequestHandler(
            gateHandler: gate,
            relayHandler: relay,
            mode: { box.mode }
        )

        let relayed = await handler.handle(AgentRequest(op: AgentOp.status), from: peer)
        #expect(relayed.ok)
        #expect(gateway.calls.count == 1)

        box.mode = .gate
        let localPing = await handler.handle(AgentRequest(op: AgentOp.ping), from: peer)
        #expect(localPing.ok)
        #expect(AgentOp.isPingResult(localPing.result ?? .null))
        #expect(gateway.calls.count == 1)
    }

    /// #408: the relay's `ping` adds `gate`, and the client's validator has to accept it.
    @Test func relayPingReplyPassesThePingValidator() throws {
        for info in [
            RelayPingInfo(gateName: "studio", reachable: true),
            RelayPingInfo(gateName: nil, reachable: false),
        ] {
            let wire = try AgentJSONCoding.encode(RelayRequestHandler.pingResult(info: info))
            #expect(AgentOp.isPingResult(try AgentJSONCoding.decode(AgentJSON.self, from: wire)))
        }
    }

    @Test func pingValidatorRejectsAMalformedGate() {
        let version = AgentJSON.number(Double(AgentProtocol.version))
        let malformed: [AgentJSON] = [
            .string("studio"),
            .object([:]),
            .object(["reachable": .string("yes")]),
            .object(["reachable": .bool(true), "name": .number(1)]),
            .object(["reachable": .bool(true), "extra": .bool(true)]),
        ]
        for gate in malformed {
            #expect(!AgentOp.isPingResult(.object(["version": version, "gate": gate])))
        }
        #expect(!AgentOp.isPingResult(.object(["gate": .object(["reachable": .bool(true)])])))
    }

    @Test func wireIdentityMapsVerifiedPeerNotRequestClient() {
        let identity = RelayBrokerBridge.wireIdentity(from: peer)
        #expect(identity.key == "agentCLI:/opt/claude")
        #expect(identity.kind == "agentCLI")
        #expect(identity.displayName == "Claude Code")
        #expect(identity.pid == 42)
    }

    @Test func gateUnreachableCodeExists() {
        #expect(AgentErrorCode.gateUnreachable.rawValue == "gate_unreachable")
        #expect(GateExit.status(forCode: "gate_unreachable") == 37)
    }

    @Test func processorStillRejectsUnknownOpBeforeHandler() async {
        let gateway = FakeGateway()
        let processor = AgentRequestProcessor(handler: RelayRequestHandler(gateway: gateway))
        let payload = try! AgentJSONCoding.encode(AgentRequest(op: "not_an_op", reason: "x"))
        let data = await processor.process(payload, from: peer)
        let response = try! AgentJSONCoding.decode(AgentResponse.self, from: data)
        #expect(!response.ok)
        #expect(response.error?.code == AgentErrorCode.badRequest.rawValue)
        #expect(gateway.calls.isEmpty)
    }
}
