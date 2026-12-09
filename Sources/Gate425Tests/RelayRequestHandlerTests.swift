import Foundation
import Testing
@testable import Gate425

/// Forwarding in relay mode: identity + reason, unreachable, peer identity from verified peer.
struct RelayRequestHandlerTests {

    final class FakeGateway: RelayGateway, @unchecked Sendable {
        struct ForwardCall: Equatable {
            let op: String
            let reason: String?
            let identityKey: String
            let identityKind: String
        }

        private let lock = NSLock()
        private(set) var calls: [ForwardCall] = []
        var ping = RelayPingInfo(gateName: "MacBook", reachable: true)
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
                    reason: reason,
                    identityKey: identity.key,
                    identityKind: identity.kind
                ))
            }
            return forwardResult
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
        gateway.forwardResult = .failure(RelayForwardFailure(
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
