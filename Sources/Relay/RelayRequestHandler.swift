import Foundation

/// Agent-channel handler in relay mode: answers `ping` locally with gate reachability;
/// forwards `catalog` / `status` / `github_token` / `infisical_token` / `infisical_secrets` /
/// `kubernetes_token` / `kv_env` / `repositories` with the verified peer identity and the
/// request's `reason`. `kv_env` carries its secret values back inline over the encrypted relay
/// link, like `infisical_secrets`; the gate Mac approves it. Peer verification and
/// classification run in the socket server before this handler is called.
struct RelayRequestHandler: AgentRequestHandling {
    /// Reachability + forward seam; tests inject a fake.
    let gateway: any RelayGateway

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch request.op {
        case AgentOp.ping:
            let info = await gateway.pingInfo()
            return .success(id: request.id, result: Self.pingResult(info: info))
        case AgentOp.catalog, AgentOp.status, AgentOp.githubToken, AgentOp.infisicalToken,
             AgentOp.infisicalSecrets, AgentOp.kubernetesToken, AgentOp.awsCredential, AgentOp.kvEnv,
             AgentOp.repositories:
            let identity = RelayBrokerBridge.wireIdentity(from: peer)
            var forwardedArgs = request.args
            if request.op != AgentOp.catalog,
               [AgentOp.githubToken, AgentOp.infisicalToken, AgentOp.kubernetesToken].contains(request.op),
               let args = request.args,
               args["ttl_seconds"] != nil || args["ttl_hours"] != nil
            {
                switch await gateway.forward(
                    op: AgentOp.catalog,
                    args: nil,
                    identity: identity,
                    reason: request.reason
                ) {
                case .failure(let failure):
                    return .failure(id: request.id, code: failure.code, message: failure.message)
                case .success(let catalog):
                    switch RelayDurationCompatibility.normalizedArguments(
                        args,
                        gateSupportsSeconds: RelayDurationCompatibility.supportsSeconds(catalog)
                    ) {
                    case .success(let adapted): forwardedArgs = adapted
                    case .failure(let failure):
                        return .failure(id: request.id, code: failure.code, message: failure.message)
                    }
                }
            }
            let argsData: Data?
            if let args = forwardedArgs {
                argsData = try? AgentJSONCoding.encode(AgentJSON.object(args))
            } else {
                argsData = nil
            }
            switch await gateway.forward(
                op: request.op,
                args: argsData,
                identity: identity,
                reason: request.reason
            ) {
            case .success(let result):
                let result = request.op == AgentOp.catalog
                    ? RelayDurationCompatibility.normalizedCatalog(result)
                    : result
                return .success(id: request.id, result: result)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        default:
            return .failure(id: request.id, code: .internalError, message: "Unhandled op.")
        }
    }

    /// Local ping: protocol version plus whether the paired gate is reachable.
    static func pingResult(info: RelayPingInfo) -> AgentJSON {
        var gate: [String: AgentJSON] = [
            "reachable": .bool(info.reachable),
        ]
        if let name = info.gateName {
            gate["name"] = .string(name)
        }
        return .object([
            "version": .number(Double(AgentProtocol.version)),
            "gate": .object(gate),
        ])
    }
}

struct RelayPingInfo: Sendable, Equatable {
    var gateName: String?
    var reachable: Bool
}

/// Forwarding failure from the gate hop.
struct RelayForwardFailure: Error, Sendable, Equatable {
    var code: AgentErrorCode
    var message: String

    init(code: AgentErrorCode, message: String) {
        self.code = code
        self.message = message
    }
}

/// What the relay handler needs from the coordinator (or a test fake).
protocol RelayGateway: Sendable {
    func pingInfo() async -> RelayPingInfo
    func forward(
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) async -> Result<AgentJSON, RelayForwardFailure>
}

/// Live bridge onto ``RelayClientCoordinator``.
final class CoordinatorRelayGateway: RelayGateway, @unchecked Sendable {
    private let coordinator: RelayClientCoordinator

    init(coordinator: RelayClientCoordinator) {
        self.coordinator = coordinator
    }

    func pingInfo() async -> RelayPingInfo {
        await MainActor.run {
            RelayPingInfo(
                gateName: coordinator.pairedGate?.gateName,
                reachable: coordinator.isGateReachable
            )
        }
    }

    func forward(
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) async -> Result<AgentJSON, RelayForwardFailure> {
        await coordinator.call(op: op, args: args, identity: identity, reason: reason)
    }
}

/// Mode-aware handler: gate uses the broker; relay forwards; mixed splits between the two
/// (``MixedRequestHandler``). Mode is re-read each request so a Settings change takes effect
/// without rebuilding the channel.
struct ModeAwareRequestHandler: AgentRequestHandling {
    let gateHandler: any AgentRequestHandling
    let relayHandler: any AgentRequestHandling
    let mode: @Sendable () -> AppMode
    /// Records held on this Mac; read per request in mixed mode.
    var localRecords = MixedLocalRecords()

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch mode() {
        case .gate:
            return await gateHandler.handle(request, from: peer)
        case .relay:
            return await relayHandler.handle(request, from: peer)
        case .mixed:
            return await MixedRequestHandler(
                local: gateHandler,
                relay: relayHandler,
                records: localRecords
            ).handle(request, from: peer)
        }
    }
}
