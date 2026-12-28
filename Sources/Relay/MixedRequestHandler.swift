import Foundation

/// The records held on this Mac, read per request in mixed mode.
struct MixedLocalRecords: Sendable {
    var apps: @Sendable () -> [GitHubAppRecord] = { VaultConfigStore().apps() }
    var identities: @Sendable () -> [InfisicalIdentityRecord] = { InfisicalIdentityStore().identities() }
    var clusters: @Sendable () -> [KubernetesClusterRecord] = { KubernetesClusterStore().clusters() }
    var r2Profiles: @Sendable () -> [R2ProfileRecord] = { R2ProfileStore().profiles() }
    var kvSources: @Sendable () -> [KVSourceRecord] = { KVSourceStore().sources() }
}

/// Agent-channel handler in mixed mode (D14): the relay handler, except that a request naming a
/// record held on this Mac is served by this Mac's broker, and `catalog` / `status` add the
/// local part to the gate's answer.
///
/// A request naming no record never goes local. A name both Macs know goes local. A request
/// naming several records goes local only when this Mac holds all of them, to the gate when it
/// holds none, and is refused otherwise.
struct MixedRequestHandler: AgentRequestHandling {
    /// Longest wait for the gate's `catalog` / `status`. Below `AgentClientTimeout.connect`, so
    /// the local part still reaches the caller when the gate does not answer.
    static let gateDeadline: Duration = .seconds(7)

    /// Source lists of a `catalog` reply.
    private static let catalogLists = ["apps", "infisical", "kubernetes", "r2", "kv"]

    /// The broker-backed handler.
    let local: any AgentRequestHandling
    /// The handler that forwards to the gate.
    let relay: any AgentRequestHandling
    let records: MixedLocalRecords
    var gateDeadline = MixedRequestHandler.gateDeadline

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch request.op {
        case AgentOp.catalog:
            return await merged(request, from: peer, listKeys: Self.catalogLists)
        case AgentOp.status:
            return await merged(request, from: peer, listKeys: ["grants"])
        default:
            let held = namedRecords(request)
            guard held.contains(true) else { return await relay.handle(request, from: peer) }
            guard !held.contains(false) else {
                return .failure(
                    id: request.id,
                    code: .badRequest,
                    message: "This request names a record of this Mac and a record it does not hold. "
                        + "Ask for them in separate requests."
                )
            }
            return await local.handle(request, from: peer)
        }
    }

    /// One entry per record the request names: whether this Mac holds it. Each test is the
    /// match the local broker applies to that argument.
    private func namedRecords(_ request: AgentRequest) -> [Bool] {
        let selectors: [(argument: String, isHeld: (String) -> Bool)]
        switch request.op {
        case AgentOp.githubToken, AgentOp.repositories:
            selectors = [("app", { name in records.apps().contains { $0.matches(selector: name) } })]
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets:
            selectors = [("identity", { name in
                switch InfisicalIdentityStore.resolve(name, in: records.identities()) {
                case .found, .ambiguous: true
                case .unknown, .notConfigured: false
                }
            })]
        case AgentOp.kubernetesToken:
            selectors = [("cluster", { name in
                switch KubernetesClusterStore.resolve(name, in: records.clusters()) {
                case .found, .ambiguous: true
                case .unknown, .notConfigured: false
                }
            })]
        case AgentOp.awsCredential:
            selectors = [
                ("profile", { name in
                    switch R2ProfileStore.resolve(name, in: records.r2Profiles()) {
                    case .found, .ambiguous: true
                    case .unknown, .notConfigured: false
                    }
                }),
                ("uid", { uid in records.r2Profiles().contains { $0.uid == uid } }),
            ]
        case AgentOp.kvEnv:
            selectors = [
                ("source", { name in records.kvSources().contains { $0.name == name } }),
                ("uid", { uid in records.kvSources().contains { $0.uid == uid } }),
            ]
        default:
            selectors = []
        }
        return selectors.compactMap { argument, isHeld in
            // Trimmed as the argument parsers do; a blank value names nothing.
            guard case .string(let raw)? = request.args?[argument] else { return nil }
            let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return name.isEmpty ? nil : isHeld(name)
        }
    }

    /// The gate's answer with the local entries of `listKeys` appended, each with `local: true`.
    /// Without a gate answer: this Mac's part only, and `gate` says why.
    private func merged(_ request: AgentRequest, from peer: AgentPeer, listKeys: [String]) async -> AgentResponse {
        let own = await local.handle(request, from: peer)
        let gate = await gateAnswer(request, from: peer)
        guard own.ok, case .object(let ownRoot)? = own.result else {
            return gate ?? own
        }
        var root: [String: AgentJSON]
        if let gate, gate.ok, case .object(let gateRoot)? = gate.result {
            root = gateRoot
        } else {
            root = ownRoot
            for key in listKeys {
                root[key] = .array([])
            }
            root["gate"] = await gatePaired(peer) ? Self.gateFailure(gate?.error) : Self.noGatePaired
        }
        for key in listKeys {
            var list: [AgentJSON] = []
            if case .array(let gateList)? = root[key] { list = gateList }
            root[key] = .array(list + Self.localEntries(ownRoot[key]))
        }
        return .success(id: request.id, result: .object(root))
    }

    /// `nil` when the gate did not answer within ``gateDeadline``. A late answer is dropped.
    private func gateAnswer(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse? {
        let (answers, continuation) = AsyncStream<AgentResponse?>.makeStream(
            bufferingPolicy: .bufferingOldest(1)
        )
        let relay = self.relay
        Task {
            continuation.yield(await relay.handle(request, from: peer))
            continuation.finish()
        }
        let timer = Task { [gateDeadline] in
            try? await Task.sleep(for: gateDeadline)
            guard !Task.isCancelled else { return }
            continuation.yield(nil)
            continuation.finish()
        }
        defer { timer.cancel() }
        for await answer in answers {
            return answer
        }
        return nil
    }

    /// The relay's `ping` is answered on this Mac and names the gate only when one is paired.
    private func gatePaired(_ peer: AgentPeer) async -> Bool {
        let ping = await relay.handle(AgentRequest(op: AgentOp.ping), from: peer)
        guard case .object(let root)? = ping.result, case .object(let gate)? = root["gate"] else { return false }
        return gate["name"] != nil
    }

    private static func localEntries(_ list: AgentJSON?) -> [AgentJSON] {
        guard case .array(let items)? = list else { return [] }
        return items.compactMap { item in
            guard case .object(var object) = item else { return nil }
            object["local"] = .bool(true)
            return .object(object)
        }
    }

    /// The `gate` part when there is no paired gate to be asleep or off the network.
    private static let noGatePaired = AgentJSON.object([
        "reachable": .bool(false),
        "code": .string(AgentErrorCode.gateUnreachable.rawValue),
        "message": .string("No gate is paired with this Mac."),
    ])

    /// `{reachable, code, message}`; `error` is `nil` when the deadline passed.
    private static func gateFailure(_ error: AgentWireError?) -> AgentJSON {
        let code = error?.code ?? AgentErrorCode.gateUnreachable.rawValue
        let unreachable = code == AgentErrorCode.gateUnreachable.rawValue || code == AgentErrorCode.timeout.rawValue
        return .object([
            "reachable": .bool(!unreachable),
            "code": .string(code),
            "message": .string(error?.message ?? "The gate did not answer in time."),
        ])
    }
}
