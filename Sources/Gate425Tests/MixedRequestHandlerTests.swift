import Foundation
import Testing
@testable import Gate425

/// Mixed mode (D14): which requests stay on this Mac, and the merged `catalog` / `status`.
/// The local side is the real broker over fakes; the gate is a fake gateway.
struct MixedRequestHandlerTests {
    private static let apps = [
        GitHubAppRecord(
            id: UUID(), appID: "111", alias: "away", atRestMode: .password,
            keychainAccount: "github-app-private-key.away"
        ),
    ]

    private static let identity = BrokerTests.identityRecord(
        UUID(uuidString: "11111111-2222-3333-4444-555555555555")!, alias: "ci"
    )
    private static let cluster = BrokerTests.clusterRecord(BrokerTests.clusterA, alias: "lab")
    private static let profile = R2BrokerTests.profileRecord(R2BrokerTests.profileA, alias: "backups")
    private static let kvSource: KVSourceRecord = {
        let id = UUID(uuidString: "7F3A9C00-0000-0000-0000-000000000001")!
        return KVSourceRecord(
            id: id, name: "cf", keyNames: ["CF_TOKEN"],
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: Date(timeIntervalSince1970: 1_790_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_790_000_000)
        )
    }()

    private static let records = MixedLocalRecords(
        apps: { MixedRequestHandlerTests.apps },
        identities: { [MixedRequestHandlerTests.identity] },
        clusters: { [MixedRequestHandlerTests.cluster] },
        r2Profiles: { [MixedRequestHandlerTests.profile] },
        kvSources: { [MixedRequestHandlerTests.kvSource] }
    )

    private struct KVSecrets: KVSecretSource {
        func store(_ credential: KVCredential, for record: KVSourceRecord, authorization: VaultAuthorization?) throws {}
        func load(for record: KVSourceRecord, authorization: VaultAuthorization) throws -> KVCredential {
            try KVCredential(fields: ["CF_TOKEN": "cf-value"])
        }
        func remove(for record: KVSourceRecord) throws {}
    }

    /// A broker holding one record of every type.
    private func fullHarness(script: FakeAuthorizer.Script = .verify) -> BrokerHarness {
        BrokerHarness(
            script: script,
            listApps: { Self.apps },
            identities: { [Self.identity] },
            clusters: { [Self.cluster] },
            profiles: { [Self.profile] },
            kvSources: { [Self.kvSource] },
            kvSecrets: KVSecrets(),
            approvalTimeout: 30
        )
    }

    /// Answers where the request landed.
    private struct Side: AgentRequestHandling {
        let name: String

        func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
            .success(id: request.id, result: .string(name))
        }
    }

    private func route(_ op: String, _ args: [String: String]) async -> AgentResponse {
        let handler = MixedRequestHandler(local: Side(name: "local"), relay: Side(name: "gate"), records: Self.records)
        return await handler.handle(
            AgentRequest(op: op, args: args.mapValues(AgentJSON.string), reason: "route"), from: peer
        )
    }

    /// One request of each source type that names this Mac's record.
    private static let localRequests: [(op: String, args: [String: AgentJSON])] = [
        (AgentOp.githubToken, ["owner": .string("acme"), "repo": .string("tool"), "app": .string("away")]),
        (AgentOp.infisicalToken, ["identity": .string("ci")]),
        (AgentOp.kubernetesToken, ["cluster": .string("lab")]),
        (AgentOp.awsCredential, ["profile": .string("backups")]),
        (AgentOp.kvEnv, ["source": .string("cf"), "keys": .array([.string("CF_TOKEN")])]),
    ]

    /// A gate that does not answer within any deadline a test sets.
    private struct SilentGateway: RelayGateway {
        func pingInfo() async -> RelayPingInfo { RelayPingInfo(gateName: "MacBook", reachable: true) }

        func forward(
            op: String,
            args: Data?,
            identity: RelayWireIdentity,
            reason: String?
        ) async -> Result<AgentJSON, RelayForwardFailure> {
            try? await Task.sleep(for: .seconds(30))
            return .success(.object([:]))
        }
    }

    private let peer = BrokerTests.claudePeer

    private func makeHandler(
        _ harness: BrokerHarness,
        gateway: any RelayGateway,
        mode: AppMode = .mixed
    ) -> ModeAwareRequestHandler {
        ModeAwareRequestHandler(
            gateHandler: BrokerRequestHandler(broker: harness.broker),
            relayHandler: RelayRequestHandler(gateway: gateway),
            mode: { mode },
            localRecords: Self.records
        )
    }

    private func tokenRequest(app: String?) -> AgentRequest {
        var args: [String: AgentJSON] = ["owner": .string("acme"), "repo": .string("tool")]
        if let app { args["app"] = .string(app) }
        return AgentRequest(op: AgentOp.githubToken, args: args, reason: "work")
    }

    private func object(_ json: AgentJSON?) -> [String: AgentJSON] {
        guard case .object(let value)? = json else { return [:] }
        return value
    }

    private func list(_ json: AgentJSON?) -> [[String: AgentJSON]] {
        guard case .array(let items)? = json else { return [] }
        return items.map { object($0) }
    }

    // MARK: - Routing

    @Test(arguments: ["away", "111", "  away  "])
    func githubTokenNamingALocalAppIsServedHere(selector: String) async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        let response = await makeHandler(harness, gateway: gateway)
            .handle(tokenRequest(app: selector), from: peer)
        #expect(response.ok)
        #expect(object(response.result)["token"] != nil)
        #expect(gateway.calls.isEmpty)
        #expect(await harness.broker.snapshot().grants.count == 1)
    }

    @Test(arguments: [nil, "desk", "222", "AWAY", ""] as [String?])
    func githubTokenNotNamingALocalAppGoesToTheGate(selector: String?) async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        let response = await makeHandler(harness, gateway: gateway)
            .handle(tokenRequest(app: selector), from: peer)
        #expect(response.result == .object(["ok": .bool(true)]))
        #expect(gateway.calls.map(\.op) == [AgentOp.githubToken])
        #expect(harness.authorizer.requests.isEmpty)
    }

    @Test func repositoriesFollowTheAppName() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        let handler = makeHandler(harness, gateway: gateway)
        let local = await handler.handle(
            AgentRequest(op: AgentOp.repositories, args: ["owner": .string("acme"), "app": .string("away")], reason: "list"),
            from: peer
        )
        // No live local grant: the local broker's refusal, not the gate's answer.
        #expect(local.error?.code == AgentErrorCode.notFound.rawValue)
        #expect(gateway.calls.isEmpty)

        _ = await handler.handle(
            AgentRequest(op: AgentOp.repositories, args: ["owner": .string("acme")], reason: "list"),
            from: peer
        )
        #expect(gateway.calls.map(\.op) == [AgentOp.repositories])
    }

    @Test(arguments: [
        AgentOp.infisicalToken, AgentOp.infisicalSecrets, AgentOp.kubernetesToken,
        AgentOp.awsCredential, AgentOp.kvEnv,
    ])
    func otherSourcesIgnoreAnAppName(op: String) async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        _ = await makeHandler(harness, gateway: gateway).handle(
            AgentRequest(op: op, args: ["app": .string("away")], reason: "read"),
            from: peer
        )
        #expect(gateway.calls.map(\.op) == [op])
        #expect(harness.authorizer.requests.isEmpty)
    }

    @Test(arguments: [
        (AgentOp.infisicalToken, ["identity": "ci"]),
        (AgentOp.infisicalToken, ["identity": "  CI "]),
        (AgentOp.infisicalSecrets, ["identity": "11111111-2222-3333-4444-555555555555"]),
        (AgentOp.kubernetesToken, ["cluster": "Lab"]),
        (AgentOp.kubernetesToken, ["cluster": "22222222-3333-4444-5555-666666666666"]),
        (AgentOp.awsCredential, ["profile": "BACKUPS"]),
        (AgentOp.awsCredential, ["uid": R2BrokerTests.profileRecord(R2BrokerTests.profileA).uid]),
        (AgentOp.kvEnv, ["source": "cf"]),
        (AgentOp.kvEnv, ["uid": "kv_7f3a9c"]),
    ])
    func aRecordOfThisMacIsServedHere(op: String, args: [String: String]) async {
        #expect(await route(op, args).result == .string("local"))
    }

    @Test(arguments: [
        (AgentOp.infisicalToken, ["identity": "prod"]),
        (AgentOp.infisicalToken, ["identity": ""]),
        (AgentOp.infisicalSecrets, ["identity": "lab"]),
        (AgentOp.kubernetesToken, ["cluster": "ci"]),
        (AgentOp.kubernetesToken, ["ttl_seconds": "lab"]),
        (AgentOp.awsCredential, ["profile": "pets"]),
        (AgentOp.awsCredential, ["uid": "BACKUPS"]),
        (AgentOp.kvEnv, ["source": "CF"]),
        (AgentOp.kvEnv, ["uid": "kv_000000"]),
    ])
    func anythingElseGoesToTheGate(op: String, args: [String: String]) async {
        #expect(await route(op, args).result == .string("gate"))
    }

    @Test(arguments: [AgentOp.infisicalToken, AgentOp.kubernetesToken, AgentOp.awsCredential, AgentOp.kvEnv])
    func aRequestNamingNoRecordGoesToTheGate(op: String) async {
        #expect(await route(op, [:]).result == .string("gate"))
    }

    /// Several records: all held here → local, none → gate, both kinds → refused.
    @Test func severalRecordsMustLiveOnOneMac() async {
        let both = await route(AgentOp.kvEnv, ["source": "cf", "uid": "kv_7f3a9c"])
        #expect(both.result == .string("local"))
        let neither = await route(AgentOp.kvEnv, ["source": "gate-source", "uid": "kv_000000"])
        #expect(neither.result == .string("gate"))
        for args in [["source": "cf", "uid": "kv_000000"], ["source": "gate-source", "uid": "kv_7f3a9c"]] {
            let split = await route(AgentOp.kvEnv, args)
            #expect(!split.ok)
            #expect(split.result == nil)
            #expect(split.error?.code == AgentErrorCode.badRequest.rawValue)
            #expect(split.error?.message.contains("separate requests") == true)
        }
    }

    @Test func relayModeSendsALocalAppNameToTheGate() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        _ = await makeHandler(harness, gateway: gateway, mode: .relay)
            .handle(tokenRequest(app: "away"), from: peer)
        #expect(gateway.calls.map(\.op) == [AgentOp.githubToken])
        #expect(harness.authorizer.requests.isEmpty)
    }

    // MARK: - catalog

    @Test func catalogAppendsLocalAppsToTheGateAnswer() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        let gateApp = AgentJSON.object(["app_id": .string("222"), "display_name": .string("desk")])
        gateway.catalogResult = .success(.object([
            "apps": .array([gateApp]),
            "infisical": .array([.object(["id": .string("gate-identity")])]),
        ]))
        let response = await makeHandler(harness, gateway: gateway)
            .handle(AgentRequest(op: AgentOp.catalog, reason: "discover"), from: peer)
        let root = object(response.result)
        let apps = list(root["apps"])
        #expect(apps.map { $0["app_id"] } == [.string("222"), .string("111")])
        #expect(apps.map { $0["local"] } == [nil, .bool(true)])
        #expect(list(root["infisical"]).count == 1)
        #expect(root["gate"] == nil)
    }

    @Test func catalogWithoutTheGateHoldsOnlyTheLocalPart() async {
        let harness = fullHarness()
        let gateway = RelayRequestHandlerTests.FakeGateway()
        gateway.catalogResult = .failure(RelayForwardFailure(
            code: .gateUnreachable,
            message: RelayClientCoordinator.unreachableMessage(gateName: "MacBook")
        ))
        let response = await makeHandler(harness, gateway: gateway)
            .handle(AgentRequest(op: AgentOp.catalog, reason: "discover"), from: peer)
        #expect(response.ok)
        let root = object(response.result)
        #expect(list(root["apps"]).map { $0["display_name"] } == [.string("away")])
        #expect(list(root["apps"]).first?["local"] == .bool(true))
        for key in ["infisical", "kubernetes", "r2", "kv"] {
            #expect(list(root[key]).map { $0["local"] } == [.bool(true)])
        }
        #expect(object(root["gate"])["reachable"] == .bool(false))
        #expect(object(root["gate"])["code"] == .string(AgentErrorCode.gateUnreachable.rawValue))
    }

    @Test(arguments: [AgentOp.catalog, AgentOp.status])
    func withNoPairedGateTheAnswerSaysSo(op: String) async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        gateway.ping = RelayPingInfo(gateName: nil, reachable: false)
        let failure = RelayForwardFailure(
            code: .gateUnreachable,
            message: RelayClientCoordinator.unreachableMessage(gateName: nil)
        )
        gateway.catalogResult = .failure(failure)
        gateway.forwardResult = .failure(failure)
        let response = await makeHandler(harness, gateway: gateway)
            .handle(AgentRequest(op: op, reason: "discover"), from: peer)
        let gate = object(object(response.result)["gate"])
        #expect(gate["message"] == .string("No gate is paired with this Mac."))
        #expect(gate["code"] == .string(AgentErrorCode.gateUnreachable.rawValue))
        #expect(gate["reachable"] == .bool(false))
    }

    @Test func catalogAnswersWhenTheGateStaysSilent() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let handler = MixedRequestHandler(
            local: BrokerRequestHandler(broker: harness.broker),
            relay: RelayRequestHandler(gateway: SilentGateway()),
            records: Self.records,
            gateDeadline: .milliseconds(50)
        )
        let response = await handler.handle(AgentRequest(op: AgentOp.catalog, reason: "discover"), from: peer)
        #expect(response.ok)
        #expect(list(object(response.result)["apps"]).count == 1)
        #expect(object(object(response.result)["gate"])["reachable"] == .bool(false))
    }

    @Test func gateDeadlineIsShorterThanTheCallerWaits() {
        #expect(MixedRequestHandler.gateDeadline < AgentClientTimeout.connect)
    }

    @Test func catalogAppendsLocalRecordsOfEveryType() async {
        let harness = fullHarness()
        let gateway = RelayRequestHandlerTests.FakeGateway()
        let gateEntry = AgentJSON.object(["id": .string("gate")])
        gateway.catalogResult = .success(.object([
            "apps": .array([gateEntry]),
            "infisical": .array([gateEntry]),
            "kubernetes": .array([gateEntry]),
            "r2": .array([gateEntry]),
            "kv": .array([gateEntry]),
        ]))
        let response = await makeHandler(harness, gateway: gateway)
            .handle(AgentRequest(op: AgentOp.catalog, reason: "discover"), from: peer)
        let root = object(response.result)
        for key in ["apps", "infisical", "kubernetes", "r2", "kv"] {
            #expect(list(root[key]).map { $0["local"] } == [nil, .bool(true)])
        }
    }

    // MARK: - status

    @Test func statusAppendsLocalGrantsToTheGateAnswer() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        gateway.forwardResult = .success(.object([
            "grants": .array([.object(["owner": .string("gate-owner")])]),
        ]))
        let handler = makeHandler(harness, gateway: gateway)
        _ = await harness.token(peer, repo: "tool", app: "away")
        let response = await handler.handle(AgentRequest(op: AgentOp.status, reason: "look"), from: peer)
        let grants = list(object(response.result)["grants"])
        #expect(grants.map { $0["owner"] } == [.string("gate-owner"), .string("acme")])
        #expect(grants.map { $0["local"] } == [nil, .bool(true)])
    }

    @Test func statusWithoutTheGateHoldsTheLocalGrants() async {
        let harness = BrokerHarness(listApps: { Self.apps })
        let gateway = RelayRequestHandlerTests.FakeGateway()
        gateway.forwardResult = .failure(RelayForwardFailure(code: .gateUnreachable, message: "asleep"))
        let handler = makeHandler(harness, gateway: gateway)
        _ = await harness.token(peer, repo: "tool", app: "away")
        let response = await handler.handle(AgentRequest(op: AgentOp.status, reason: "look"), from: peer)
        #expect(response.ok)
        let root = object(response.result)
        #expect(list(root["grants"]).map { $0["app_alias"] } == [.string("away")])
        #expect(object(root["gate"])["message"] == .string("asleep"))
    }

    /// Every source type: served by this Mac, listed by `status`, ended on leaving the mode.
    @Test func localGrantsOfEveryTypeAreListedAndEndOnLeaving() async {
        let harness = fullHarness()
        let gateway = RelayRequestHandlerTests.FakeGateway()
        gateway.forwardResult = .success(.object(["grants": .array([])]))
        let handler = makeHandler(harness, gateway: gateway)
        for request in Self.localRequests {
            let response = await handler.handle(
                AgentRequest(op: request.op, args: request.args, reason: "work"), from: peer
            )
            #expect(response.ok, "\(request.op): \(response.error?.message ?? "")")
        }
        #expect(gateway.calls.isEmpty)

        let response = await handler.handle(AgentRequest(op: AgentOp.status, reason: "look"), from: peer)
        let grants = list(object(response.result)["grants"])
        let providers = grants.compactMap { grant -> String? in
            guard case .string(let name)? = grant["provider"] else { return nil }
            return name
        }
        #expect(providers.sorted() == ["github", "infisical", "kubernetes", "kv", "r2"])
        #expect(grants.allSatisfy { $0["local"] == .bool(true) })

        await harness.broker.endAllAndDenyPending()
        #expect(await harness.broker.snapshot().grants.isEmpty)
    }

    @Test(arguments: [
        AgentOp.infisicalToken, AgentOp.kubernetesToken, AgentOp.awsCredential, AgentOp.kvEnv,
    ])
    func leavingDeniesAWaitingRequestOfAnyType(op: String) async throws {
        let harness = fullHarness(script: .hang)
        let handler = makeHandler(harness, gateway: RelayRequestHandlerTests.FakeGateway())
        let args = try #require(Self.localRequests.first { $0.op == op }).args
        let caller = peer
        let waiting = Task {
            await handler.handle(AgentRequest(op: op, args: args, reason: "work"), from: caller)
        }
        try await eventually { !(await harness.broker.snapshot().pendingAuthorizations.isEmpty) }
        await harness.broker.endAllAndDenyPending()
        #expect(await waiting.value.error?.code == AgentErrorCode.denied.rawValue)
        #expect(await harness.broker.snapshot().grants.isEmpty)
    }

    // MARK: - Mode

    @Test func onlyLeavingMixedEndsLocalGrants() {
        for previous in AppMode.allCases {
            for next in AppMode.allCases {
                #expect(
                    AppMode.switchEndsLocalGrants(from: previous, to: next)
                        == (previous == .mixed && next != .mixed)
                )
            }
        }
    }

    @Test func mixedModeIsStored() {
        let suite = "mixed-mode-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        AppModeSetting.save(.mixed, to: defaults)
        #expect(AppModeSetting.load(from: defaults) == .mixed)
    }

    @Test func leavingEndsGrantsAndDeniesWaitingRequests() async throws {
        let harness = BrokerHarness(
            script: .steps([.verify, .hang]),
            listApps: { Self.apps },
            approvalTimeout: 30
        )
        _ = await harness.token(peer, owner: "acme", repo: "tool", app: "away")
        let waiting = Task { await harness.token(BrokerTests.claudePeer, owner: "other", repo: "tool", app: "away") }
        try await eventually { !(await harness.broker.snapshot().pendingAuthorizations.isEmpty) }
        await harness.broker.endAllAndDenyPending()
        guard case .failure(let failure) = await waiting.value else {
            Issue.record("the waiting request was served")
            return
        }
        #expect(failure.code == .denied)
        #expect(await harness.broker.snapshot().grants.isEmpty)
    }
}
