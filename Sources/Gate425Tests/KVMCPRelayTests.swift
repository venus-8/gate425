import Foundation
import Testing

@testable import Gate425

// `kv_env` as an MCP tool, in the catalog, and through a paired Mac. Nothing here touches
// the keychain, the network or a path under the repo: the token cache root is a temp directory
// that must stay absent.

private let kvSecretValue = "kv-secret-value-do-not-leak"

private func decode(_ line: String?) throws -> [String: Any] {
    let text = try #require(line)
    return try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
}

private func toolText(_ response: [String: Any]) throws -> String {
    let result = try #require(response["result"] as? [String: Any])
    return try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
}

private final class RequestLog: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [AgentRequest] = []
    var requests: [AgentRequest] { lock.withLock { items } }
    func append(_ request: AgentRequest) { lock.withLock { items.append(request) } }
}

private let kvReplyJSON: AgentJSON = KVEnvReply(
    sourceName: "cloudflare-denis",
    uid: "kv_7f3a9c",
    secrets: ["CF_DNS_TOKEN": kvSecretValue],
    missing: []
).json

// MARK: - MCP tool

@Suite struct KVMCPToolTests {
    private func tempRoot() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-kv-mcp-tests-\(UUID().uuidString)", isDirectory: true)
    }

    @Test func theToolDefinitionHasTheSchemaAndNoDelivery() throws {
        let definitions = Gate425MCPTools.definitions()
        let tool = try #require(definitions.first { ($0["name"] as? String) == "kv_env" })
        let schema = try #require(tool["inputSchema"] as? [String: Any])
        let properties = try #require(schema["properties"] as? [String: Any])
        #expect(Set(properties.keys) == ["source", "uid", "keys", "reason"])
        #expect(properties["delivery"] == nil)
        #expect(Set(try #require(schema["required"] as? [String])) == ["reason", "keys"])

        let keys = try #require(properties["keys"] as? [String: Any])
        #expect(keys["type"] as? String == "array")
        #expect((keys["items"] as? [String: Any])?["type"] as? String == "string")
        #expect(keys["minItems"] as? Int == 1)
        #expect(keys["maxItems"] as? Int == 100)
        for name in ["source", "uid", "reason"] {
            #expect((properties[name] as? [String: Any])?["type"] as? String == "string")
        }

        let description = try #require(tool["description"] as? String)
        #expect(description.contains("INLINE"))
        #expect(description.contains("never written to a file"))
        #expect(description.contains("All or nothing"))
        #expect(description.contains("Touch ID"))
        #expect(description.contains("once per source"))
    }

    @Test func theServerListsKvEnvAndTheInstructionsName() throws {
        let server = Gate425MCPServer(versionLine: "gate425 test") { _, _ in .null }
        let list = try decode(server.handle(#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#))
        let tools = try #require((list["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        #expect(tools.contains { ($0["name"] as? String) == "kv_env" })

        let initialize = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#
        ))
        let instructions = try #require((initialize["result"] as? [String: Any])?["instructions"] as? String)
        #expect(instructions.contains("kv_env"))
        #expect(instructions.contains("inline"))

        let catalog = try #require(tools.first { ($0["name"] as? String) == "catalog" })
        #expect((catalog["description"] as? String)?.contains("KV sources") == true)
    }

    @Test func aCallMapsToKvEnvAndReturnsTheReplyInlineWithNoFile() throws {
        let root = tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let log = RequestLog()
        let server = Gate425MCPServer(
            versionLine: "gate425 test",
            tokenFiles: MCPTokenFileDelivery(root: root)
        ) { request, timeout in
            log.append(request)
            #expect(timeout == AgentClientTimeout.operation)
            return kvReplyJSON
        }
        let response = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kv_env","arguments":{"source":"cloudflare-denis","keys":["CF_DNS_TOKEN"],"reason":"terragrunt plan"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)

        let request = try #require(log.requests.first)
        #expect(log.requests.count == 1)
        #expect(request.op == AgentOp.kvEnv)
        #expect(request.reason == "terragrunt plan")
        #expect(request.args == [
            "source": .string("cloudflare-denis"),
            "keys": .array([.string("CF_DNS_TOKEN")]),
        ])
        #expect(try ValidatedKVEnvArguments.parse(request.args)
            == ValidatedKVEnvArguments(selector: .source("cloudflare-denis"), keys: ["CF_DNS_TOKEN"]))

        // The reply is the KVEnvReply JSON, value inline.
        let text = try toolText(response)
        let body = try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(body["source"] as? String == "cloudflare-denis")
        #expect(body["uid"] as? String == "kv_7f3a9c")
        #expect((body["secrets"] as? [String: String]) == ["CF_DNS_TOKEN": kvSecretValue])
        #expect((body["missing"] as? [Any])?.isEmpty == true)
        #expect(body["token_file"] == nil)

        // No delivery path ran: the token cache root was never created.
        #expect(!FileManager.default.fileExists(atPath: root.path))
    }

    @Test func theUidSelectorAndAMissingReplyPassThrough() throws {
        let log = RequestLog()
        let missing = KVEnvReply(sourceName: "cloudflare-denis", uid: "kv_7f3a9c", secrets: [:], missing: ["NOPE"]).json
        let server = Gate425MCPServer(versionLine: "gate425 test") { request, _ in
            log.append(request)
            return missing
        }
        let response = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kv_env","arguments":{"uid":"kv_7f3a9c","keys":["NOPE"],"reason":"r"}}}"#
        ))
        #expect(log.requests.first?.args?["uid"] == .string("kv_7f3a9c"))
        let body = try #require(JSONSerialization.jsonObject(with: Data(try toolText(response).utf8)) as? [String: Any])
        #expect((body["secrets"] as? [String: Any])?.isEmpty == true)
        #expect(body["missing"] as? [String] == ["NOPE"])
    }

    @Test func aFailureFromTheChannelIsAToolError() throws {
        let server = Gate425MCPServer(versionLine: "gate425 test") { _, _ in
            throw AgentCallError(AgentWireError(code: .notFound, message: "No KV source named \"x\"."))
        }
        let response = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kv_env","arguments":{"source":"x","keys":["K"],"reason":"r"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        #expect(try toolText(response).contains("not_found"))
    }

    @Test func invalidArgumentsNeverReachTheChannel() throws {
        let root = tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let log = RequestLog()
        let server = Gate425MCPServer(
            versionLine: "gate425 test",
            tokenFiles: MCPTokenFileDelivery(root: root)
        ) { request, _ in
            log.append(request)
            return kvReplyJSON
        }
        let hundredOne = (0...100).map { "\"K\($0)\"" }.joined(separator: ",")
        let bodies = [
            // delivery has no meaning here: a file would put values on disk.
            #"{"source":"a","keys":["K"],"reason":"r","delivery":"file"}"#,
            #"{"source":"a","keys":["K"],"reason":"r","delivery":"inline"}"#,
            #"{"source":"a","uid":"kv_7f3a9c","keys":["K"],"reason":"r"}"#,
            #"{"keys":["K"],"reason":"r"}"#,
            #"{"source":"a","keys":[],"reason":"r"}"#,
            #"{"source":"a","keys":["bad name"],"reason":"r"}"#,
            #"{"source":"a","keys":["K","K"],"reason":"r"}"#,
            #"{"source":"a","keys":["K"],"reason":"r","ttl_hours":1}"#,
            #"{"source":"a","keys":["K"]}"#,
            #"{"source":"a","keys":["K"],"reason":"  "}"#,
            #"{"source":"a","keys":[\#(hundredOne)],"reason":"r"}"#,
        ]
        for (index, arguments) in bodies.enumerated() {
            let response = try decode(server.handle(
                #"{"jsonrpc":"2.0","id":\#(index + 10),"method":"tools/call","params":{"name":"kv_env","arguments":\#(arguments)}}"#
            ))
            #expect(response["error"] != nil, "accepted \(arguments)")
        }
        #expect(log.requests.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: root.path))
    }
}

// MARK: - Catalog

private final class CountingKVSource: KVSecretSource, @unchecked Sendable {
    private let lock = NSLock()
    private var loadCount = 0
    var loads: Int { lock.withLock { loadCount } }
    func store(_ credential: KVCredential, for record: KVSourceRecord, authorization: VaultAuthorization?) throws {}
    func load(for record: KVSourceRecord, authorization: VaultAuthorization) throws -> KVCredential {
        lock.withLock { loadCount += 1 }
        return try KVCredential(fields: ["CF_DNS_TOKEN": kvSecretValue])
    }
    func remove(for record: KVSourceRecord) throws {}
}

@Suite struct KVCatalogTests {
    private static func record(_ id: String, _ name: String, keys: [String]) -> KVSourceRecord {
        let uuid = UUID(uuidString: id)!
        return KVSourceRecord(
            id: uuid,
            name: name,
            keyNames: keys,
            keychainAccount: KVSourceRecord.keychainAccount(for: uuid),
            createdAt: Date(timeIntervalSince1970: 1_790_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_790_000_000)
        )
    }

    private func broker(_ records: [KVSourceRecord], source: CountingKVSource) -> Broker {
        let clock = FakeClock()
        let minters = FakeMinterFactory(clock: clock)
        return Broker(
            policy: BrokerTests.policy,
            authorizer: FakeAuthorizer(.verify),
            keySource: FakeKeySource(),
            makeMinter: { minters.make() },
            audit: FakeAuditSink(),
            clock: clock,
            ttlRange: { GrantTTLRange.standard },
            listApps: { [] },
            infisicalIdentities: { [] },
            kubernetesClusters: { [] },
            r2Profiles: { [] },
            wallets: { [] },
            kvSources: { records },
            kvSecrets: source
        )
    }

    @Test func catalogListsKVNamesUidsAndKeyNamesAndNoValue() async throws {
        let records = [
            Self.record("7F3A9C00-0000-0000-0000-000000000001", "cloudflare-denis", keys: ["HCLOUD_TOKEN", "CF_DNS_TOKEN"]),
            Self.record("AB12CD00-0000-0000-0000-000000000002", "docker", keys: ["DOCKER_PASSWORD"]),
        ]
        let source = CountingKVSource()
        let reply = await broker(records, source: source).catalog(for: BrokerTests.claude)
        guard case .object(let object) = reply.json, case .array(let kv)? = object["kv"] else {
            Issue.record("catalog has no kv array")
            return
        }
        #expect(kv == [
            .object([
                "name": .string("cloudflare-denis"),
                "uid": .string("kv_7f3a9c"),
                "keys": .array([.string("CF_DNS_TOKEN"), .string("HCLOUD_TOKEN")]),
            ]),
            .object([
                "name": .string("docker"),
                "uid": .string("kv_ab12cd"),
                "keys": .array([.string("DOCKER_PASSWORD")]),
            ]),
        ])
        // Names only: the entry has exactly these members, and the catalog never read the keychain.
        for entry in kv {
            guard case .object(let fields) = entry else { continue }
            #expect(Set(fields.keys) == ["name", "uid", "keys"])
        }
        #expect(source.loads == 0)
        let text = try Gate425MCPCodec.text(of: reply.json)
        #expect(!text.contains(kvSecretValue))
        #expect(!text.contains("keychain"))
    }

    @Test func catalogHasAnEmptyKVListWhenNoSourceIsImported() async {
        let reply = await broker([], source: CountingKVSource()).catalog(for: BrokerTests.claude)
        guard case .object(let object) = reply.json else {
            Issue.record("catalog is not an object")
            return
        }
        #expect(object["kv"] == .array([]))
    }
}

// MARK: - Relay

private actor RecordingGateway: RelayGateway {
    struct Forward: Equatable {
        let op: String
        let args: Data?
        let identityKey: String
        let reason: String?
    }

    private(set) var forwards: [Forward] = []
    var result: Result<AgentJSON, RelayForwardFailure> = .success(kvReplyJSON)

    func setResult(_ value: Result<AgentJSON, RelayForwardFailure>) { result = value }

    func pingInfo() async -> RelayPingInfo { RelayPingInfo(gateName: "macbook", reachable: true) }

    func forward(
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) async -> Result<AgentJSON, RelayForwardFailure> {
        forwards.append(Forward(op: op, args: args, identityKey: identity.key, reason: reason))
        return result
    }
}

@Suite struct KVRelayHandlerTests {
    @Test func aPairedMacForwardsKvEnvWithPeerIdentityAndReason() async throws {
        let gateway = RecordingGateway()
        let handler = RelayRequestHandler(gateway: gateway)
        let args = ValidatedKVEnvArguments(selector: .source("cloudflare-denis"), keys: ["CF_DNS_TOKEN"]).wireArgs
        let response = await handler.handle(
            AgentRequest(op: AgentOp.kvEnv, args: args, reason: "terragrunt plan"),
            from: BrokerTests.claudePeer
        )
        #expect(response.ok)
        #expect(response.result == kvReplyJSON)

        let forwards = await gateway.forwards
        #expect(forwards.count == 1)
        let forward = try #require(forwards.first)
        #expect(forward.op == AgentOp.kvEnv)
        #expect(forward.reason == "terragrunt plan")
        #expect(forward.identityKey == BrokerTests.claudePeer.client.key)
        let sent = try #require(forward.args)
        #expect(try JSONDecoder().decode(AgentJSON.self, from: sent) == .object(args))
    }

    @Test func aGateRefusalComesBackWithItsCode() async {
        let gateway = RecordingGateway()
        await gateway.setResult(.failure(RelayForwardFailure(code: .notFound, message: "No KV source named \"x\".")))
        let handler = RelayRequestHandler(gateway: gateway)
        let response = await handler.handle(
            AgentRequest(op: AgentOp.kvEnv, args: ["source": .string("x"), "keys": .array([.string("K")])], reason: "r"),
            from: BrokerTests.claudePeer
        )
        #expect(!response.ok)
        #expect(response.error?.knownCode == .notFound)
    }
}

@MainActor
@Suite struct KVRelayGateTests {
    private typealias Fixture = GateRelayCoordinatorTests

    private func attach(
        transport: Fixture.FakeTransport,
        relay: PairedRelay
    ) throws -> ApprovalConnectionID {
        let id = transport.connect(identity: relay.relayID.uuidString)
        let hello = try #require(transport.lastSent(to: id))
        let challenge = try #require(hello.attachChallenge)
        var attach = ApprovalSessionProof.attachEnvelope(
            approverID: relay.relayID,
            trustKey: relay.trustKey,
            challenge: challenge,
            macID: "mac-id",
            deviceName: nil
        )
        attach.role = ApprovalRelayWire.role
        transport.onEnvelope?(id, attach)
        return id
    }

    private func relayCall(op: String = "kv_env", args: AgentJSON, reason: String?) throws -> ApprovalEnvelope {
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude Code",
            detail: nil,
            pid: 99
        )
        return try #require(ApprovalRelayWire.relayCall(
            callID: "call-kv",
            op: op,
            args: try JSONEncoder().encode(args),
            identity: identity,
            reason: reason
        ))
    }

    private func makeGate(_ relay: PairedRelay, broker: Fixture.FakeBroker, transport: Fixture.FakeTransport)
        -> GateRelayCoordinator
    {
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: Fixture.ManualClock()
        )
        coordinator.start()
        return coordinator
    }

    private func pairedRelay() -> PairedRelay {
        PairedRelay(
            relayID: UUID(),
            name: "mini.local",
            trustKey: Data(repeating: 0x42, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    @Test func relayedKvEnvReachesTheBrokerWithHostAndRelayName() async throws {
        let relay = pairedRelay()
        let transport = Fixture.FakeTransport()
        let broker = Fixture.FakeBroker()
        broker.kvResult = .success(kvReplyJSON)
        let coordinator = makeGate(relay, broker: broker, transport: transport)
        let id = try attach(transport: transport, relay: relay)

        let args = ValidatedKVEnvArguments(selector: .uid("kv_7f3a9c"), keys: ["CF_DNS_TOKEN"]).wireArgs
        transport.onEnvelope?(id, try relayCall(args: .object(args), reason: "terragrunt plan"))
        try await Task.sleep(for: .milliseconds(50))

        #expect(broker.kvCalls.count == 1)
        let call = try #require(broker.kvCalls.first)
        #expect(call.arguments == ValidatedKVEnvArguments(selector: .uid("kv_7f3a9c"), keys: ["CF_DNS_TOKEN"]))
        // Host comes from the pairing record, never the frame.
        #expect(call.host == relay.relayID.uuidString)
        #expect(call.relayName == "mini.local")
        #expect(call.reason == "terragrunt plan")
        #expect(call.clientKey == "agentCLI:/opt/claude")

        let reply = try #require(transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope)
        #expect(reply.callID == "call-kv")
        #expect(reply.relayError == nil)
        let result = try #require(reply.relayResult)
        #expect(try JSONDecoder().decode(AgentJSON.self, from: result) == kvReplyJSON)
        withExtendedLifetime(coordinator) {}
    }

    @Test func aBrokerRefusalIsRelayedAsAnError() async throws {
        let relay = pairedRelay()
        let transport = Fixture.FakeTransport()
        let broker = Fixture.FakeBroker()
        broker.kvResult = .failure(BrokerFailure(.notFound, "No KV source named \"x\"."))
        let coordinator = makeGate(relay, broker: broker, transport: transport)
        let id = try attach(transport: transport, relay: relay)

        let args = ValidatedKVEnvArguments(selector: .source("x"), keys: ["K"]).wireArgs
        transport.onEnvelope?(id, try relayCall(args: .object(args), reason: "r"))
        try await Task.sleep(for: .milliseconds(50))

        let reply = try #require(transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope)
        #expect(reply.relayResult == nil)
        let error = try #require(reply.relayError)
        #expect(String(decoding: error, as: UTF8.self).contains("not_found"))
        withExtendedLifetime(coordinator) {}
    }

    @Test func malformedKvEnvArgsAreRefusedBeforeTheBroker() async throws {
        let relay = pairedRelay()
        let transport = Fixture.FakeTransport()
        let broker = Fixture.FakeBroker()
        let coordinator = makeGate(relay, broker: broker, transport: transport)
        let id = try attach(transport: transport, relay: relay)

        transport.onEnvelope?(
            id,
            try relayCall(args: .object(["source": .string("a"), "uid": .string("kv_1"), "keys": .array([.string("K")])]), reason: "r")
        )
        try await Task.sleep(for: .milliseconds(50))

        #expect(broker.kvCalls.isEmpty)
        let reply = try #require(transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope)
        let error = try #require(reply.relayError)
        #expect(String(decoding: error, as: UTF8.self).contains("bad_request"))
        withExtendedLifetime(coordinator) {}
    }
}
