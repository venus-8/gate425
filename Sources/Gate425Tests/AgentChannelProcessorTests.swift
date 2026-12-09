import Foundation
import Testing
@testable import Gate425

/// Framing / processor / client cases part A left out: they need the request
/// processor, the client or the host.
struct AgentChannelProcessorTests {
    private static let peer = AgentPeer(pid: nil)

    // MARK: - Server-side processing (no socket)

    @Test func pingIsAnsweredWithPingResultAndTheSameID() async throws {
        let response = try await process(AgentRequest(id: "abc", op: AgentOp.ping))
        #expect(response == .success(id: "abc", result: AgentOp.pingResult))
    }

    @Test func unknownOpIsABadRequestFromTheProcessor() async throws {
        let response = try await process(AgentRequest(id: "abc", op: "dump_everything"))
        #expect(response.error?.knownCode == .badRequest)
        #expect(response.error?.message == "Unknown op.")
        #expect(response.id == "abc")
        #expect(response.ok == false)
    }

    @Test func anotherProtocolVersionIsABadRequest() async throws {
        let payload = Data(#"{"v":2,"id":"q","op":"ping"}"#.utf8)
        let response = try AgentJSONCoding.decode(
            AgentResponse.self,
            from: await AgentRequestProcessor(handler: PingAgentRequestHandler())
                .process(payload, from: Self.peer)
        )
        #expect(response.error?.knownCode == .badRequest)
        #expect(response.id == "q")
        #expect(response.v == 1)
    }

    @Test func garbageIsABadRequestWithoutAnID() async throws {
        let response = try AgentJSONCoding.decode(
            AgentResponse.self,
            from: await AgentRequestProcessor(handler: PingAgentRequestHandler())
                .process(Data("not json".utf8), from: Self.peer)
        )
        #expect(response.error?.knownCode == .badRequest)
        #expect(response.id == nil)
    }

    @Test func aMalformedRequestStillEchoesItsID() async throws {
        let payload = Data(#"{"id":"keep-me","op":42}"#.utf8)
        let response = try AgentJSONCoding.decode(
            AgentResponse.self,
            from: await AgentRequestProcessor(handler: PingAgentRequestHandler())
                .process(payload, from: Self.peer)
        )
        #expect(response.error?.knownCode == .badRequest)
        #expect(response.id == "keep-me")
    }

    /// An answer over the cap is replaced by an error, never truncated.
    @Test func oversizedResponseBecomesAnInternalError() async throws {
        let processor = AgentRequestProcessor(
            handler: FixedHandler(result: .string(String(repeating: "x", count: 2_000))),
            responseCap: 1_000
        )
        let data = await processor.process(
            try AgentJSONCoding.encode(AgentRequest(id: "big", op: AgentOp.ping)),
            from: Self.peer
        )
        #expect(data.count <= 1_000)
        let response = try AgentJSONCoding.decode(AgentResponse.self, from: data)
        #expect(response.error?.knownCode == .internalError)
        #expect(response.id == "big")
    }

    // MARK: - Client over a fake transport

    @Test func dataOpTimeoutOutlastsTheApprovalWait() throws {
        let transport = FakeClientTransport { .success(id: $0.id, result: .null) }
        let client = AgentChannelClient(transport: transport)
        _ = try client.call(AgentRequest(id: "d", op: AgentOp.status))
        #expect(transport.sentTimeouts == [AgentClientTimeout.operation])
        #expect(AgentClientTimeout.operation > .seconds(ApprovalWait.maximumSeconds))
        #expect(
            AgentClientTimeout.operation
                == .seconds(ApprovalWait.maximumSeconds + ApprovalWait.clientSlackSeconds)
        )
        #expect(AgentClientTimeout.connect == .seconds(10))
        #expect(AgentClientTimeout.connect < AgentClientTimeout.operation)
    }

    @Test func pingUsesTheConnectTimeoutUnlessTheClientIsShorter() throws {
        let transport = FakeClientTransport { .success(id: $0.id, result: AgentOp.pingResult) }
        try AgentChannelClient(transport: transport).ping()
        #expect(transport.sentTimeouts == [AgentClientTimeout.connect])

        let shorter = FakeClientTransport { .success(id: $0.id, result: AgentOp.pingResult) }
        try AgentChannelClient(transport: shorter, timeout: .seconds(5)).ping()
        #expect(shorter.sentTimeouts == [.seconds(5)])
    }

    @Test func appNotRunningNamesGate425() {
        let message = AgentChannelError.appNotRunning.message
        #expect(message.contains("not running"))
        #expect(message.contains("open -a Gate425"))
    }

    @Test func clientPingSucceedsOnPingResult() throws {
        let transport = FakeClientTransport { .success(id: $0.id, result: AgentOp.pingResult) }
        try AgentChannelClient(transport: transport).ping()
        #expect(transport.sent.map(\.op) == [AgentOp.ping])
        #expect(transport.sent.first?.v == 1)
    }

    @Test func clientPingRejectsAnythingButPingResult() {
        let transport = FakeClientTransport { .success(id: $0.id, result: .string("pong")) }
        #expect(throws: AgentCallError.self) {
            try AgentChannelClient(transport: transport).ping()
        }
    }

    @Test func clientSurfacesTheAppsErrorCode() {
        let transport = FakeClientTransport { _ in
            .failure(id: nil, code: .unverifiedPeer, message: "nope")
        }
        do {
            try AgentChannelClient(transport: transport).ping()
            Issue.record("expected throw")
        } catch let error as AgentCallError {
            #expect(error == AgentCallError(AgentWireError(code: .unverifiedPeer, message: "nope")))
        } catch {
            Issue.record("unexpected \(error)")
        }
    }

    @Test func clientSurfacesTransportErrorsAsTheirCode() {
        let transport = FakeClientTransport { _ in throw AgentChannelError.appNotRunning }
        do {
            try AgentChannelClient(transport: transport).ping()
            Issue.record("expected throw")
        } catch let error as AgentCallError {
            #expect(error.code == "app_not_running")
        } catch {
            Issue.record("unexpected \(error)")
        }
    }

    @Test func validationRejectsAMismatchedID() throws {
        let request = AgentRequest(id: "mine", op: AgentOp.ping)
        #expect(throws: AgentChannelError.self) {
            try AgentChannelClient.validate(.success(id: "theirs", result: .null), for: request)
        }
        #expect(throws: AgentChannelError.self) {
            try AgentChannelClient.validate(
                .failure(id: "theirs", code: .denied, message: ""),
                for: request
            )
        }
        let nilID = try AgentChannelClient.validate(
            .failure(id: nil, code: .denied, message: ""),
            for: request
        )
        #expect(nilID.id == nil)
    }

    @Test func validationRejectsAnotherProtocolVersion() {
        let request = AgentRequest(id: "mine", op: AgentOp.ping)
        let response = AgentResponse(v: 2, id: "mine", ok: true, result: .null, error: nil)
        #expect(throws: AgentChannelError.self) {
            try AgentChannelClient.validate(response, for: request)
        }
    }

    @Test func validationRejectsInconsistentSuccessAndFailure() {
        let request = AgentRequest(id: "mine", op: AgentOp.ping)
        #expect(throws: AgentChannelError.self) {
            try AgentChannelClient.validate(
                AgentResponse(v: 1, id: "mine", ok: true, result: nil, error: nil),
                for: request
            )
        }
        #expect(throws: AgentChannelError.self) {
            try AgentChannelClient.validate(
                AgentResponse(v: 1, id: "mine", ok: false, result: nil, error: nil),
                for: request
            )
        }
    }

    // MARK: - Host

    @Test func theHostDoesNotServeUnderTests() {
        #expect(
            !ChannelHost.shouldServe(
                environment: ["XCTestConfigurationFilePath": "/x"],
                isUITesting: false
            )
        )
        #expect(!ChannelHost.shouldServe(environment: [:], isUITesting: true))
        #expect(ChannelHost.shouldServe(environment: [:], isUITesting: false))
    }

    // MARK: - Helpers

    private func process(
        _ request: AgentRequest,
        handler: any AgentRequestHandling = PingAgentRequestHandler()
    ) async throws -> AgentResponse {
        let data = await AgentRequestProcessor(handler: handler)
            .process(try AgentJSONCoding.encode(request), from: Self.peer)
        return try AgentJSONCoding.decode(AgentResponse.self, from: data)
    }
}

/// A transport that answers from a closure and records what it was sent.
final class FakeClientTransport: AgentClientTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var log: [AgentRequest] = []
    private var timeouts: [Duration] = []
    private let answer: @Sendable (AgentRequest) throws -> AgentResponse

    init(_ answer: @escaping @Sendable (AgentRequest) throws -> AgentResponse) {
        self.answer = answer
    }

    var sent: [AgentRequest] { lock.withLock { log } }
    var sentTimeouts: [Duration] { lock.withLock { timeouts } }

    func send(_ request: AgentRequest, timeout: Duration) throws -> AgentResponse {
        lock.withLock {
            log.append(request)
            timeouts.append(timeout)
        }
        return try AgentChannelClient.validate(answer(request), for: request)
    }
}

/// Answers every request with the same result.
struct FixedHandler: AgentRequestHandling {
    let result: AgentJSON
    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        .success(id: request.id, result: result)
    }
}
