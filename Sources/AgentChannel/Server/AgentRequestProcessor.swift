import Foundation

/// The app-side answer to a decoded request. The app uses the broker's `BrokerRequestHandler`;
/// `PingAgentRequestHandler` remains as the transport tests' minimal handler.
///
/// `async` and called off the accept path: an implementation that waits seconds for a human
/// approval must not hold up any other connection (a single accept thread blocked
/// for seconds on an unlock would stall every client).
protocol AgentRequestHandling: Sendable {
    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse
}

/// Answers `ping` and nothing else. Unknown ops never reach it: `AgentRequestProcessor` calls
/// `AgentOp.rejection(for:)` first.
struct PingAgentRequestHandler: AgentRequestHandling {
    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch request.op {
        case AgentOp.ping:
            .success(id: request.id, result: AgentOp.pingResult)
        case AgentOp.status, AgentOp.catalog, AgentOp.githubToken, AgentOp.infisicalToken,
             AgentOp.infisicalSecrets, AgentOp.kubernetesToken:
            // Known ops this minimal handler does not implement. The app's handler answers them.
            .failure(id: request.id, code: .internalError, message: "Unhandled op.")
        default:
            // Unreachable: the processor rejects unknown ops before the handler runs.
            .failure(id: request.id, code: .internalError, message: "Unhandled op.")
        }
    }
}

/// Request payload in → response payload out. Pure apart from the handler call, so the whole
/// decode/validate/encode/cap path is unit-testable without a socket.
///
/// Guarantees that what it returns is a JSON response no larger than `responseCap`: an oversized
/// or unencodable handler answer is replaced by an `internal_error` response, never truncated.
struct AgentRequestProcessor: Sendable {
    let handler: any AgentRequestHandling
    var responseCap: Int = AgentFrame.responseCap

    func process(_ payload: Data, from peer: AgentPeer) async -> Data {
        let response = await respond(to: payload, from: peer)
        if let encoded = try? AgentJSONCoding.encode(response), encoded.count <= responseCap {
            return encoded
        }
        return Self.fallbackFailure(id: response.id)
    }

    private func respond(to payload: Data, from peer: AgentPeer) async -> AgentResponse {
        guard let request = try? JSONDecoder().decode(AgentRequest.self, from: payload) else {
            return .failure(
                id: Self.bestEffortID(in: payload),
                code: .badRequest,
                message: "The request is not a valid protocol object."
            )
        }
        guard request.v == AgentProtocol.version else {
            return .failure(
                id: request.id,
                code: .badRequest,
                message: "Unsupported protocol version \(request.v); this app speaks \(AgentProtocol.version)."
            )
        }
        if let rejected = AgentOp.rejection(for: request) {
            return rejected
        }
        return await handler.handle(request, from: peer)
    }

    /// The `id` of a payload that failed full decoding, if it has a string one — so the client
    /// can still match the error to its request.
    private static func bestEffortID(in payload: Data) -> String? {
        struct IDProbe: Decodable { let id: String? }
        return (try? JSONDecoder().decode(IDProbe.self, from: payload))?.id
    }

    /// Built without the encoder that just failed, so it cannot fail itself.
    static func fallbackFailure(id: String?) -> Data {
        let response = AgentResponse.failure(
            id: id,
            code: .internalError,
            message: "The response could not be sent (too large or not encodable)."
        )
        // A fixed shape plus the request's own id, and the id arrived inside a request frame of
        // at most `AgentFrame.requestCap` bytes — so this always fits the 1 MB response cap.
        if let data = try? AgentJSONCoding.encode(response) {
            return data
        }
        return Data(#"{"error":{"code":"internal_error","message":"The response could not be sent."},"ok":false,"v":1}"#.utf8)
    }
}
