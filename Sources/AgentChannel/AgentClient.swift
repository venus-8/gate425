import Darwin
import Foundation

/// The client half of the transport seam: one request in, one response out.
///
/// Message-level on purpose, not byte-level: an XPC fallback would implement this same protocol
/// without any of the framing below it.
protocol AgentClientTransport: Sendable {
    /// Sends `request` and returns the app's response. Throws `AgentChannelError` for anything
    /// that kept a well-formed response from arriving — including a peer that failed its
    /// code-signing check, in which case nothing was sent.
    func send(_ request: AgentRequest, timeout: Duration) throws -> AgentResponse
}

/// The Unix-socket client: connect → verify the server's signature → write one frame → read one
/// frame.
///
/// The server check happens BEFORE the request is written: a process squatting on the socket
/// path (same user, same team's group container) must not receive even the op name, let alone a
/// `reason` string the agent wrote.
struct UnixSocketAgentClientTransport: AgentClientTransport {
    let directory: URL
    let serverVerifier: any AgentPeerVerifier

    func send(_ request: AgentRequest, timeout: Duration) throws -> AgentResponse {
        let started = ContinuousClock.now
        let deadline = started.advanced(by: timeout)
        let rid = AgentTrace.short(request.id)
        do {
            let response = try transmit(request, deadline: deadline, started: started, rid: rid)
            if let error = response.error {
                // #373: the refusal code is what tells where a failure came from; log it here,
                // the last hop before the agent.
                AgentTrace.client.error("call \(rid, privacy: .public) \(request.op, privacy: .public): answered ok=\(response.ok) code=\(error.code, privacy: .public) message=\(error.message, privacy: .public) total=\(AgentTrace.ms(since: started))ms")
            } else {
                AgentTrace.client.notice("call \(rid, privacy: .public) \(request.op, privacy: .public): answered ok=\(response.ok) total=\(AgentTrace.ms(since: started))ms")
            }
            return response
        } catch {
            let reason = (error as? AgentChannelError)?.code.rawValue ?? "other"
            AgentTrace.client.error("call \(rid, privacy: .public) \(request.op, privacy: .public): failed \(reason, privacy: .public) total=\(AgentTrace.ms(since: started))ms")
            throw error
        }
    }

    private func transmit(
        _ request: AgentRequest,
        deadline: ContinuousClock.Instant,
        started: ContinuousClock.Instant,
        rid: String
    ) throws -> AgentResponse {
        let path = try AgentSocketPath.socketPath(in: directory)
        let stream = try UnixSocketStream(fd: UnixSocket.connect(path: path))
        defer { stream.close() }
        AgentTrace.client.notice("call \(rid, privacy: .public): connected after \(AgentTrace.ms(since: started))ms")

        let verifyStarted = ContinuousClock.now
        _ = try serverVerifier.verify(socket: stream.fd)
        AgentTrace.client.notice("call \(rid, privacy: .public): server signature checked in \(AgentTrace.ms(since: verifyStarted))ms")

        let payload = try AgentJSONCoding.encode(request)
        do {
            try AgentFrameIO.writeFrame(payload, to: stream, cap: AgentFrame.requestCap, deadline: deadline)
        } catch AgentChannelError.endOfStream {
            // The app may have rejected THIS client (failed code-signing check) and closed right
            // after saying so; its `unverified_peer` frame is still readable below, and is a far
            // better report than a broken pipe. Fall through to the read.
        }
        let readStarted = ContinuousClock.now
        AgentTrace.client.notice("call \(rid, privacy: .public): request written at \(AgentTrace.ms(since: started))ms, waiting for the app")
        let responseData: Data
        do {
            responseData = try AgentFrameIO.readFrame(
                from: stream, cap: AgentFrame.responseCap, deadline: deadline
            )
        } catch AgentChannelError.endOfStream {
            // Closed without a single byte of answer: the app dropped the connection (e.g. its
            // concurrent-connection cap was full).
            throw AgentChannelError.truncatedFrame
        }
        AgentTrace.client.notice("call \(rid, privacy: .public): response read after waiting \(AgentTrace.ms(since: readStarted))ms")
        return try AgentChannelClient.validate(
            AgentJSONCoding.decode(AgentResponse.self, from: responseData),
            for: request
        )
    }
}

/// A failed call as the CLI reports it: a stable code plus a human message. `code` is a raw
/// string so an error code introduced by a newer app is still printed, not swallowed.
struct AgentCallError: Error, Equatable, Sendable {
    let code: String
    let message: String

    init(_ error: AgentChannelError) {
        code = error.code.rawValue
        message = error.message
    }

    init(_ wire: AgentWireError) {
        code = wire.code
        message = wire.message
    }
}

/// How long the CLI is willing to wait. Two budgets, because they fail differently.
///
/// A Unix connect returns at once when nothing is listening, so "the app is not there" is not a
/// long timer. A data op is: the broker holds a new approval for up to `ApprovalWait.maximumSeconds`
/// (10 minutes; the free default is 3) while a person looks at the approval sheet, and only then
/// writes the answer. The read deadline has to still be open when that write happens.
///
/// The operation deadline is a SAFETY NET, not the way a request normally ends: a request sent to
/// the person's iPhone ends on the Mac's own clock (5 s for the phone to confirm it showed the
/// request, then 60 s for Face ID), and the app answers by itself. A caller therefore needs no
/// timeout of its own. Phone timing numbers are kept verbatim from the reference implementation.
enum AgentClientTimeout {
    /// Launch-and-retry budget, and the cap on `ping`. Not a blocking connect timer.
    static let connect: Duration = .seconds(10)
    /// Write+read deadline for one data op. The longest approval wait plus 30 s, so lowering it
    /// to the free 180 s default would cut off a person still deciding at 10 minutes.
    static let operation: Duration = .seconds(ApprovalWait.maximumSeconds + ApprovalWait.clientSlackSeconds)
}

/// Typed calls over any `AgentClientTransport`.
struct AgentChannelClient: Sendable {
    let transport: any AgentClientTransport
    /// Deadline for `call`. Data ops use `AgentClientTimeout.operation`; a test can shorten it.
    var timeout: Duration = AgentClientTimeout.operation

    /// The channel's liveness check: the app answers `AgentOp.pingResult`.
    ///
    /// Uses the connect budget, never the data-op one: a ping that sat for the data-op budget
    /// would hide a stuck app. An explicitly shorter `timeout` (the socket tests) is honoured.
    func ping() throws(AgentCallError) {
        let response = try call(AgentRequest(op: AgentOp.ping), timeout: min(timeout, AgentClientTimeout.connect))
        guard AgentOp.isPingResult(response) else {
            throw AgentCallError(.malformedPayload("ping was not answered with pingResult"))
        }
    }

    /// One request at `timeout` (the data-op budget, unless a caller passed its own).
    func call(_ request: AgentRequest) throws(AgentCallError) -> AgentJSON {
        try call(request, timeout: timeout)
    }

    /// One request; the `result` of a successful response, or the error either side raised.
    func call(_ request: AgentRequest, timeout: Duration) throws(AgentCallError) -> AgentJSON {
        let response: AgentResponse
        do {
            response = try transport.send(request, timeout: timeout)
        } catch let error as AgentChannelError {
            throw AgentCallError(error)
        } catch {
            throw AgentCallError(.malformedPayload("unexpected transport failure"))
        }
        if response.ok, let result = response.result {
            return result
        }
        throw AgentCallError(
            response.error ?? AgentWireError(code: .protocolError, message: "A failed response carried no error.")
        )
    }

    /// Rejects a response that is not an answer to `request` in this protocol version.
    ///
    /// The id is allowed to be absent only on a failure (the app could not read the request far
    /// enough to learn it); a success must echo it.
    static func validate(_ response: AgentResponse, for request: AgentRequest) throws -> AgentResponse {
        guard response.v == AgentProtocol.version else {
            throw AgentChannelError.malformedPayload("unsupported protocol version \(response.v)")
        }
        if response.ok {
            guard response.id == request.id else {
                throw AgentChannelError.malformedPayload("response id does not match the request")
            }
            guard response.result != nil, response.error == nil else {
                throw AgentChannelError.malformedPayload("a success must carry a result and no error")
            }
        } else {
            guard response.id == nil || response.id == request.id else {
                throw AgentChannelError.malformedPayload("response id does not match the request")
            }
            guard response.error != nil else {
                throw AgentChannelError.malformedPayload("a failure must carry an error")
            }
        }
        return response
    }
}
