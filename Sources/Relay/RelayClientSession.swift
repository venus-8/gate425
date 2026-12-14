import Foundation
import os

/// Why a relay session step failed.
enum RelayClientFailure: Error, Equatable, Sendable {
    case helloInvalid
    case connectionClosed
    case keyRefused
    case noAnswer
    case requestTooLarge(limit: Int)
    case cancelled
    /// The gate answered `relayReply` with an error object.
    case remote(code: String, message: String)
    case malformed
}

/// One TLS-PSK session to a paired gate: `hello` → `attach` (`role=relay`) → any number of
/// concurrent `relayCall`/`relayReply` correlated by `callID`, with `ping`/`pong` keepalive.
@MainActor
final class RelayClientSession {
    private static let logger = Logger(subsystem: "app.gate425", category: "relay-client")
    static let stallLimit: TimeInterval = 30

    typealias CallCompletion = (Result<(result: Data?, error: (code: String, message: String)?), RelayClientFailure>) -> Void

    private enum Stage {
        case awaitingHello
        /// Attached; any number of calls may be in flight (keyed by `callID`).
        case attached
        case ended
    }

    let server: PairedGateServer
    private let link: any RelayClientLink
    private let deviceName: String
    private let now: () -> Date

    private var stage = Stage.awaitingHello
    private var callLimit: ApprovalFraming.Limit = .standard
    /// Last progress for the attach handshake only (hello/attach). Call waits use the coordinator deadline.
    private var lastHelloProgress: Date
    private var pingOutstanding = false
    private var onAttached: ((Result<Void, RelayClientFailure>) -> Void)?
    private var pending: [String: CallCompletion] = [:]

    var isEnded: Bool {
        if case .ended = stage { true } else { false }
    }

    var isAttached: Bool {
        if case .attached = stage { true } else { false }
    }

    /// Number of in-flight calls (tests).
    var pendingCallCount: Int { pending.count }

    init(
        link: any RelayClientLink,
        server: PairedGateServer,
        deviceName: String,
        now: @escaping () -> Date = Date.init
    ) {
        self.link = link
        self.server = server
        self.deviceName = deviceName
        self.now = now
        self.lastHelloProgress = now()
    }

    func start(completion: @escaping (Result<Void, RelayClientFailure>) -> Void) {
        onAttached = completion
        link.onEnvelope = { [weak self] envelope in self?.received(envelope) }
        link.onClose = { [weak self] in self?.linkClosed() }
        Self.logger.notice("client: connecting to gateMacID=\(self.server.gateMacID, privacy: .public)")
        link.start()
    }

    /// Sends a `relayCall`. Many calls may be outstanding; replies are matched by `callID`.
    func call(
        callID: String,
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?,
        completion: @escaping CallCompletion
    ) {
        guard case .attached = stage else {
            completion(.failure(isEnded ? .connectionClosed : .connectionClosed))
            return
        }
        guard pending[callID] == nil else {
            completion(.failure(.malformed))
            return
        }
        guard (args?.count ?? 0) <= AgentFrame.requestCap else {
            completion(.failure(.requestTooLarge(limit: AgentFrame.requestCap)))
            return
        }
        guard let envelope = ApprovalRelayWire.relayCall(
            callID: callID,
            op: op,
            args: args,
            identity: identity,
            reason: reason,
            limit: callLimit
        ) else {
            completion(.failure(.requestTooLarge(limit: callLimit.bytes)))
            return
        }
        pending[callID] = completion
        link.send(envelope)
        Self.logger.notice("client: sent relayCall id=\(callID, privacy: .public) op=\(op, privacy: .public)")
    }

    /// Fail every pending call and close (link drop or unreachable).
    func failInFlight(_ failure: RelayClientFailure) {
        end(failure)
    }

    /// Fail one in-flight call without ending the session (per-call budget).
    func cancelCall(callID: String, with failure: RelayClientFailure) {
        guard let completion = pending.removeValue(forKey: callID) else { return }
        completion(.failure(failure))
    }

    /// Every ~15 s: a missed `pong` ends the session. Stall limit applies only while awaiting hello.
    func heartbeat(now date: Date) {
        guard !isEnded else { return }
        if pingOutstanding {
            Self.logger.error("client: no pong to the last ping; closing")
            end(.noAnswer)
            return
        }
        if case .awaitingHello = stage,
           date.timeIntervalSince(lastHelloProgress) > Self.stallLimit
        {
            Self.logger.error("client: no hello for \(Int(Self.stallLimit)) s; closing")
            end(.noAnswer)
            return
        }
        // Only ping once attached; before that the attach deadline covers liveness.
        guard case .attached = stage else { return }
        pingOutstanding = true
        link.send(ApprovalEnvelope(type: .ping))
    }

    func close() {
        end(.cancelled)
    }

    private func linkClosed() {
        if case .awaitingHello = stage, link.handshakeRefusal != nil {
            Self.logger.error("client: gate refused this Mac's key in the TLS handshake")
            end(.keyRefused, closeLink: false)
        } else {
            end(.connectionClosed, closeLink: false)
        }
    }

    private func received(_ envelope: ApprovalEnvelope) {
        guard !isEnded else { return }
        switch envelope.type {
        case .pong:
            pingOutstanding = false
            return
        case .hello:
            receivedHello(envelope)
            return
        case .relayReply:
            receivedReply(envelope)
            return
        default:
            Self.logger.notice(
                "client: ignored type=\(String(describing: envelope.type), privacy: .public)"
            )
        }
    }

    private func receivedHello(_ hello: ApprovalEnvelope) {
        guard case .awaitingHello = stage else { return }
        guard let challenge = ApprovalSessionProof.helloChallenge(hello, pairedMacID: server.gateMacID) else {
            Self.logger.error("client: hello without the paired gate's ID or a valid challenge; closing")
            end(.helloInvalid)
            return
        }
        var attach = ApprovalSessionProof.attachEnvelope(
            approverID: server.relayID,
            trustKey: server.trustKey,
            challenge: challenge,
            macID: server.gateMacID,
            deviceName: deviceName
        )
        attach.role = ApprovalRelayWire.role
        if hello.relayLargeFrames == true { attach.relayLargeFrames = true }
        link.send(attach)
        guard !isEnded else { return }
        if attach.relayLargeFrames == true {
            callLimit = .relayCall
            link.enableRelayClientFrames()
        }
        stage = .attached
        lastHelloProgress = now()
        Self.logger.notice("client: attached with role=relay")
        take(&onAttached)?(.success(()))
    }

    private func receivedReply(_ envelope: ApprovalEnvelope) {
        guard case .attached = stage else { return }
        guard let callID = envelope.callID else {
            Self.logger.error("client: relayReply without callID; ignored")
            return
        }
        guard let completion = pending.removeValue(forKey: callID) else {
            Self.logger.error("client: relayReply for unknown callID; ignored")
            return
        }
        if let errorData = envelope.relayError {
            struct WireError: Codable { let code: String; let message: String }
            if let decoded = try? JSONDecoder().decode(WireError.self, from: errorData) {
                // #373: the gate's refusal code, on the relay Mac, next to "sent relayCall".
                Self.logger.error(
                    "client: relayReply id=\(callID, privacy: .public) error code=\(decoded.code, privacy: .public) message=\(decoded.message, privacy: .public)"
                )
                completion(.success((result: nil, error: (decoded.code, decoded.message))))
            } else {
                Self.logger.error("client: relayReply id=\(callID, privacy: .public) error not decodable; malformed")
                completion(.failure(.malformed))
            }
            return
        }
        Self.logger.notice("client: relayReply id=\(callID, privacy: .public) ok")
        completion(.success((result: envelope.relayResult, error: nil)))
    }

    private func end(_ failure: RelayClientFailure, closeLink: Bool = true) {
        guard !isEnded else { return }
        stage = .ended
        link.onEnvelope = nil
        link.onClose = nil
        if closeLink { link.close() }
        take(&onAttached)?(.failure(failure))
        let pending = self.pending
        self.pending.removeAll()
        for (_, completion) in pending {
            completion(.failure(failure))
        }
    }

    private func take<T>(_ slot: inout T?) -> T? {
        let value = slot
        slot = nil
        return value
    }
}
