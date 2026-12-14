import Foundation
import Network
import os

/// An `NWConnection` speaking ``ApprovalFraming``. Shared by the Mac listener side and the phone.
///
/// A session connection is TLS-PSK under the per-pair trust key and a pairing
/// connection is plain TCP on its own listener (``ApprovalTLS``); this class is the framing on top
/// of either. An accepted connection reports `onReady` only once its handshake completed, so the
/// Mac sends nothing to, and reads nothing from, a peer that did not prove a paired phone's key.
@MainActor
final class ApprovalFramedConnection {
    private static let logger = Logger(subsystem: "app.passsumo", category: "approval-wire")

    /// How long a handshake (TCP, and TLS on the session) may take before the connection is
    /// abandoned, both directions (`handshakeTimeout`).
    static let handshakeTimeout: TimeInterval = 10

    var onEnvelope: ((ApprovalEnvelope) -> Void)?
    /// Called once, on failure, cancel, or a framing error.
    var onClose: (() -> Void)?
    var onReady: (() -> Void)?

    private let connection: NWConnection
    private var decoder = ApprovalFraming.Decoder()
    private var inbound: ApprovalFraming.Limit = .standard
    private(set) var outbound: ApprovalFraming.Limit = .standard

    func enableRelayClientFrames() {
        inbound = .relayReply
        outbound = .relayCall
    }

    func enableRelayHostFrames() {
        inbound = .relayCall
        outbound = .relayReply
    }
    private var isClosed = false
    private var isReady = false
    /// The TLS status of a handshake that failed before the connection was ready, or `nil`
    /// On a session connection this is the peer refusing this side's PSK: a listener
    /// whose selection block no longer knows the identity refuses the handshake
    /// Which is
    /// how a client learns it was removed there. A dropped network fails with a POSIX error instead.
    private(set) var handshakeRefusal: OSStatus?
    /// True when the connection was abandoned because it never became ready within the deadline
    /// On a real iPhone a PSK refusal ends this way, silently; the approver's
    /// `HandshakeTimeoutTracker` turns repeated ones into a refusal.
    private(set) var handshakeTimedOut = false
    /// How long the connection may take to become ready (`.waiting` is failure at once, below).
    /// Outbound: a Bonjour endpoint whose Mac process restarted (new port) keeps an `NWConnection`
    /// waiting indefinitely; seen on 2026-10-11 as the phone never reconnecting. Inbound (issue
    /// ): a peer without the PSK, or one that never finishes the handshake, must not hold a
    /// connection slot.
    private let readyDeadline: TimeInterval
    private var deadlineTask: Task<Void, Never>?

    /// An accepted connection, or any connection with its parameters already chosen.
    init(connection: NWConnection, handshakeDeadline: TimeInterval = ApprovalFramedConnection.handshakeTimeout) {
        self.connection = connection
        self.readyDeadline = handshakeDeadline
    }

    /// An outbound connection: ``ApprovalTLS/phoneParameters(approverID:trustKey:)`` for the
    /// session, ``ApprovalTLS/pairingParameters()`` for pairing.
    convenience init(
        endpoint: NWEndpoint, parameters: NWParameters,
        readyDeadline: TimeInterval = ApprovalFramedConnection.handshakeTimeout
    ) {
        self.init(connection: NWConnection(to: endpoint, using: parameters), handshakeDeadline: readyDeadline)
    }

    /// The TLS server name the peer sent (the phone's approver ID on a session connection), or
    /// `nil`. Meaningful only after `onReady`.
    func peerServerName() -> String? {
        guard let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
            return nil
        }
        return ApprovalTLS.serverName(from: metadata.securityProtocolMetadata)
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                switch state {
                case .ready:
                    self.isReady = true
                    self.deadlineTask?.cancel()
                    self.onReady?()
                case .failed(let error):
                    Self.logger.notice("connection failed: \(String(describing: error), privacy: .public)")
                    self.noteHandshakeRefusal(error)
                    self.finish()
                case .cancelled:
                    self.finish()
                case .waiting(let error):
                    // Terminal (`.waiting`):
                    // waiting never helps (a TLS-PSK handshake refused for a wrong key lands here
                    // too); retry policy lives above the transport (`ApproverModel`).
                    Self.logger.notice("connection waiting: \(String(describing: error), privacy: .public); treating as failed")
                    self.noteHandshakeRefusal(error)
                    self.close()
                default:
                    break
                }
            }
        }
        let readyDeadline = self.readyDeadline
        deadlineTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(readyDeadline))
            guard !Task.isCancelled, let self, !self.isReady, !self.isClosed else { return }
            Self.logger.notice("connection: handshake not complete after \(readyDeadline, privacy: .public) s; giving up")
            self.handshakeTimedOut = true
            self.close()
        }
        connection.start(queue: .main)
        receive()
    }

    func send(_ envelope: ApprovalEnvelope) {
        guard !isClosed else { return }
        guard let frame = try? ApprovalFraming.encode(envelope, limit: outbound) else {
            close()
            return
        }
        connection.send(content: frame, completion: .contentProcessed { _ in })
    }

    /// Wi-Fi sync: as `send`, then `completion` once the network stack has
    /// processed the frame (sent, or failed, in which case the connection closes as usual). Not
    /// called when the connection is already closed.
    func send(_ envelope: ApprovalEnvelope, completion: @escaping @MainActor () -> Void) {
        guard !isClosed, let frame = try? ApprovalFraming.encode(envelope) else { return }
        connection.send(content: frame, completion: .contentProcessed { _ in
            Task { @MainActor in completion() }
        })
    }

    /// Sends a last frame and closes once it has left, so a final answer (the pairing grant or a
    /// refusal) is not cut off by the cancel; the send is awaited before `close()`.
    func sendThenClose(_ envelope: ApprovalEnvelope) {
        guard !isClosed, let frame = try? ApprovalFraming.encode(envelope) else {
            close()
            return
        }
        // Strong on purpose: the owner may already have let go of this connection, and it has to
        // live until the frame has left to cancel itself.
        connection.send(content: frame, completion: .contentProcessed { _ in
            Task { @MainActor in self.close() }
        })
    }

    func close() {
        connection.cancel()
        finish()
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            Task { @MainActor in
                guard let self, !self.isClosed else { return }
                if let data, !data.isEmpty {
                    do {
                        var next = try self.decoder.pop(data, limit: self.inbound)
                        while let envelope = next {
                            self.onEnvelope?(envelope)
                            guard !self.isClosed else { return }
                            next = try self.decoder.pop(limit: self.inbound)
                        }
                    } catch {
                        Self.logger.error("frame decode failed: \(String(describing: error), privacy: .public); closing")
                        self.close()
                        return
                    }
                }
                if isComplete || error != nil {
                    Self.logger.notice("receive ended: complete=\(isComplete) error=\(error.map { String(describing: $0) } ?? "none", privacy: .public)")
                    // Measured on loopback: a refused PSK reaches this read before the state
                    // handler's `.waiting`, so the refusal is noted here as well.
                    if let error { self.noteHandshakeRefusal(error) }
                    self.close()
                } else {
                    self.receive()
                }
            }
        }
    }

    private func noteHandshakeRefusal(_ error: NWError) {
        guard !isReady, case .tls(let status) = error else { return }
        handshakeRefusal = status
        Self.logger.notice("connection: TLS handshake refused before ready status=\(status)")
    }

    private func finish() {
        guard !isClosed else { return }
        isClosed = true
        deadlineTask?.cancel()
        deadlineTask = nil
        onEnvelope = nil
        let callback = onClose
        onClose = nil
        callback?()
    }
}
