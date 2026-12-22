import Foundation

/// Identifies one open connection from a peer Mac.
typealias ApprovalConnectionID = UUID

/// Which listener a connection came in on.
enum ApprovalPeerKind: Equatable, Sendable {
    /// The TLS-PSK session listener. The handshake already proved the peer holds one paired
    /// peer's trust key; `identity` is the TLS server name it sent (its peer ID), `nil` when
    /// absent.
    case session(identity: String?)
    /// The plain-TCP pairing listener, which exists only while a pairing window is open.
    case pairing
}

/// One PSK of the session listener: a paired peer's ID (`uuidString`) and trust key.
struct ApprovalSessionKey: Equatable, Sendable {
    let identity: String
    let key: Data
}

/// The Mac's side of the link, abstracted so the coordinator runs against a fake
/// in tests (the real one is `NWApprovalHost`).
@MainActor
protocol ApprovalHostTransport: AnyObject {
    /// A connection finished its handshake (TLS-PSK on the session listener, TCP on the pairing
    /// one). Nothing is reported for a peer that never gets that far.
    var onOpen: ((ApprovalConnectionID, ApprovalPeerKind) -> Void)? { get set }
    var onClose: ((ApprovalConnectionID) -> Void)? { get set }
    var onEnvelope: ((ApprovalConnectionID, ApprovalEnvelope) -> Void)? { get set }
    /// Called when the session listener could not run (no network entitlement, port trouble);
    /// the relay is then simply unavailable.
    var onFailure: ((String) -> Void)? { get set }
    /// Called when the pairing listener could not come up; the pairing window is then abandoned.
    var onPairingFailure: ((String) -> Void)? { get set }

    /// Starts the session listener with these PSKs (none: no session listener, nothing paired to
    /// talk to). Idempotent.
    func start(macID: String, macName: String, sessionKeys: [ApprovalSessionKey])
    /// Replaces the PSK set and rebuilds the session listener; connections already accepted stay.
    func updateSessionKeys(_ keys: [ApprovalSessionKey])
    /// Closes every connection and stops both listeners. Idempotent.
    func stop()
    /// Advertises the pairing service with TXT `mid` = this Mac's ID. When
    /// `acceptingMacClients` is true, also sets TXT `pk=mac-client`. Idempotent.
    func startPairing(acceptingMacClients: Bool)
    /// Takes the pairing service off the air and closes its connections. Idempotent.
    func stopPairing()
    func send(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID)
    /// Sends a last frame, then closes the connection once it has left.
    func sendThenClose(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID)
    func enableRelayHostFrames(_ connection: ApprovalConnectionID)
    func replyLimit(_ connection: ApprovalConnectionID) -> ApprovalFraming.Limit
    func close(_ connection: ApprovalConnectionID)
}

extension ApprovalHostTransport {
    func enableRelayHostFrames(_ connection: ApprovalConnectionID) {}
    func replyLimit(_ connection: ApprovalConnectionID) -> ApprovalFraming.Limit { .standard }
}
