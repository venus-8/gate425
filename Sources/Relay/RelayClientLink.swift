import Foundation
import Network

/// The surface of ``ApprovalFramedConnection`` the relay client uses, so tests drive pairing and
/// session with a fake.
@MainActor
protocol RelayClientLink: AnyObject {
    var onReady: (() -> Void)? { get set }
    var onEnvelope: ((ApprovalEnvelope) -> Void)? { get set }
    var onClose: (() -> Void)? { get set }
    func enableRelayClientFrames()
    func start()
    func send(_ envelope: ApprovalEnvelope)
    func close()
    func sendThenClose(_ envelope: ApprovalEnvelope)
    var handshakeRefusal: OSStatus? { get }
}

extension RelayClientLink {
    var handshakeRefusal: OSStatus? { nil }

    func sendThenClose(_ envelope: ApprovalEnvelope) {
        send(envelope)
        close()
    }
}

extension ApprovalFramedConnection: RelayClientLink {}

/// Builds an outbound framed connection. Tests inject a factory that returns a fake link.
@MainActor
protocol RelayClientLinkFactory: AnyObject {
    func makePairingLink(endpoint: NWEndpoint) -> any RelayClientLink
    func makeSessionLink(endpoint: NWEndpoint, relayID: UUID, trustKey: Data) -> any RelayClientLink
}

@MainActor
final class LiveRelayClientLinkFactory: RelayClientLinkFactory {
    func makePairingLink(endpoint: NWEndpoint) -> any RelayClientLink {
        ApprovalFramedConnection(endpoint: endpoint, parameters: ApprovalTLS.pairingParameters())
    }

    func makeSessionLink(endpoint: NWEndpoint, relayID: UUID, trustKey: Data) -> any RelayClientLink {
        ApprovalFramedConnection(
            endpoint: endpoint,
            parameters: ApprovalTLS.sessionClientParameters(approverID: relayID, trustKey: trustKey)
        )
    }
}
