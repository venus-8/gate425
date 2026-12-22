import Foundation

/// Who is pairing with a Mac: another Mac that connects through "Pair Mac…".
///
/// The kind travels inside the sealed `PairingPeerIdentity` (so a relay cannot change it), the
/// Mac's pairing window accepts exactly this kind, and the grant echoes it back.
enum PairingPeerKind: String, Codable, Sendable, CaseIterable {
    case macClient = "mac-client"

    /// The kind an identity or grant names; absent or unknown is `nil`, which the exchange refuses.
    static func parse(_ raw: String?) -> PairingPeerKind? {
        guard let raw else { return nil }
        return PairingPeerKind(rawValue: raw)
    }
}

/// A Mac that may reach this Mac's relay session: only the TLS-PSK trust key and a name.
struct PairedNetworkClient: Codable, Equatable, Sendable, Identifiable {
    /// The client's PSK identity (TLS server name and `attach.approverID`), minted by the client
    /// for this server.
    var clientID: UUID
    var deviceName: String
    var pairedAt: Date
    var trustKey: Data

    var id: UUID { clientID }
}
