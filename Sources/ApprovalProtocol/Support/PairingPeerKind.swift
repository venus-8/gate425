import Foundation

/// Who is pairing with a Mac: an iPhone approver, or another Mac that
/// opens databases from this one. Mirrors the companion app's peer-kind type
/// so ``SASPairingListener`` keeps the same sealed-identity kind tags; gate425 does not ship
/// Wi-Fi sync.
///
/// The kind travels inside the sealed `PairingPhoneIdentity` (so a relay cannot change it), the
/// Mac's pairing window accepts exactly one kind, and the grant echoes it back. That is what keeps
/// a Mac client from ever becoming a `PairedApprover`: an approver can sign approvals and receive
/// unlock requests; a Mac client may only attach with `role = "sync"`.
///
/// A peer that predates the field never sends it, which decodes as absent, and absent means
/// ``approver``.
enum PairingPeerKind: String, Codable, Sendable, CaseIterable {
    case approver
    case macClient = "mac-client"

    /// The kind an identity or grant names: absent is ``approver`` (every phone, every Release
    /// peer); an unknown string is `nil`, which the exchange refuses.
    static func parse(_ raw: String?) -> PairingPeerKind? {
        guard let raw else { return .approver }
        return PairingPeerKind(rawValue: raw)
    }
}

/// A Mac that may open this Mac's offered databases. Deliberately NOT a
/// `PairedApprover`: no signing key, no unlock key, so it can never approve a request or open a
/// database with an unlock enrollment; only the TLS-PSK trust key and the sync role.
struct PairedNetworkClient: Codable, Equatable, Sendable, Identifiable {
    /// The client's PSK identity (TLS server name and `attach.approverID`), minted by the client
    /// for this server. Never equal to a paired approver's ID (the coordinator refuses that).
    var clientID: UUID
    var deviceName: String
    var pairedAt: Date
    var trustKey: Data

    var id: UUID { clientID }
}
