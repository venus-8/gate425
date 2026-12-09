import Foundation

/// The one gate this Mac trusts as a remote vault. Mini-side record of a SAS pairing.
///
/// Deliberately not a `PairedRelay`: that type is the gate's list of relays. This is the reverse
/// direction — the client's record of the MacBook it forwards to.
struct PairedGateServer: Codable, Equatable, Sendable, Identifiable {
    /// The gate's stable Bonjour `mid` (from the sealed grant).
    var gateMacID: String
    var gateName: String
    /// This Mac's PSK identity toward that gate (TLS identity and `attach.approverID`).
    var relayID: UUID
    var trustKey: Data
    var pairedAt: Date

    var id: String { gateMacID }

    init(gateMacID: String, gateName: String, relayID: UUID, trustKey: Data, pairedAt: Date) {
        self.gateMacID = gateMacID
        self.gateName = gateName
        self.relayID = relayID
        self.trustKey = trustKey
        self.pairedAt = pairedAt
    }
}
