import Foundation

/// One Mac mini (or other Mac) trusted as a remote-gate relay.
///
/// Only the TLS-PSK trust key and a display name: a relay never signs approvals or holds an unlock
/// enrollment. Deliberately not a `PairedApprover`.
struct PairedRelay: Codable, Equatable, Sendable, Identifiable {
    var relayID: UUID
    var name: String
    var trustKey: Data
    var pairedAt: Date

    var id: UUID { relayID }

    init(relayID: UUID, name: String, trustKey: Data, pairedAt: Date) {
        self.relayID = relayID
        self.name = name
        self.trustKey = trustKey
        self.pairedAt = pairedAt
    }

    /// From the SAS pairing grant for a `macClient` peer.
    init(_ client: PairedNetworkClient) {
        self.relayID = client.clientID
        self.name = client.deviceName
        self.trustKey = client.trustKey
        self.pairedAt = client.pairedAt
    }
}
