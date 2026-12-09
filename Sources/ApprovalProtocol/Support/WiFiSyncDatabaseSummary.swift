import Foundation

/// Minimal Codable shape of the companion app's `WiFiSyncDatabaseSummary` so ``ApprovalEnvelope`` keeps
/// the same JSON keys for Wi-Fi sync frames. Gate425 does not implement Wi-Fi sync; the type
/// exists only so a frame that carries `syncDatabases` still round-trips on the wire decoder.
struct WiFiSyncDatabaseSummary: Codable, Equatable, Sendable {
    var databaseID: UUID
    var name: String
    var size: Int
    var sha256: Data?
    var modified: Date
    /// A Wi-Fi sync failure raw value; absent when the file was read and hashed.
    var unavailable: String?
    /// Absent means read-only.
    var writable: Bool?

    init(
        databaseID: UUID, name: String, size: Int, sha256: Data?, modified: Date, unavailable: String? = nil,
        writable: Bool? = nil
    ) {
        self.databaseID = databaseID
        self.name = name
        self.size = size
        self.sha256 = sha256
        self.modified = modified
        self.unavailable = unavailable
        self.writable = writable
    }
}
