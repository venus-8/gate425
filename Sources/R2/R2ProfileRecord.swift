import Foundation

/// Display data for one imported R2 profile in UserDefaults. Never holds the secret or
/// session token — alias, uid and access key id for the UI. The keychain account must be exactly `r2-profile.<uuid lowercase>`.
struct R2ProfileRecord: Codable, Equatable, Sendable, Identifiable, ProtectedRecord {
    let id: UUID
    var alias: String
    var keychainAccount: String
    var importedAt: Date
    /// Access key id, copied here at import so catalog and Settings can show it without a Touch ID
    /// read. Not secret. `nil` for a profile imported by an older version until its next replace, edit or
    /// Check.
    var accessKeyId: String?
    var atRestMode: VaultAtRestMode

    static let keychainAccountPrefix = "r2-profile."

    /// `r2-profile.<uuid lowercase>`.
    static func keychainAccount(for id: UUID) -> String {
        keychainAccountPrefix + id.uuidString.lowercased()
    }

    static func isValidKeychainAccount(_ value: String, for id: UUID) -> Bool {
        value == keychainAccount(for: id)
    }

    var displayName: String { alias }

    /// `aws_` + the first six hex digits of the id (`aws_7f3a9c`), derived on read so profiles
    /// stored before have one with no migration. Display and selector only; see `RecordUID`.
    static func uid(for id: UUID) -> String {
        RecordUID.make(prefix: "aws", id: id)
    }

    var uid: String { Self.uid(for: id) }

    init(
        id: UUID,
        alias: String,
        keychainAccount: String,
        importedAt: Date,
        accessKeyId: String? = nil,
        atRestMode: VaultAtRestMode = .biometric
    ) {
        self.id = id
        self.alias = alias
        self.keychainAccount = keychainAccount
        self.importedAt = importedAt
        self.accessKeyId = accessKeyId
        self.atRestMode = atRestMode
    }

    private enum CodingKeys: String, CodingKey {
        case id, alias, keychainAccount, importedAt, accessKeyId, atRestMode
    }

    /// Refuses a mismatched `keychainAccount` or an alias that no longer validates so the store
    /// drops the row.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        importedAt = try container.decode(Date.self, forKey: .importedAt)
        accessKeyId = try container.decodeIfPresent(String.self, forKey: .accessKeyId)
        atRestMode = try container.decodeIfPresent(VaultAtRestMode.self, forKey: .atRestMode) ?? .biometric
        guard Self.isValidKeychainAccount(keychainAccount, for: id) else {
            throw DecodingError.dataCorruptedError(
                forKey: .keychainAccount,
                in: container,
                debugDescription: "keychainAccount must be r2-profile.<uuid>"
            )
        }
        let rawAlias = try container.decode(String.self, forKey: .alias)
        guard let alias = try? VaultConfig.normalizedAlias(rawAlias) else {
            throw DecodingError.dataCorruptedError(
                forKey: .alias,
                in: container,
                debugDescription: "alias is empty or not a display alias"
            )
        }
        self.alias = alias
    }
}
