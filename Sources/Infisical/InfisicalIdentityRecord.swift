import Foundation

/// Display data for one imported Infisical identity in UserDefaults.
/// Never holds clientId, clientSecret, or a host used for network calls — only `displayHost` for
/// the UI. The keychain account must be exactly `infisical-identity.<uuid lowercase>`.
struct InfisicalIdentityRecord: Codable, Equatable, Sendable, Identifiable, ProtectedRecord {
    let id: UUID
    var alias: String?
    /// Host string shown in Settings / catalog; never used for login.
    var displayHost: String
    var keychainAccount: String
    var importedAt: Date
    var atRestMode: VaultAtRestMode

    static let keychainAccountPrefix = "infisical-identity."

    /// `infisical-identity.<uuid lowercase>`.
    static func keychainAccount(for id: UUID) -> String {
        keychainAccountPrefix + id.uuidString.lowercased()
    }

    static func isValidKeychainAccount(_ value: String, for id: UUID) -> Bool {
        value == keychainAccount(for: id)
    }

    /// Alias when set, otherwise `displayHost`.
    var displayName: String { alias ?? displayHost }

    /// Lowercase UUID. Catalog `id` and `--identity` compare this form.
    var uidText: String { id.uuidString.lowercased() }

    init(
        id: UUID, alias: String?, displayHost: String, keychainAccount: String, importedAt: Date,
        atRestMode: VaultAtRestMode = .biometric
    ) {
        self.id = id
        self.alias = alias
        self.displayHost = displayHost
        self.keychainAccount = keychainAccount
        self.importedAt = importedAt
        self.atRestMode = atRestMode
    }

    private enum CodingKeys: String, CodingKey {
        case id, alias, displayHost, keychainAccount, importedAt, atRestMode
    }

    /// Refuses a mismatched `keychainAccount`. An alias that no longer validates is read as none.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        displayHost = try container.decode(String.self, forKey: .displayHost)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        importedAt = try container.decode(Date.self, forKey: .importedAt)
        atRestMode = try container.decodeIfPresent(VaultAtRestMode.self, forKey: .atRestMode) ?? .biometric
        guard Self.isValidKeychainAccount(keychainAccount, for: id) else {
            throw DecodingError.dataCorruptedError(
                forKey: .keychainAccount,
                in: container,
                debugDescription: "keychainAccount must be infisical-identity.<uuid>"
            )
        }
        alias = try? VaultConfig.normalizedAlias(container.decodeIfPresent(String.self, forKey: .alias))
    }
}
