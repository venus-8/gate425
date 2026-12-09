import Foundation

/// Display data for one imported test wallet. Holds account-0 address (public). Phrase is keychain-only.
struct WalletRecord: Codable, Equatable, Sendable, Identifiable {
    let id: UUID
    var alias: String
    /// EIP-55 checksummed account-0 address. Not a secret.
    var address: String
    var keychainAccount: String
    var importedAt: Date

    static let keychainAccountPrefix = "wallet."

    static func keychainAccount(for id: UUID) -> String {
        keychainAccountPrefix + id.uuidString.lowercased()
    }

    static func isValidKeychainAccount(_ value: String, for id: UUID) -> Bool {
        value == keychainAccount(for: id)
    }

    var displayName: String { alias }

    init(
        id: UUID,
        alias: String,
        address: String,
        keychainAccount: String,
        importedAt: Date
    ) {
        self.id = id
        self.alias = alias
        self.address = address
        self.keychainAccount = keychainAccount
        self.importedAt = importedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, alias, address, keychainAccount, importedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        importedAt = try container.decode(Date.self, forKey: .importedAt)
        address = try container.decode(String.self, forKey: .address)
        guard Self.isValidKeychainAccount(keychainAccount, for: id) else {
            throw DecodingError.dataCorruptedError(
                forKey: .keychainAccount,
                in: container,
                debugDescription: "keychainAccount must be wallet.<uuid>"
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
        guard EthereumAddress.parse(address) != nil else {
            throw DecodingError.dataCorruptedError(
                forKey: .address,
                in: container,
                debugDescription: "address must be 0x + 40 hex"
            )
        }
    }
}
