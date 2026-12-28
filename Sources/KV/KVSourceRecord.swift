import Foundation

/// Display data for one KV source in UserDefaults. Holds the name, the generated uid and
/// the key NAMES (shown in the Settings list); never a value. The keychain account must be
/// exactly `kv-source.<uuid lowercase>`.
struct KVSourceRecord: Codable, Equatable, Sendable, Identifiable, ProtectedRecord {
    let id: UUID
    /// Owner-chosen name (`cf-example`): required, trimmed, at most 100 characters, no
    /// control characters (`VaultConfig.normalizedAlias`), unique among KV sources.
    var name: String
    /// Env var names of the stored fields, sorted and unique. Not secret.
    var keyNames: [String]
    var keychainAccount: String
    var createdAt: Date
    var updatedAt: Date
    var atRestMode: VaultAtRestMode

    static let keychainAccountPrefix = "kv-source."

    /// `kv-source.<uuid lowercase>`.
    static func keychainAccount(for id: UUID) -> String {
        keychainAccountPrefix + id.uuidString.lowercased()
    }

    static func isValidKeychainAccount(_ value: String, for id: UUID) -> Bool {
        value == keychainAccount(for: id)
    }

    /// `kv_` + the first six hex digits of the id, lowercase (`kv_7f3a9c`). Display only and not
    /// a security boundary: six digits are not unique by themselves (the importer picks an id
    /// whose uid is free; `KVSourceStore.lookup(uid:)` answers ambiguous on a duplicate).
    static func uid(for id: UUID) -> String {
        RecordUID.make(prefix: "kv", id: id)
    }

    var uid: String { Self.uid(for: id) }

    /// Lowercase UUID, as `InfisicalIdentityRecord.uidText`.
    var idText: String { id.uuidString.lowercased() }

    /// Name rules: trimmed, 1...100 characters, no control characters. Throws
    /// `KVSourceError.nameRequired` / `.nameInvalid`.
    static func normalizedName(_ raw: String) throws -> String {
        let normalized: String?
        do {
            normalized = try VaultConfig.normalizedAlias(raw)
        } catch {
            throw KVSourceError.nameInvalid
        }
        guard let normalized else { throw KVSourceError.nameRequired }
        return normalized
    }

    /// `keyNames` is stored sorted and de-duplicated.
    init(
        id: UUID, name: String, keyNames: [String], keychainAccount: String, createdAt: Date, updatedAt: Date,
        atRestMode: VaultAtRestMode = .biometric
    ) {
        self.id = id
        self.name = name
        self.keyNames = Array(Set(keyNames)).sorted()
        self.keychainAccount = keychainAccount
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.atRestMode = atRestMode
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, keyNames, keychainAccount, createdAt, updatedAt, atRestMode
    }

    /// Strict: refuses a mismatched `keychainAccount`, a name that is not already normalized and
    /// non-empty, a key name that is not a valid env var name, and unsorted or repeated key names.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        let rawName = try container.decode(String.self, forKey: .name)
        keyNames = try container.decode([String].self, forKey: .keyNames)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        atRestMode = try container.decodeIfPresent(VaultAtRestMode.self, forKey: .atRestMode) ?? .biometric
        guard Self.isValidKeychainAccount(keychainAccount, for: id) else {
            throw DecodingError.dataCorruptedError(
                forKey: .keychainAccount,
                in: container,
                debugDescription: "keychainAccount must be kv-source.<uuid>"
            )
        }
        guard let normalized = try? Self.normalizedName(rawName), normalized == rawName else {
            throw DecodingError.dataCorruptedError(
                forKey: .name,
                in: container,
                debugDescription: "name must be a normalized non-empty name"
            )
        }
        name = normalized
        guard keyNames.allSatisfy(KVCredential.isValidKeyName),
              keyNames == Array(Set(keyNames)).sorted()
        else {
            throw DecodingError.dataCorruptedError(
                forKey: .keyNames,
                in: container,
                debugDescription: "keyNames must be sorted unique env var names"
            )
        }
    }
}

/// Failures of a KV source's own name rules.
enum KVSourceError: Error, Equatable, Sendable, LocalizedError {
    case nameRequired
    /// Over 100 characters or with control characters.
    case nameInvalid
    /// Equals another KV source's name, uid or id (case-insensitive): a selector that would
    /// resolve to the other source.
    case nameInUse

    var errorDescription: String? {
        switch self {
        case .nameRequired: "Enter a name for the KV source."
        case .nameInvalid: "The name is too long (100 characters at most) or contains control characters."
        case .nameInUse: "Another KV source already uses this name."
        }
    }
}
