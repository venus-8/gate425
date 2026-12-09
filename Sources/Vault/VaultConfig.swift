import Foundation

/// The owner's input for one App: GitHub App ID and optional alias, validated. Not secret.
struct VaultConfig: Equatable, Sendable {
    let appID: String
    let alias: String?

    /// App ID: surrounding whitespace trimmed, then 1–20 ASCII digits (it goes unescaped into the
    /// JWT's `iss`, see `AppJWTSigner`). Alias: see `normalizedAlias`.
    init(appID: String, alias: String?) throws {
        let appID = appID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidAppID(appID) else { throw VaultError.invalidConfig }
        self.appID = appID
        self.alias = try Self.normalizedAlias(alias)
    }

    static func isValidAppID(_ value: String) -> Bool {
        (1...20).contains(value.utf8.count) && value.utf8.allSatisfy { (0x30...0x39).contains($0) }
    }

    static let aliasMaxCharacters = 100

    /// Display text only. Surrounding whitespace trimmed; empty or `nil` → `nil`. At most 100
    /// characters, no control or format characters (Unicode Cc/Cf: no newlines, no bidi
    /// overrides that could make one App look like another). `invalidConfig` otherwise.
    static func normalizedAlias(_ raw: String?) throws -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
        guard trimmed.count <= aliasMaxCharacters,
              trimmed.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) })
        else { throw VaultError.invalidConfig }
        return trimmed
    }
}

/// The App list in UserDefaults, as JSON under one key, plus the one-time migration from the
/// single-App defaults of. `@unchecked Sendable`: `UserDefaults` is documented
/// thread-safe.
///
/// UserDefaults (not a file, not the keychain): nothing here is secret, the single-App config
/// already lived there, and the whole list is written by one `set`, so a reader never sees half a
/// list.
struct VaultConfigStore: @unchecked Sendable {
    static let appsKey = "vault.githubApps"

    /// Single-App keys of. Read once by `migrateLegacyIfNeeded`, then removed.
    static let legacyAppIDKey = "vault.githubAppID"
    static let legacySlugKey = "vault.githubAppSlug"
    static let legacyAtRestModeKey = "vault.atRestMode"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// The Apps in list order. A record that does not decode or validate is left out, as is a
    /// later record repeating an earlier one's id, App ID or keychain account (the first wins), so
    /// no two records ever address one keychain item.
    func apps() -> [GitHubAppRecord] {
        migrateLegacyIfNeeded()
        guard let data = defaults.data(forKey: Self.appsKey),
              let decoded = try? JSONDecoder().decode([LenientRecord].self, from: data)
        else { return [] }
        var ids = Set<UUID>()
        var appIDs = Set<String>()
        var accounts = Set<String>()
        return decoded.compactMap(\.record).filter { record in
            guard !ids.contains(record.id), !appIDs.contains(record.appID), !accounts.contains(record.keychainAccount) else {
                return false
            }
            ids.insert(record.id)
            appIDs.insert(record.appID)
            accounts.insert(record.keychainAccount)
            return true
        }
    }

    func saveApps(_ apps: [GitHubAppRecord]) {
        guard let data = try? JSONEncoder().encode(apps) else { return }
        defaults.set(data, forKey: Self.appsKey)
    }

    /// Replaces the record with the same id in place (its list position kept), or appends it.
    func upsert(_ record: GitHubAppRecord) {
        var list = apps()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        saveApps(list)
    }

    /// The single App of before becomes App #1, pointing at the keychain item it already has.
    ///
    /// Runs only while the list key is absent, so it happens once (an emptied list stays empty).
    /// Reads no keychain item and shows no UI: the record names the legacy account of the recorded
    /// mode (absent mode → biometric, as before), the slug becomes the alias, and the key's
    /// fingerprint and size stay unknown until its first unlock (`Vault`). Without a valid legacy
    /// App ID nothing was configured, and nothing is written.
    func migrateLegacyIfNeeded() {
        guard defaults.object(forKey: Self.appsKey) == nil,
              let appID = defaults.string(forKey: Self.legacyAppIDKey),
              VaultConfig.isValidAppID(appID)
        else { return }
        let mode = defaults.string(forKey: Self.legacyAtRestModeKey).flatMap(VaultAtRestMode.init(rawValue:)) ?? .biometric
        let alias = try? VaultConfig.normalizedAlias(defaults.string(forKey: Self.legacySlugKey))
        let account = mode == .biometric ? GitHubAppRecord.legacyBiometricAccount : GitHubAppRecord.legacyPhoneSealedAccount
        saveApps([GitHubAppRecord(id: UUID(), appID: appID, alias: alias, atRestMode: mode, keychainAccount: account)])
        defaults.removeObject(forKey: Self.legacyAppIDKey)
        defaults.removeObject(forKey: Self.legacySlugKey)
        defaults.removeObject(forKey: Self.legacyAtRestModeKey)
    }

    /// Decodes one array element without failing the array.
    private struct LenientRecord: Decodable {
        let record: GitHubAppRecord?

        init(from decoder: Decoder) throws {
            record = try? GitHubAppRecord(from: decoder)
        }
    }
}
