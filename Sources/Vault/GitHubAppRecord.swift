import Foundation

/// One GitHub App in the vault: its App ID (the JWT `iss`), an optional display alias, how
/// its key rests on this Mac, the keychain account that holds that key, and what was learnt about
/// the key when it was imported or first unlocked.
///
/// Not secret: the list lives in UserDefaults (`VaultConfigStore`), which any process running as
/// the owner can rewrite. A rewritten record opens nothing: every account it can name is an item
/// of this app's service and access group, a biometric item still needs the owner's Touch ID, a
/// sealed box still needs the phone's K, and a key signing for the wrong App ID is rejected by
/// GitHub. Rewriting is denial of service only, as it was for the single-App defaults.
struct GitHubAppRecord: Codable, Equatable, Sendable, Identifiable {
    /// Stable local identity for the UI and token cache across key rotations.
    let id: UUID
    /// 1–20 ASCII digits (`VaultConfig.isValidAppID`).
    var appID: String
    /// Optional display name and exact selector for agent requests.
    var alias: String?
    var atRestMode: VaultAtRestMode
    /// The account of the generic-password item that holds this App's key (service
    /// `app.gate425.vault`). Older keys keep their legacy account; imports use
    /// `keychainAccount(for:mode:)`.
    var keychainAccount: String
    /// base64(SHA-256(DER SubjectPublicKeyInfo of the public key)), the value
    /// `openssl rsa -in key.pem -pubout -outform DER | openssl sha256 -binary | openssl base64`
    /// prints (GitHub's "Verifying private keys"). `nil` until known: a migrated key gets it on
    /// its first successful unlock.
    var keyFingerprintSHA256: String?
    /// RSA modulus size. `nil` until known, as the fingerprint.
    var keyBits: Int?
    /// When this key was imported. `nil` for a key imported before (the date was not kept).
    var keyImportedAt: Date?

    static let legacyBiometricAccount = "github-app-private-key"
    static let legacyPhoneSealedAccount = "github-app-private-key.phone-sealed"

    /// `github-app-private-key.<uuid>` (new UUID on biometric rotation) or `…<record id>.phone-sealed`. Never equal
    /// to a legacy account, so a migrated App's re-import never lands on the item it replaces.
    static func keychainAccount(for id: UUID, mode: VaultAtRestMode) -> String {
        let base = "github-app-private-key.\(id.uuidString.lowercased())"
        switch mode {
        case .biometric: return base
        case .phoneSealed: return base + ".phone-sealed"
        }
    }

    /// `github-app-private-key` followed by `[a-z0-9.-]`, at most 128 bytes: an account of this
    /// vault's naming, so a rewritten record cannot address an arbitrary item name.
    static func isValidKeychainAccount(_ value: String) -> Bool {
        let prefix = legacyBiometricAccount
        guard value.hasPrefix(prefix), value.utf8.count <= 128 else { return false }
        return value.utf8.allSatisfy {
            (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: ".")
        }
    }

    func matches(selector: String) -> Bool {
        appID == selector || alias == selector
    }

    /// The alias, or `App <appID>` when there is none.
    var displayName: String { alias ?? "App \(appID)" }

    init(
        id: UUID,
        appID: String,
        alias: String?,
        atRestMode: VaultAtRestMode,
        keychainAccount: String,
        keyFingerprintSHA256: String? = nil,
        keyBits: Int? = nil,
        keyImportedAt: Date? = nil
    ) {
        self.id = id
        self.appID = appID
        self.alias = alias
        self.atRestMode = atRestMode
        self.keychainAccount = keychainAccount
        self.keyFingerprintSHA256 = keyFingerprintSHA256
        self.keyBits = keyBits
        self.keyImportedAt = keyImportedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, appID, alias, atRestMode, keychainAccount, keyFingerprintSHA256, keyBits, keyImportedAt
    }

    /// Refuses a record whose App ID or keychain account is out of shape; an alias that no longer
    /// validates is read as none.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        appID = try container.decode(String.self, forKey: .appID)
        atRestMode = try container.decode(VaultAtRestMode.self, forKey: .atRestMode)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        guard VaultConfig.isValidAppID(appID), Self.isValidKeychainAccount(keychainAccount) else {
            throw DecodingError.dataCorruptedError(forKey: .appID, in: container, debugDescription: "invalid record")
        }
        alias = try? VaultConfig.normalizedAlias(container.decodeIfPresent(String.self, forKey: .alias))
        keyFingerprintSHA256 = try? container.decodeIfPresent(String.self, forKey: .keyFingerprintSHA256)
        keyBits = try? container.decodeIfPresent(Int.self, forKey: .keyBits)
        keyImportedAt = try? container.decodeIfPresent(Date.self, forKey: .keyImportedAt)
    }
}

/// The loaded key that signed a Check JWT, and the App configuration it was signed for.
struct GitHubAppSigningKey: Equatable, Sendable {
    let recordID: GitHubAppRecord.ID
    let appID: String
    let keychainAccount: String
    let fingerprint: String

    init(app: GitHubAppRecord, fingerprint: String) {
        recordID = app.id
        appID = app.appID
        keychainAccount = app.keychainAccount
        self.fingerprint = fingerprint
    }

    func matches(_ app: GitHubAppRecord) -> Bool {
        recordID == app.id && appID == app.appID && keychainAccount == app.keychainAccount
            && fingerprint == app.keyFingerprintSHA256
    }
}

/// Why a change to the App list was refused. Shown in Settings; never on the wire.
enum GitHubAppListError: Error, Equatable, Sendable {
    /// No App with that record id.
    case unknownApp
    /// Another App in the list already has this App ID (re-import that App's key instead).
    case duplicateAppID
    /// An App ID or alias would begin matching more than one App.
    case ambiguousSelector
    /// Another App is already phone-sealed. The phone holds one seal K for this Mac
    /// (`PhoneSealedSecret.id`) until per-App seals land, and a second seal would replace
    /// the first App's K.
    case phoneSealedAppExists
}
