import Foundation

/// State and validation of the Add / Edit AWS profile form, without any view. The secret
/// and the session token are plain `String`s while the sheet is up; the sheet clears them on
/// Save, Cancel and disappear, and the secret is turned into `SecretBytes` only at submit.
struct R2FormModel: Equatable {
    var alias: String
    var accessKeyId: String
    var secretAccessKey: String
    var sessionToken: String
    /// Edit only: drop the stored session token. Wins over a typed token in `sessionTokenEdit`.
    var clearSessionToken: Bool

    /// Access key id as loaded for an Edit form; `nil` for Add and for a failed read.
    private(set) var loadedAccessKeyId: String?

    /// An empty Add form.
    init() {
        alias = ""
        accessKeyId = ""
        secretAccessKey = ""
        sessionToken = ""
        clearSessionToken = false
        loadedAccessKeyId = nil
    }

    /// The Edit form before (or without) the sealed read: the name only.
    init(alias: String) {
        self.init()
        self.alias = alias
    }

    /// The Edit form for a loaded profile: name and access key id prefilled, secret and token
    /// empty (empty means keep).
    init(alias: String, loadedAccessKeyId: String) {
        self.init()
        self.alias = alias
        accessKeyId = loadedAccessKeyId
        self.loadedAccessKeyId = loadedAccessKeyId
    }

    private static func trimmed(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var hasAlias: Bool { !Self.trimmed(alias).isEmpty }

    /// Add: name, access key id and secret are required; the session token is optional.
    var canSubmitAdd: Bool {
        hasAlias && !Self.trimmed(accessKeyId).isEmpty && !secretAccessKey.isEmpty
    }

    /// Edit with the sealed values loaded: a name and an access key id; the secret may stay empty.
    var canSubmitEdit: Bool {
        hasAlias && !Self.trimmed(accessKeyId).isEmpty
    }

    /// The token argument of Add: trimmed, `nil` when blank.
    var addSessionToken: String? {
        let token = Self.trimmed(sessionToken)
        return token.isEmpty ? nil : token
    }

    /// Edit: the access key id to write, `nil` (keep) when unchanged or blank.
    var accessKeyIdEdit: String? {
        let value = Self.trimmed(accessKeyId)
        guard !value.isEmpty, value != loadedAccessKeyId else { return nil }
        return value
    }

    /// Edit: `true` when a new secret was typed; empty keeps the stored one.
    var hasNewSecret: Bool { !secretAccessKey.isEmpty }

    /// Edit: what happens to the stored session token.
    var sessionTokenEdit: R2ProfileImporter.SessionTokenEdit {
        if clearSessionToken { return .clear }
        let token = Self.trimmed(sessionToken)
        return token.isEmpty ? .keep : .set(token)
    }

    /// Clears the typed secret and token (the sheet calls this on every way out).
    mutating func wipeTyped() {
        secretAccessKey = ""
        sessionToken = ""
    }
}

/// Fixed texts of the AWS rows and sheets, and the one place a thrown error becomes a sentence.
enum R2SettingsFormatting {
    /// Shown in place of an access key id that is not known yet (a profile imported,
    /// until its next Check, Edit or replace).
    static let unknownAccessKeyId = "—"

    /// "UID: aws_7f3a9c · AKIA…" as the Sources list shows it. Never the secret or the token.
    static func subtitle(_ record: R2ProfileRecord) -> String {
        "UID: \(record.uid) · \(accessKeyIdText(record))"
    }

    static func accessKeyIdText(_ record: R2ProfileRecord) -> String {
        record.accessKeyId ?? unknownAccessKeyId
    }

    enum CopyTarget {
        case name, uid, accessKeyId
    }

    static func copiedLine(_ target: CopyTarget) -> String {
        switch target {
        case .name: String(localized: "Copied name.")
        case .uid: String(localized: "Copied UID.")
        case .accessKeyId: String(localized: "Copied access key id.")
        }
    }

    static func checkOKLine(name: String, accessKeyId: String) -> String {
        String(localized: "\(name): OK · \(accessKeyId)")
    }

    /// Validation errors say what to fix; a Touch ID or keychain failure gets a short sentence.
    /// No field value is ever part of a sentence.
    static func errorSentence(_ error: Error) -> String {
        if let known = error as? R2Credential.ValidationError {
            switch known {
            case .emptyAccessKeyId: return String(localized: "The access key id is empty.")
            case .emptySecretAccessKey: return String(localized: "The secret access key is empty.")
            case .emptyAlias: return String(localized: "The profile name is empty.")
            case .invalidAlias: return String(localized: "That profile name is not allowed.")
            }
        }
        if let vault = error as? VaultError {
            switch vault {
            case .noBiometry:
                return String(localized: "This Mac has no Touch ID available.")
            case .cancelled:
                return String(localized: "Touch ID was cancelled.")
            case .notConfigured:
                return String(localized: "That AWS profile is no longer in the list.")
            case .invalidConfig:
                return String(localized: "Another source already uses that name.")
            case .missingEntitlement:
                return String(localized: "This build cannot use the keychain: run a signed build.")
            default:
                break
            }
        }
        return String(localized: "The AWS profile could not be read or written.")
    }
}
