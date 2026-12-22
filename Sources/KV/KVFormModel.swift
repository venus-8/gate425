import Foundation

/// One Key / Value row of the KV form. A fresh `id` per row so SwiftUI keeps focus while
/// rows are added and removed.
struct KVFormRow: Identifiable, Equatable {
    let id: UUID
    var key: String
    var value: String
    var isValueRevealed: Bool

    init(id: UUID = UUID(), key: String = "", value: String = "") {
        self.id = id
        self.key = key
        self.value = value
        isValueRevealed = false
    }

    /// Nothing typed in either half: the row is ignored, not an error.
    var isBlank: Bool {
        key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && value.isEmpty
    }
}

/// State and validation of the Add / Edit KV form, without any view. Values are plain `String`s
/// (not wiped), as in `KVCredential`.
struct KVFormModel: Equatable {
    var name: String
    var rows: [KVFormRow]

    /// An empty form: no name and one blank row.
    init() {
        name = ""
        rows = [KVFormRow()]
    }

    /// The Edit form for a loaded source: its name and its fields sorted by key.
    init(name: String, credential: KVCredential) {
        self.name = name
        let loaded = credential.fields.keys.sorted().map { KVFormRow(key: $0, value: credential.fields[$0]!) }
        rows = loaded.isEmpty ? [KVFormRow()] : loaded
    }

    /// The Edit form when the sealed fields could not be read: the name only.
    init(name: String) {
        self.name = name
        rows = []
    }

    mutating func addRow() {
        rows.append(KVFormRow())
    }

    /// Removing the last row leaves one blank row, so the form never has an empty list.
    mutating func removeRow(id: KVFormRow.ID) {
        rows.removeAll { $0.id == id }
        if rows.isEmpty { rows = [KVFormRow()] }
    }

    /// Non-blank rows as pairs, keys trimmed of surrounding whitespace, values untouched.
    var pairs: [(key: String, value: String)] {
        rows.filter { !$0.isBlank }.map {
            (key: $0.key.trimmingCharacters(in: .whitespacesAndNewlines), value: $0.value)
        }
    }

    /// Whether the submit button is enabled: a name and at least one non-blank row. The reasons
    /// a submit is refused come from `validate()` and show inline.
    var canSubmit: Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !pairs.isEmpty
    }

    /// The normalized name and the validated credential, or the first failure
    /// (`KVSourceError`, `KVCredential.ValidationError`).
    func validate() throws -> (name: String, credential: KVCredential) {
        let normalized = try KVSourceRecord.normalizedName(name)
        return (normalized, try KVCredential(pairs: pairs))
    }
}

/// Fixed texts of the KV sheets, and the one place a thrown error becomes a sentence.
enum KVSettingsFormatting {
    /// "UID: kv_7f3a9c · 2 keys (app_token, api_secret)" as the Sources list shows it. Key names
    /// only, never a value; names past the third are folded into "+N".
    static func subtitle(_ record: KVSourceRecord) -> String {
        String(localized: "UID: \(record.uid) · \(keysSummary(record))")
    }

    /// "2 keys (app_token, api_secret)", the key half of `subtitle`.
    static func keysSummary(_ record: KVSourceRecord) -> String {
        let count = record.keyNames.count
        let shown = record.keyNames.prefix(3).joined(separator: ", ")
        let more = count > 3 ? ", +\(count - 3)" : ""
        return count == 1
            ? String(localized: "1 key (\(shown))")
            : String(localized: "\(String(count)) keys (\(shown)\(more))")
    }

    /// What a click on the key list copies: ALL key names (never truncated, never a value)
    /// separated by single spaces, ready to paste after `gate425 kv-env --source <name>`.
    static func copyKeysText(_ record: KVSourceRecord) -> String {
        record.keyNames.joined(separator: " ")
    }

    enum CopyTarget {
        case name, uid, keys
    }

    static func copiedLine(_ target: CopyTarget) -> String {
        switch target {
        case .name: String(localized: "Copied name.")
        case .uid: String(localized: "Copied UID.")
        case .keys: String(localized: "Copied key names.")
        }
    }

    static func checkOKLine(name: String, count: Int) -> String {
        count == 1
            ? String(localized: "\(name): OK · 1 key")
            : String(localized: "\(name): OK · \(String(count)) keys")
    }

    /// Validation and name errors say what to fix (their own `errorDescription`); a Touch ID or
    /// keychain failure gets a short sentence.
    static func errorSentence(_ error: Error) -> String {
        if let known = error as? KVSourceError { return known.errorDescription ?? "" }
        if let known = error as? KVCredential.ValidationError { return known.errorDescription ?? "" }
        if let vault = error as? VaultError {
            switch vault {
            case .noBiometry:
                return String(localized: "This Mac has no Touch ID available.")
            case .cancelled:
                return String(localized: "Touch ID was cancelled.")
            case .notConfigured:
                return String(localized: "That KV source is no longer in the list.")
            case .missingEntitlement:
                return String(localized: "This build cannot use the keychain: run a signed build.")
            default:
                break
            }
        }
        return String(localized: "The KV secrets could not be read or written.")
    }
}
