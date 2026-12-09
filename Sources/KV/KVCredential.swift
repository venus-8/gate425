import Foundation

/// The secret half of one KV source: environment-variable style `KEY` → `value` fields, sealed as
/// one JSON blob in the keychain (`KVSecretSource`). Static secrets: no TTL and no derivation
/// (owner). Key names are env var names because the broker prints them
/// `export KEY='value'`.
///
/// `fields` holds plain `String` values, so unlike `SecretBytes` they are not zeroed on release.
/// The serialized blob is `SecretBytes` and the caller wipes it.
struct KVCredential: Sendable, Equatable {
    /// Key name length in bytes, at most.
    static let maxKeyLength = 128
    static let maxFields = 100
    /// UTF-8 bytes per value.
    static let maxValueBytes = 64 * 1024

    let fields: [String: String]

    /// Typed validation failures; `errorDescription` is a message the UI can show as it is.
    enum ValidationError: Error, Equatable, Sendable, LocalizedError {
        case noFields
        case tooManyFields(count: Int)
        case invalidKeyName(String)
        case duplicateKey(String)
        case emptyValue(key: String)
        case valueTooLarge(key: String)
        case valueContainsNUL(key: String)
        /// A stored blob that is not the JSON this type writes.
        case malformedBlob

        var errorDescription: String? {
            switch self {
            case .noFields:
                "Add at least one key."
            case .tooManyFields(let count):
                "A KV source holds at most \(KVCredential.maxFields) keys (\(count) given)."
            case .invalidKeyName(let key):
                "Invalid key name \"\(key)\": use letters, digits and underscore, not starting with a digit, up to \(KVCredential.maxKeyLength) characters."
            case .duplicateKey(let key):
                "The key \"\(key)\" appears more than once."
            case .emptyValue(let key):
                "The value of \(key) is empty."
            case .valueTooLarge(let key):
                "The value of \(key) is larger than \(KVCredential.maxValueBytes / 1024) KiB."
            case .valueContainsNUL(let key):
                "The value of \(key) contains a NUL character."
            case .malformedBlob:
                "The stored KV secret is damaged."
            }
        }
    }

    /// Whether `name` is a valid env var name: `^[A-Za-z_][A-Za-z0-9_]{0,127}$` (ASCII only).
    static func isValidKeyName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1...maxKeyLength).contains(bytes.count) else { return false }
        func isLetterOrUnderscore(_ b: UInt8) -> Bool {
            (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b) || b == 0x5F
        }
        guard isLetterOrUnderscore(bytes[0]) else { return false }
        return bytes.dropFirst().allSatisfy { isLetterOrUnderscore($0) || (0x30...0x39).contains($0) }
    }

    /// Validates a dictionary (keys are unique by construction). Nothing is trimmed.
    init(fields: [String: String]) throws {
        guard !fields.isEmpty else { throw ValidationError.noFields }
        guard fields.count <= Self.maxFields else { throw ValidationError.tooManyFields(count: fields.count) }
        // Sorted so the first reported error does not depend on dictionary order.
        for key in fields.keys.sorted() {
            guard Self.isValidKeyName(key) else { throw ValidationError.invalidKeyName(key) }
            let value = fields[key]!
            guard !value.isEmpty else { throw ValidationError.emptyValue(key: key) }
            guard value.utf8.count <= Self.maxValueBytes else { throw ValidationError.valueTooLarge(key: key) }
            guard !value.utf8.contains(0) else { throw ValidationError.valueContainsNUL(key: key) }
        }
        self.fields = fields
    }

    /// For a form that lists rows: a repeated key is `duplicateKey`, then the same checks as
    /// `init(fields:)`. Row order is not kept.
    init(pairs: [(key: String, value: String)]) throws {
        var dictionary: [String: String] = [:]
        for pair in pairs {
            guard dictionary[pair.key] == nil else { throw ValidationError.duplicateKey(pair.key) }
            dictionary[pair.key] = pair.value
        }
        try self.init(fields: dictionary)
    }

    /// Key names, sorted. Not secret; they are what the record and the list show.
    var keyNames: [String] { fields.keys.sorted() }

    private struct Envelope: Codable {
        let fields: [String: String]
    }

    /// JSON `{"fields":{"KEY":"value",…}}` with sorted keys, as `SecretBytes`. The caller wipes it.
    func serialize() throws -> SecretBytes {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var data = try encoder.encode(Envelope(fields: fields))
        return SecretBytes.consuming(&data)
    }

    /// Inverse of `serialize`; runs the same validation, so a blob that no longer satisfies the
    /// rules is refused. Anything that is not the envelope is `malformedBlob`.
    static func deserialize(_ blob: SecretBytes) throws -> KVCredential {
        var data = blob.withUnsafeBytes { Data($0) }
        defer { SecretBytes.wipe(&data) }
        guard !data.isEmpty, let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else {
            throw ValidationError.malformedBlob
        }
        return try KVCredential(fields: envelope.fields)
    }
}

extension KVCredential: CustomStringConvertible, CustomDebugStringConvertible {
    /// Key names only; values never print.
    var description: String { "KVCredential(keys: \(keyNames.joined(separator: ", ")), values: <redacted>)" }
    var debugDescription: String { description }
}
