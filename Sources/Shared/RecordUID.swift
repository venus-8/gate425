import Foundation

/// Display uid of a stored source/profile: `<prefix>_` + the first six hex digits of its id,
/// lowercase (`kv_7f3a9c`, `aws_7f3a9c`). Not a security boundary: six digits are not unique by
/// themselves, so importers pick an id whose uid is free and lookups answer ambiguous on a
/// duplicate.
enum RecordUID {
    static func make(prefix: String, id: UUID) -> String {
        prefix + "_" + String(id.uuidString.lowercased().replacingOccurrences(of: "-", with: "").prefix(6))
    }
}
