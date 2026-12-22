import Foundation

/// The byte-exact field encoding of the `attach` proof (``ApprovalSessionProof``) and the limits
/// the pairing and session frames share.
///
/// A field is a `u32` big-endian length followed by that many bytes. Nothing here is JSON or
/// `Codable` output on purpose: both ends must produce identical bytes, and a second encoder is
/// exactly how a parser differential creeps in.
enum ApprovalCanonical {
    /// No field we define is anywhere near this.
    static let maximumFieldLength = 4096
    /// A name or identifier carried in a pairing or session frame.
    static let maximumStringBytes = 256

    struct Writer {
        private(set) var bytes = Data()

        mutating func field(_ value: Data) {
            precondition(value.count <= ApprovalCanonical.maximumFieldLength, "field too long")
            var length = UInt32(value.count).bigEndian
            withUnsafeBytes(of: &length) { bytes.append(contentsOf: $0) }
            bytes.append(value)
        }

        mutating func field(_ value: String) { field(Data(value.utf8)) }
    }

    static func uuidBytes(_ uuid: UUID) -> Data {
        withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }

    /// Cuts `value` to at most `maximumBytes` of UTF-8 without splitting a scalar.
    static func truncated(_ value: String, maximumBytes: Int) -> String {
        guard value.utf8.count > maximumBytes else { return value }
        var result = ""
        var used = 0
        for scalar in value.unicodeScalars {
            let width = String(scalar).utf8.count
            guard used + width <= maximumBytes else { break }
            result.unicodeScalars.append(scalar)
            used += width
        }
        return result
    }
}
