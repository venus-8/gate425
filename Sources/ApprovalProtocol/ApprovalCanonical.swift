import Foundation

/// The byte-exact field encoding shared by the Mac and the iPhone approver
///
///
/// A field is a `u32` big-endian length followed by that many bytes. Integers are fixed-width,
/// big-endian, and wrapped as fields too. Nothing here is JSON or `Codable` output on purpose:
/// the bytes the Mac signs-for and the bytes the phone signs must be identical, and a second
/// encoder (or a re-encoding of parsed fields) is exactly how a parser differential creeps in.
enum ApprovalCanonical {
    /// A hostile peer can claim any length; no field we define is anywhere near this.
    static let maximumFieldLength = 4096

    struct Writer {
        private(set) var bytes = Data()

        mutating func field(_ value: Data) {
            precondition(value.count <= ApprovalCanonical.maximumFieldLength, "field too long")
            var length = UInt32(value.count).bigEndian
            withUnsafeBytes(of: &length) { bytes.append(contentsOf: $0) }
            bytes.append(value)
        }

        mutating func field(_ value: String) { field(Data(value.utf8)) }

        mutating func field(_ value: UInt8) { field(Data([value])) }

        mutating func field(_ value: UInt32) {
            var big = value.bigEndian
            field(withUnsafeBytes(of: &big) { Data($0) })
        }

        mutating func field(_ value: UInt64) {
            var big = value.bigEndian
            field(withUnsafeBytes(of: &big) { Data($0) })
        }
    }

    enum DecodingError: Error, Equatable {
        case truncated
        case trailingBytes
        case fieldTooLong
        case wrongWidth
        case invalidUTF8
    }

    struct Reader {
        private let bytes: [UInt8]
        private var offset = 0

        init(_ data: Data) { bytes = [UInt8](data) }

        mutating func field() throws(DecodingError) -> Data {
            guard bytes.count - offset >= 4 else { throw .truncated }
            let length = bytes[offset..<offset + 4].reduce(0) { ($0 << 8) | Int($1) }
            offset += 4
            guard length <= ApprovalCanonical.maximumFieldLength else { throw .fieldTooLong }
            guard bytes.count - offset >= length else { throw .truncated }
            let value = Data(bytes[offset..<offset + length])
            offset += length
            return value
        }

        mutating func field(exactly width: Int) throws(DecodingError) -> Data {
            let value = try field()
            guard value.count == width else { throw .wrongWidth }
            return value
        }

        mutating func string(maximumBytes: Int) throws(DecodingError) -> String {
            let value = try field()
            guard value.count <= maximumBytes else { throw .fieldTooLong }
            // `String(validating:)` refuses ill-formed UTF-8 instead of repairing it with U+FFFD:
            // a repaired string would display differently from the bytes that were signed.
            guard let string = String(validating: value, as: UTF8.self) else { throw .invalidUTF8 }
            return string
        }

        mutating func uint8() throws(DecodingError) -> UInt8 {
            try field(exactly: 1)[0]
        }

        mutating func uint32() throws(DecodingError) -> UInt32 {
            try field(exactly: 4).reduce(0) { ($0 << 8) | UInt32($1) }
        }

        mutating func uint64() throws(DecodingError) -> UInt64 {
            try field(exactly: 8).reduce(0) { ($0 << 8) | UInt64($1) }
        }

        /// A decoder must consume the buffer exactly; anything left over is a hard error.
        func finish() throws(DecodingError) {
            guard offset == bytes.count else { throw .trailingBytes }
        }
    }

    /// Cuts `value` to at most `maximumBytes` of UTF-8 without splitting a scalar. The Mac
    /// truncates before encoding; the phone never has to.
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
