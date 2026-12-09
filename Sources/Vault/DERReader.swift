import Foundation

/// The minimal DER reader `PrivateKeyPEM` needs: definite-length TLVs with single-byte tags.
///
/// Reads over a borrowed buffer and returns ranges into it; nothing is copied, so the reader
/// must not outlive the `withUnsafeBytes` closure that produced the pointer. Every length is
/// checked against the enclosing element before use. BER-only forms are refused: indefinite
/// length (0x80), non-minimal long-form lengths, multi-byte tags, more than 4 length bytes.
/// Every failure is `VaultError.invalidKey(.malformedDER)`.
struct DERReader {
    static let integer: UInt8 = 0x02
    static let octetString: UInt8 = 0x04
    static let null: UInt8 = 0x05
    static let objectIdentifier: UInt8 = 0x06
    static let sequence: UInt8 = 0x30
    /// `[0] IMPLICIT` constructed: PKCS#8 `attributes`.
    static let contextConstructed0: UInt8 = 0xA0

    struct Element {
        let tag: UInt8
        let contents: Range<Int>
    }

    let bytes: UnsafeRawBufferPointer
    private var cursor: Int
    private let end: Int

    init(_ bytes: UnsafeRawBufferPointer) {
        self.init(bytes, range: 0..<bytes.count)
    }

    private init(_ bytes: UnsafeRawBufferPointer, range: Range<Int>) {
        self.bytes = bytes
        cursor = range.lowerBound
        end = range.upperBound
    }

    var isAtEnd: Bool { cursor == end }

    mutating func next() throws -> Element {
        let malformed = VaultError.invalidKey(.malformedDER)
        guard end - cursor >= 2 else { throw malformed }
        let tag = bytes[cursor]
        guard tag & 0x1F != 0x1F else { throw malformed }
        var index = cursor + 1
        let first = bytes[index]
        index += 1
        let length: Int
        if first < 0x80 {
            length = Int(first)
        } else {
            let lengthBytes = Int(first & 0x7F)
            guard (1...4).contains(lengthBytes), end - index >= lengthBytes else { throw malformed }
            // Minimal encoding: no leading zero byte, and a value under 0x80 uses the short form.
            guard bytes[index] != 0 else { throw malformed }
            var value = 0
            for offset in 0..<lengthBytes {
                value = (value << 8) | Int(bytes[index + offset])
            }
            guard value >= 0x80 else { throw malformed }
            index += lengthBytes
            length = value
        }
        guard end - index >= length else { throw malformed }
        cursor = index + length
        return Element(tag: tag, contents: index..<(index + length))
    }

    mutating func next(expecting tag: UInt8) throws -> Range<Int> {
        let element = try next()
        guard element.tag == tag else { throw VaultError.invalidKey(.malformedDER) }
        return element.contents
    }

    /// A reader over the contents of an element this reader returned.
    func reader(over contents: Range<Int>) -> DERReader {
        DERReader(bytes, range: contents)
    }

    func slice(_ contents: Range<Int>) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(rebasing: bytes[contents])
    }
}
