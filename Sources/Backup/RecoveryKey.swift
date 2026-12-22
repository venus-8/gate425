import CryptoKit
import Foundation
import Security

/// The random 256-bit key of one backup file, and its text form: RFC 4648 base32 of the key
/// followed by a 3-byte checksum, 56 characters in 14 groups of 4. The checksum tells a mistyped
/// key apart from a damaged file. The app never stores it.
struct RecoveryKey: Sendable {
    static let byteCount = 32
    static let checksumByteCount = 3
    /// (32 + 3) bytes are exactly 56 base32 characters: no padding and no spare bits.
    static let characterCount = 56
    static let groupLength = 4

    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
    private static let checksumDomain = Data("gate425 recovery key v1".utf8)

    let bytes: SecretBytes

    enum ParseError: Error, Equatable {
        case empty
        /// A character that is not A–Z or 2–7 (0, 1, 8 and 9 are never used).
        case invalidCharacter(Character)
        case wrongLength(Int)
        /// Right shape, wrong checksum: a typo.
        case checksumMismatch
    }

    private init(bytes: SecretBytes) {
        self.bytes = bytes
    }

    static func generate() throws -> RecoveryKey {
        let bytes = SecretBytes(count: byteCount)
        let status = bytes.withUnsafeMutableBytes { raw in
            SecRandomCopyBytes(kSecRandomDefault, raw.count, raw.baseAddress!)
        }
        guard status == errSecSuccess else { throw VaultError.keychain(status) }
        return RecoveryKey(bytes: bytes)
    }

    /// The grouped text the owner keeps. A `String`, so it cannot be wiped.
    var text: String {
        let payload = SecretBytes(count: Self.byteCount + Self.checksumByteCount)
        defer { payload.wipe() }
        let checksum = Self.checksum(of: bytes)
        payload.withUnsafeMutableBytes { out in
            bytes.withUnsafeBytes { out.copyMemory(from: $0) }
            for (offset, byte) in checksum.enumerated() { out[Self.byteCount + offset] = byte }
        }
        var characters: [UInt8] = []
        characters.reserveCapacity(Self.characterCount)
        payload.withUnsafeBytes { raw in
            var accumulator: UInt32 = 0
            var bits = 0
            for byte in raw {
                accumulator = (accumulator << 8) | UInt32(byte)
                bits += 8
                while bits >= 5 {
                    bits -= 5
                    characters.append(Self.alphabet[Int((accumulator >> UInt32(bits)) & 0x1F)])
                }
                accumulator &= (1 << UInt32(bits)) - 1
            }
        }
        return stride(from: 0, to: characters.count, by: Self.groupLength)
            .map { String(decoding: characters[$0..<min($0 + Self.groupLength, characters.count)], as: UTF8.self) }
            .joined(separator: "-")
    }

    /// Case, spaces, line breaks and dashes are ignored.
    static func parse(_ text: String) throws -> RecoveryKey {
        var values: [UInt8] = []
        for character in text {
            if character.isWhitespace || character.unicodeScalars.allSatisfy({ $0.properties.generalCategory == .dashPunctuation }) {
                continue
            }
            guard let ascii = character.uppercased().utf8.first,
                  character.isASCII,
                  let value = alphabet.firstIndex(of: ascii)
            else { throw ParseError.invalidCharacter(character) }
            values.append(UInt8(value))
        }
        guard !values.isEmpty else { throw ParseError.empty }
        guard values.count == characterCount else { throw ParseError.wrongLength(values.count) }

        let payload = SecretBytes(count: byteCount + checksumByteCount)
        defer { payload.wipe() }
        payload.withUnsafeMutableBytes { out in
            var accumulator: UInt32 = 0
            var bits = 0
            var written = 0
            for value in values {
                accumulator = (accumulator << 5) | UInt32(value)
                bits += 5
                if bits >= 8 {
                    bits -= 8
                    out[written] = UInt8(truncatingIfNeeded: accumulator >> UInt32(bits))
                    written += 1
                }
                accumulator &= (1 << UInt32(bits)) - 1
            }
        }
        let key = payload.withUnsafeBytes { raw in
            SecretBytes(copying: UnsafeRawBufferPointer(rebasing: raw[0..<byteCount]))
        }
        let expected = checksum(of: key)
        let matches = payload.withUnsafeBytes { raw in raw[byteCount...].elementsEqual(expected) }
        guard matches else { throw ParseError.checksumMismatch }
        return RecoveryKey(bytes: key)
    }

    private static func checksum(of key: SecretBytes) -> [UInt8] {
        var hash = SHA256()
        hash.update(data: checksumDomain)
        key.withUnsafeBytes { hash.update(bufferPointer: $0) }
        return Array(hash.finalize().prefix(checksumByteCount))
    }
}
