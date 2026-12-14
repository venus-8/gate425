#if !GATE425_STORE
import CommonCrypto
import Foundation

/// English BIP-39 mnemonic → 64-byte seed. Empty passphrase only.
enum BIP39 {
    enum Error: Swift.Error, Equatable, Sendable {
        case wordCount
        case unknownWord(String)
        case checksum
        case passphraseNotEmpty
    }

    /// Normalizes whitespace to single spaces, lowercases, validates checksum, returns PBKDF2 seed.
    static func seed(phrase: String, passphrase: String = "") throws -> SecretBytes {
        guard passphrase.isEmpty else { throw Error.passphraseNotEmpty }
        let words = normalize(phrase)
        guard words.count == 12 || words.count == 24 else { throw Error.wordCount }
        let indices = try wordIndices(words)
        try verifyChecksum(indices: indices, wordCount: words.count)
        let sentence = words.joined(separator: " ")
        return try pbkdf2Seed(password: sentence)
    }

    /// Splits on whitespace and lowercases. Rejects empty.
    static func normalize(_ phrase: String) -> [String] {
        phrase
            .lowercased()
            .split(whereSeparator: { $0.isWhitespace })
            .map(String.init)
    }

    static func validateChecksum(phrase: String) throws {
        let words = normalize(phrase)
        guard words.count == 12 || words.count == 24 else { throw Error.wordCount }
        let indices = try wordIndices(words)
        try verifyChecksum(indices: indices, wordCount: words.count)
    }

    private static func wordIndices(_ words: [String]) throws -> [Int] {
        var map: [String: Int] = [:]
        map.reserveCapacity(BIP39English.words.count)
        for (index, word) in BIP39English.words.enumerated() {
            map[word] = index
        }
        return try words.map { word in
            guard let index = map[word] else { throw Error.unknownWord(word) }
            return index
        }
    }

    private static func verifyChecksum(indices: [Int], wordCount: Int) throws {
        let entBits = wordCount == 12 ? 128 : 256
        let csBits = entBits / 32
        var bits = [Bool]()
        bits.reserveCapacity(wordCount * 11)
        for index in indices {
            for shift in (0..<11).reversed() {
                bits.append((index & (1 << shift)) != 0)
            }
        }
        let entropyBits = Array(bits.prefix(entBits))
        let checksumBits = Array(bits.suffix(csBits))
        var entropy = [UInt8](repeating: 0, count: entBits / 8)
        for (i, bit) in entropyBits.enumerated() where bit {
            entropy[i / 8] |= 1 << (7 - (i % 8))
        }
        let hash = SHA256DigestBytes.hash(entropy)
        for i in 0..<csBits {
            let expected = (hash[0] & (1 << (7 - i))) != 0
            if checksumBits[i] != expected {
                throw Error.checksum
            }
        }
    }

    /// PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" (no passphrase).
    private static func pbkdf2Seed(password: String) throws -> SecretBytes {
        let passwordData = Array(password.utf8)
        let salt = Array("mnemonic".utf8)
        var derived = [UInt8](repeating: 0, count: 64)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            passwordData,
            passwordData.count,
            salt,
            salt.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
            2048,
            &derived,
            derived.count
        )
        guard status == kCCSuccess else {
            throw Error.checksum
        }
        var data = Data(derived)
        derived.resetBytes(in: derived.startIndex..<derived.endIndex)
        return SecretBytes.consuming(&data)
    }
}

/// SHA-256 via CommonCrypto for BIP-39 checksum (CryptoKit also fine; keep one import path).
private enum SHA256DigestBytes {
    static func hash(_ bytes: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        bytes.withUnsafeBufferPointer { ptr in
            _ = CC_SHA256(ptr.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return digest
    }
}
#endif
