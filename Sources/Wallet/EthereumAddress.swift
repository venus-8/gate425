import Foundation
#if !GATE425_STORE
import P256K
#endif

/// Ethereum address from secp256k1 public key; EIP-55 checksummed string.
enum EthereumAddress {
#if !GATE425_STORE
    /// Uncompressed pubkey (65 bytes, 0x04 || X || Y) → EIP-55 `0x` + 40 hex.
    static func from(uncompressedPublicKey: Data) throws -> String {
        guard uncompressedPublicKey.count == 65, uncompressedPublicKey[0] == 0x04 else {
            throw WalletProviderError.malformedKey("uncompressed public key must be 65 bytes")
        }
        let hash = Keccak256.hash(uncompressedPublicKey.dropFirst())
        let addressBytes = hash.suffix(20)
        return eip55(Array(addressBytes))
    }

    static func from(privateKey: P256K.Signing.PrivateKey) throws -> String {
        let uncompressed = try P256K.Signing.PrivateKey(
            dataRepresentation: privateKey.dataRepresentation,
            format: .uncompressed
        ).publicKey.dataRepresentation
        return try from(uncompressedPublicKey: uncompressed)
    }

    /// Recovered uncompressed pubkey → address.
    static func from(recoveryPublicKey: P256K.Recovery.PublicKey) throws -> String {
        try from(uncompressedPublicKey: recoveryPublicKey.dataRepresentation)
    }

    static func eip55(_ addressBytes: [UInt8]) -> String {
        let hex = addressBytes.map { String(format: "%02x", $0) }.joined()
        let hash = Keccak256.hash(Array(hex.utf8))
        var out = "0x"
        for (i, ch) in hex.enumerated() {
            let nibble = (hash[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0x0F
            if ch.isLetter, nibble >= 8 {
                out.append(contentsOf: String(ch).uppercased())
            } else {
                out.append(ch)
            }
        }
        return out
    }

#endif

    /// `0x` + 40 hex, any case. Returns lowercase hex without validating checksum.
    static func parse(_ raw: String) -> Data? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("0x") || s.hasPrefix("0X") {
            s = String(s.dropFirst(2))
        }
        guard s.count == 40, s.allSatisfy(\.isHexDigit) else { return nil }
        var data = Data()
        data.reserveCapacity(20)
        var index = s.startIndex
        while index < s.endIndex {
            let next = s.index(index, offsetBy: 2)
            guard let byte = UInt8(s[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }
}
