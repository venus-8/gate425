#if !GATE425_STORE
import CommonCrypto
import Foundation
import P256K

/// BIP-32 / BIP-44 derivation for Ethereum: `m/44'/60'/0'/0/{index}`.
enum BIP32 {
    enum Error: Swift.Error, Equatable, Sendable {
        case invalidSeed
        case invalidIndex
        case derivationFailed
    }

    static let hardenedOffset: UInt32 = 0x8000_0000

    /// Master key from 64-byte BIP-39 seed (HMAC-SHA512 key "Bitcoin seed").
    static func masterKey(seed: SecretBytes) throws -> ExtendedKey {
        let digest = try seed.withUnsafeBytes { raw -> [UInt8] in
            guard raw.count == 64 else { throw Error.invalidSeed }
            return hmacSHA512(key: Array("Bitcoin seed".utf8), data: Array(raw))
        }
        let left = Array(digest.prefix(32))
        let right = Array(digest.suffix(32))
        let privateKey = try P256K.Signing.PrivateKey(dataRepresentation: Data(left))
        return ExtendedKey(privateKey: privateKey, chainCode: right)
    }

    /// Derive `m/44'/60'/0'/0/{index}` with `index` in 0...20.
    static func ethereumAccount(seed: SecretBytes, index: Int) throws -> P256K.Signing.PrivateKey {
        guard (0...20).contains(index) else { throw Error.invalidIndex }
        var key = try masterKey(seed: seed)
        key = try key.derive(index: 44 | hardenedOffset)
        key = try key.derive(index: 60 | hardenedOffset)
        key = try key.derive(index: 0 | hardenedOffset)
        key = try key.derive(index: 0)
        key = try key.derive(index: UInt32(index))
        return key.privateKey
    }

    struct ExtendedKey {
        var privateKey: P256K.Signing.PrivateKey
        var chainCode: [UInt8]

        func derive(index: UInt32) throws -> ExtendedKey {
            let data: [UInt8]
            if index >= hardenedOffset {
                var payload = [UInt8](repeating: 0, count: 37)
                payload[0] = 0x00
                let keyBytes = Array(privateKey.dataRepresentation)
                guard keyBytes.count == 32 else { throw Error.derivationFailed }
                for i in 0..<32 { payload[1 + i] = keyBytes[i] }
                payload[33] = UInt8((index >> 24) & 0xFF)
                payload[34] = UInt8((index >> 16) & 0xFF)
                payload[35] = UInt8((index >> 8) & 0xFF)
                payload[36] = UInt8(index & 0xFF)
                data = payload
            } else {
                let compressedKey = try P256K.Signing.PrivateKey(
                    dataRepresentation: privateKey.dataRepresentation,
                    format: .compressed
                )
                let compressed = compressedKey.publicKey.dataRepresentation
                guard compressed.count == 33 else { throw Error.derivationFailed }
                var payload = [UInt8](repeating: 0, count: 37)
                for i in 0..<33 { payload[i] = compressed[i] }
                payload[33] = UInt8((index >> 24) & 0xFF)
                payload[34] = UInt8((index >> 16) & 0xFF)
                payload[35] = UInt8((index >> 8) & 0xFF)
                payload[36] = UInt8(index & 0xFF)
                data = payload
            }
            let digest = hmacSHA512(key: chainCode, data: data)
            let left = Array(digest.prefix(32))
            let right = Array(digest.suffix(32))
            let child = try privateKey.add(left)
            return ExtendedKey(privateKey: child, chainCode: right)
        }
    }

    private static func hmacSHA512(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA512_DIGEST_LENGTH))
        CCHmac(
            CCHmacAlgorithm(kCCHmacAlgSHA512),
            key,
            key.count,
            data,
            data.count,
            &mac
        )
        return mac
    }
}
#endif
