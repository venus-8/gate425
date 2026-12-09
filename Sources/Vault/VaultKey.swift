import CryptoKit
import Foundation
import Security

/// The GitHub App private key as an in-memory `SecKey`, for RS256 signing only.
///
/// The `SecKey` is private and nothing here returns it, its bytes or its external
/// representation: the only operation is `sign`, plus the public key's size and fingerprint
/// (shown so the owner sees which key was imported). Not `Sendable`; the `Vault` actor owns
/// live instance. `drop()` releases the `SecKey`; what Security does with its internal key
/// structure on release (zeroing included) is outside this module's control.
final class VaultKey {
    static let minimumBits = 2048

    private var key: SecKey?
    /// RSA modulus size, read from Security at load.
    let bits: Int

    /// `SecKeyCreateWithData` on PKCS#1 DER (RSA, private). The DER is handed over as a
    /// `CFMutableData` copy that is zeroed right after the call; the caller wipes `der`. Signing
    /// still works after that zeroing (tested), so the `SecKey` does not read the buffer later.
    init(pkcs1DER der: SecretBytes) throws {
        let data = der.makeCFData()
        defer { SecretBytes.wipe(data) }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        var error: Unmanaged<CFError>?
        guard let created = SecKeyCreateWithData(data, attributes as CFDictionary, &error) else {
            error?.release()
            throw VaultError.invalidKey(.rejectedBySecurity)
        }
        let createdAttributes = SecKeyCopyAttributes(created) as? [String: Any]
        let bits = (createdAttributes?[kSecAttrKeySizeInBits as String] as? Int) ?? 0
        guard bits >= Self.minimumBits else { throw VaultError.invalidKey(.keyTooSmall(bits: bits)) }
        guard SecKeyIsAlgorithmSupported(created, .sign, .rsaSignatureMessagePKCS1v15SHA256) else {
            throw VaultError.invalidKey(.rejectedBySecurity)
        }
        key = created
        self.bits = bits
    }

    var isLoaded: Bool { key != nil }

    /// GitHub's fingerprint of this key pair: base64 (with padding) of SHA-256 over the public
    /// key's DER SubjectPublicKeyInfo. GitHub's "Verifying private keys" gives the command
    /// `openssl rsa -in KEY.pem -pubout -outform DER | openssl sha256 -binary | openssl base64`,
    /// whose `-pubout` DER is that SubjectPublicKeyInfo. Public data: it reveals nothing of the key.
    func publicKeyFingerprintSHA256() throws -> String {
        guard let key else { throw VaultError.keyNotLoaded }
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw VaultError.invalidKey(.rejectedBySecurity) }
        var error: Unmanaged<CFError>?
        guard let pkcs1 = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            error?.release()
            throw VaultError.invalidKey(.rejectedBySecurity)
        }
        return Self.fingerprintSHA256(pkcs1PublicKey: pkcs1)
    }

    /// The fingerprint of an RSA public key given as PKCS#1 `RSAPublicKey` DER.
    static func fingerprintSHA256(pkcs1PublicKey: Data) -> String {
        Data(SHA256.hash(data: rsaSubjectPublicKeyInfo(pkcs1PublicKey: pkcs1PublicKey))).base64EncodedString()
    }

    /// `SEQUENCE { AlgorithmIdentifier { rsaEncryption, NULL }, BIT STRING { 0x00 ‖ RSAPublicKey } }`
    /// (RFC 5280 §4.1, RFC 8017 A.1): what `openssl rsa -pubout -outform DER` writes. Security
    /// exports an RSA public key as the bare PKCS#1 `RSAPublicKey`.
    static func rsaSubjectPublicKeyInfo(pkcs1PublicKey: Data) -> Data {
        let rsaAlgorithmIdentifier: [UInt8] = [
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ]
        let bitString = derTLV(0x03, [0x00] + [UInt8](pkcs1PublicKey))
        return Data(derTLV(0x30, rsaAlgorithmIdentifier + bitString))
    }

    /// DER tag, definite length (short or long form), contents.
    static func derTLV(_ tag: UInt8, _ contents: [UInt8]) -> [UInt8] {
        var length: [UInt8]
        if contents.count < 0x80 {
            length = [UInt8(contents.count)]
        } else {
            var bytes: [UInt8] = []
            var value = contents.count
            while value > 0 {
                bytes.insert(UInt8(value & 0xFF), at: 0)
                value >>= 8
            }
            length = [0x80 | UInt8(bytes.count)] + bytes
        }
        return [tag] + length + contents
    }

    /// RSASSA-PKCS1-v1_5 with SHA-256 over `message` (RS256).
    func sign(_ message: Data) throws -> Data {
        guard let key else { throw VaultError.keyNotLoaded }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key,
            .rsaSignatureMessagePKCS1v15SHA256,
            message as CFData,
            &error
        ) else {
            error?.release()
            throw VaultError.signingFailed
        }
        return signature as Data
    }

    func drop() {
        key = nil
    }
}
