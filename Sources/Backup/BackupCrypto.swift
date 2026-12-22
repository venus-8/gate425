import CryptoKit
import Foundation
import Security

/// The file: `"gate425-backup" ‖ version (1 byte) ‖ salt (32 bytes) ‖ AES-256-GCM (nonce ‖
/// ciphertext ‖ tag)`. The cipher key is HKDF-SHA256(recovery key, salt, "gate425 backup v1").
/// The whole header is the additional authenticated data.
enum BackupCrypto {
    static let magic = Array("gate425-backup".utf8)
    static let formatVersion: UInt8 = 1
    static let saltByteCount = 32
    static let headerByteCount = magic.count + 1 + saltByteCount
    /// A source list is tens of kilobytes; anything this large is not a backup.
    static let maximumFileBytes = 64 * 1024 * 1024
    private static let info = Data("gate425 backup v1".utf8)

    static func seal(_ plaintext: SecretBytes, with recoveryKey: RecoveryKey) throws -> Data {
        var salt = [UInt8](repeating: 0, count: saltByteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt)
        guard status == errSecSuccess else { throw VaultError.keychain(status) }
        let header = Data(magic + [formatVersion] + salt)
        let key = derivedKey(from: recoveryKey, salt: Data(salt))
        let box = try plaintext.withUnsafeBytes { raw in
            try AES.GCM.seal(raw, using: key, authenticating: header)
        }
        // `combined` is nil only for a non-default nonce size.
        guard let sealed = box.combined else { throw BackupError.damagedContents }
        return header + sealed
    }

    /// Fails without a partial result: `notABackup`, `unsupportedVersion`, or `wrongKeyOrDamaged`.
    static func open(_ file: Data, with recoveryKey: RecoveryKey) throws -> SecretBytes {
        let file = Data(file)
        try checkHeader(file)
        let header = file.prefix(headerByteCount)
        let salt = Data(header.suffix(saltByteCount))
        var plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: file.dropFirst(headerByteCount))
            plaintext = try AES.GCM.open(box, using: derivedKey(from: recoveryKey, salt: salt), authenticating: header)
        } catch {
            throw BackupError.wrongKeyOrDamaged
        }
        return SecretBytes.consuming(&plaintext)
    }

    /// The checks that need no key, so a wrong file is refused before the key is typed.
    static func checkHeader(_ file: Data) throws {
        let file = Data(file)
        guard file.count <= maximumFileBytes,
              file.count > headerByteCount,
              file.prefix(magic.count).elementsEqual(magic)
        else { throw BackupError.notABackup }
        let version = file[magic.count]
        guard version == formatVersion else { throw BackupError.unsupportedVersion(Int(version)) }
    }

    private static func derivedKey(from recoveryKey: RecoveryKey, salt: Data) -> SymmetricKey {
        let material = recoveryKey.bytes.withUnsafeBytes { SymmetricKey(data: $0) }
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: material, salt: salt, info: info, outputByteCount: 32)
    }
}
