import CryptoKit
import Foundation
import Security

/// How a GitHub App key rests on this Mac, chosen per App at import.
enum VaultAtRestMode: String, Codable, Sendable, Equatable {
    /// The PKCS#1 DER in a keychain item behind `.biometryCurrentSet` (a Mac with Touch ID).
    case biometric
    /// The DER sealed with a random key K (AES-256-GCM); only the sealed box is in the keychain,
    /// and K exists only as unlock records that the paired iPhone opens after Face ID.
    case phoneSealed = "phone-sealed"
}

/// What the phone authorizer needs to know about the keys before it asks the phone, over every
/// configured App.
enum VaultKeyState: Sendable, Equatable {
    /// Every App's `SecKey` is in memory: an approval without key material is enough.
    case loaded
    /// A phone-sealed App's key is not in memory: only a phone release (K) opens it.
    case phoneSealedLocked
    /// Only biometric Apps' keys are missing from memory: only Touch ID on this Mac opens them.
    case biometricLocked
    case notConfigured
}

/// The sealing of the PKCS#1 DER under K. Pure, so the round trip is tested without a keychain.
///
/// AES-256-GCM (CryptoKit) with a fresh random 12-byte nonce per seal, stored as `combined`
/// (nonce || ciphertext || tag), with a fixed AAD so a box sealed for another purpose under the
/// same key never opens here. K is 32 bytes from `SecRandomCopyBytes`, written straight into a
/// `SecretBytes`; CryptoKit's `SymmetricKey` keeps its own copy, which it releases with the key
/// (not checked here: CryptoKit's zeroing on deinit is from its documentation, not from a test).
enum PhoneSealedKey {
    static let keyByteCount = 32
    static let aad = Data("gate425-vault-phone-sealed-v1".utf8)

    static func generateKey() throws -> SecretBytes {
        let key = SecretBytes(count: keyByteCount)
        let status = key.withUnsafeMutableBytes { raw in
            SecRandomCopyBytes(kSecRandomDefault, keyByteCount, raw.baseAddress!)
        }
        guard status == errSecSuccess else {
            key.wipe()
            throw VaultError.keychain(status)
        }
        return key
    }

    /// Seals `der` under `key`. Reads both through pointers, so no unzeroed `Data` copy of either.
    static func seal(_ der: SecretBytes, key: SecretBytes) throws -> Data {
        guard key.count == keyByteCount else { throw VaultError.keychain(errSecParam) }
        let symmetric = key.withUnsafeBytes { SymmetricKey(data: $0) }
        do {
            let box = try der.withUnsafeBytes { try AES.GCM.seal($0, using: symmetric, authenticating: aad) }
            guard let combined = box.combined else { throw VaultError.keychain(errSecInternalError) }
            return combined
        } catch let error as VaultError {
            throw error
        } catch {
            throw VaultError.keychain(errSecInternalError)
        }
    }

    /// Opens a sealed box with `key`. The plaintext `Data` CryptoKit returns is moved into a
    /// `SecretBytes` and zeroed. A wrong key or a tampered box is `authorizationRequired`.
    static func open(_ sealed: Data, key: SecretBytes) throws -> SecretBytes {
        guard key.count == keyByteCount else { throw VaultError.authorizationRequired }
        let symmetric = key.withUnsafeBytes { SymmetricKey(data: $0) }
        guard let box = try? AES.GCM.SealedBox(combined: sealed),
              var plaintext = try? AES.GCM.open(box, using: symmetric, authenticating: aad)
        else { throw VaultError.authorizationRequired }
        return SecretBytes.consuming(&plaintext)
    }
}

/// A phone-sealed import between its two vault steps: K and the sealed box exist, nothing is
/// stored yet. The caller enrolls K with the phone host (main actor), then hands this back to
/// `Vault.commitPhoneSealedImport`, which stores the box and wipes K, or calls `discard()`.
/// K is zeroed on `discard()`, on commit, and on deinit (`SecretBytes`).
final class PhoneSealedImport: @unchecked Sendable {
    let key: SecretBytes
    let sealed: Data
    /// The record the commit saves: its account, App ID, alias and key metadata.
    let record: GitHubAppRecord
    /// The record this import replaces (same record id), whose item goes once the box is stored.
    let previous: GitHubAppRecord?

    init(key: SecretBytes, sealed: Data, record: GitHubAppRecord, previous: GitHubAppRecord?) {
        self.key = key
        self.sealed = sealed
        self.record = record
        self.previous = previous
    }

    func discard() {
        key.wipe()
    }
}
