import Foundation

/// The seam between the phone layer's `SecureBytes` (zeroed when the last
/// reference goes) and the vault's `SecretBytes` (zeroed on `wipe()` or deinit). Both types stay:
/// `SecureBytes` is what the ported coordinator returns and takes, `SecretBytes` is what the vault
/// zeroes at known points. Each conversion copies pointer to pointer into the other zeroing buffer,
/// with no `Data` in between, so the only copies are the two owned buffers; the caller drops (or
/// wipes) the source as soon as the copy exists.
extension SecretBytes {
    convenience init(copying secure: SecureBytes) {
        self.init(count: secure.count)
        secure.withUnsafeBytes { source in
            withUnsafeMutableBytes { target in
                if let from = source.baseAddress, let to = target.baseAddress, source.count > 0 {
                    to.copyMemory(from: from, byteCount: source.count)
                }
            }
        }
    }
}

extension SecureBytes {
    init(copying secret: SecretBytes) {
        self = secret.withUnsafeBytes { SecureBytes(copying: $0) }
    }
}

/// The one secret gate425 enrolls through the companion app's unlock flow: the 32-byte key K that seals the
/// GitHub App key at rest on a Mac without biometry. A fixed UUID string because the
/// wire `databaseID` is never truncated and the companion app's records are keyed by UUID strings; it names
/// the record on this Mac (`<id>|<approverID>`) and is shown to nobody.
enum PhoneSealedSecret {
    static let id = "67391748-F475-4E99-A04E-CC36F28BB330"
}
