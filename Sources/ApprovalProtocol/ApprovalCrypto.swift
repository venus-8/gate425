import CryptoKit
import Foundation

/// What the phone decided. The byte is inside the signed data, so an approve signature can
/// never be presented as a deny, nor the reverse.
enum ApprovalDecision: UInt8, Sendable {
    case approve = 0x01
    case deny = 0x02
}

/// Signing payload, binding code and signature check.
enum ApprovalCrypto {
    static let approvalDomain = "passsumo-approval-v1"
    static let bindingDomain = "passsumo-binding-v1"

    /// `M = field(domain) || field(canonical) || field(verdict byte)`. The phone signs this over
    /// the canonical bytes it RECEIVED; the Mac rebuilds it from the canonical bytes it STORED.
    static func signingPayload(canonical: Data, decision: ApprovalDecision) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(approvalDomain)
        writer.field(canonical)
        writer.field(decision.rawValue)
        return writer.bytes
    }

    /// The 6-character code shown on both screens: the first 30 bits of
    /// `SHA-256(field(domain) || canonical)`, Crockford base32, rendered `ABC-DEF`.
    /// A comparison aid for the human, not a security boundary: the signature authorises.
    static func bindingCode(canonical: Data) -> String {
        shortCode(domain: bindingDomain, data: canonical)
    }

    /// `true` only for a valid X9.62 DER ECDSA-P256-SHA256 signature over `M` by `publicKey`
    /// (x963 uncompressed, as stored at pairing). Any parse failure is `false`, never a throw
    /// the caller could mishandle.
    static func isValid(
        signature: Data,
        publicKeyX963: Data,
        canonical: Data,
        decision: ApprovalDecision
    ) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKeyX963),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature)
        else { return false }
        return key.isValidSignature(parsed, for: signingPayload(canonical: canonical, decision: decision))
    }

    private static let crockford = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    private static func shortCode(domain: String, data: Data) -> String {
        var writer = ApprovalCanonical.Writer()
        writer.field(domain)
        var hasher = SHA256()
        hasher.update(data: writer.bytes)
        hasher.update(data: data)
        let digest = [UInt8](hasher.finalize())
        let top = (UInt32(digest[0]) << 24) | (UInt32(digest[1]) << 16) | (UInt32(digest[2]) << 8) | UInt32(digest[3])
        let bits = top >> 2  // the first 30 bits
        let characters = (0..<6).map { index in crockford[Int((bits >> UInt32(25 - 5 * index)) & 0x1F)] }
        return String(characters[0..<3]) + "-" + String(characters[3..<6])
    }
}
