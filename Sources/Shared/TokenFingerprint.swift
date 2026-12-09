import CryptoKit
import Foundation

/// The first 12 hex digits of the token's SHA-256: enough to match a leaked token to its record,
/// useless for using it.
enum TokenFingerprint {
    static func of(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined()
    }
}
