import Foundation

/// How a GitHub App key rests on this Mac. Stored in the App record and reported as
/// `key_protection`; a record naming any other value fails to decode and is left out of the list.
enum VaultAtRestMode: String, Codable, Sendable, Equatable {
    /// The PKCS#1 DER in a keychain item behind `.biometryCurrentSet` (a Mac with Touch ID).
    case biometric
}
