import Foundation
import LocalAuthentication

/// How a keychain item rests on this Mac, and so which confirmation opens it. Stored in each
/// source's record (a GitHub App's is reported as `key_protection`); a record naming any other
/// value fails to decode and is left out of the list. The same value names the policy a confirmation was evaluated with
/// (`VaultAuthorization.factor`).
enum VaultAtRestMode: String, Codable, Sendable, Equatable {
    /// The secret in a keychain item behind `.biometryCurrentSet` (a Mac with Touch ID).
    case biometric
    /// The same item behind `.userPresence`: the macOS account password opens it. Added only on
    /// a Mac without biometry while `PasswordApprovalSetting` is on (`ApprovalProtection`).
    case password

    /// `.deviceOwnerAuthentication` (which accepts the password) only for `password`.
    var policy: LAPolicy {
        switch self {
        case .biometric: .deviceOwnerAuthenticationWithBiometrics
        case .password: .deviceOwnerAuthentication
        }
    }

    /// A fresh context for one confirmation. A biometric one has no fallback button.
    func makeContext() -> LAContext {
        let context = LAContext()
        if self == .biometric { context.localizedFallbackTitle = "" }
        return context
    }
}

/// The owner's "Allow password approval" switch, off by default. UserDefaults, so any process
/// running as the owner can rewrite it: it only decides whether gate425 asks. The keychain ACL of
/// the item still demands the password or biometry.
enum PasswordApprovalSetting {
    static let defaultsKey = "app.gate425.allowPasswordApproval"

    static func load(from defaults: UserDefaults = .standard) -> Bool {
        defaults.bool(forKey: defaultsKey)
    }

    static func save(_ allowed: Bool, to defaults: UserDefaults = .standard) {
        defaults.set(allowed, forKey: defaultsKey)
    }
}
