import Foundation

/// Why a key file was refused at import. Shown to the owner in Settings; never on the wire.
enum InvalidKeyReason: Equatable, Sendable {
    /// Not a single PEM block of base64 (bad armour, bad base64, over the size cap).
    case notPEM
    /// An encrypted PEM (`Proc-Type: 4,ENCRYPTED` header or `ENCRYPTED PRIVATE KEY`).
    case encrypted
    /// A PEM label or PKCS#8 algorithm other than RSA (EC, Ed25519, OpenSSH, certificate, …),
    /// or a multi-prime RSA key.
    case unsupportedType
    /// The DER inside the PEM is not a well-formed PKCS#1 / PKCS#8 structure.
    case malformedDER
    /// RSA modulus below `VaultKey.minimumBits`.
    case keyTooSmall(bits: Int)
    /// `SecKeyCreateWithData` refused the PKCS#1 DER, or the key cannot sign RS256.
    case rejectedBySecurity
}

enum VaultError: Error, Equatable, Sendable {
    /// No App with a key in the keychain, or the App asked for is not in the list.
    case notConfigured
    /// This Mac cannot evaluate biometrics; the import is refused (alpha rule, changes it).
    case noBiometry
    case invalidKey(InvalidKeyReason)
    /// App ID not 1–20 ASCII digits, or an alias over 100 characters or with control characters.
    case invalidConfig
    /// The supplied `LAContext` does not satisfy the item's biometric ACL (not evaluated,
    /// evaluated for another policy, invalidated, or the enrolled biometry set changed).
    case authorizationRequired
    case cancelled
    /// `appJWT(for:)` before that App's key is loaded, or after `drop()`.
    case keyNotLoaded
    /// The binary carries no `$(AppIdentifierPrefix)app.gate425` keychain access group (an
    /// unsigned build); the data-protection keychain is unusable without it.
    case missingEntitlement
    case signingFailed
    case keychain(OSStatus)
    /// The unlock is of the other at-rest mode's kind: a Touch ID context for a
    /// phone-sealed key, or a phone-released K for a biometric one. Refused and discarded.
    case unlockMismatch

    /// The code that crosses the agent channel when this error ends a request.
    var wireCode: AgentErrorCode {
        switch self {
        case .notConfigured: .notConfigured
        case .noBiometry: .noBiometry
        case .invalidKey, .invalidConfig: .badRequest
        case .authorizationRequired, .cancelled: .denied
        case .keyNotLoaded, .missingEntitlement, .signingFailed, .keychain, .unlockMismatch: .internalError
        }
    }
}

/// Rename of an imported Infisical identity or Kubernetes cluster.
enum CredentialRenameError: Error, Equatable, Sendable {
    /// The new name equals another record's id or display name (case-insensitive): a selector
    /// that `resolve` would answer with the other record, or `ambiguous`.
    case aliasInUse

    /// Whether `name` is any of `others`' ids or display names, compared like `resolve` does.
    static func collides(_ name: String, with others: [(id: UUID, displayName: String)]) -> Bool {
        let needle = name.lowercased()
        return others.contains {
            $0.id.uuidString.lowercased() == needle || $0.displayName.lowercased() == needle
        }
    }
}
