import CryptoKit
import Foundation
import LocalAuthentication

/// Signs an approval. Tests use ``SoftwareApprovalSigner``; the shipping phone uses a Secure
/// Enclave key.
protocol ApprovalSigning: Sendable {
    /// x963 uncompressed P-256 public key, sent to the Mac once, at pairing.
    var publicKeyX963: Data { get }
    /// Signs `payload` (X9.62 DER). Throws on a cancelled or failed biometric check.
    func sign(payload: Data, context: LAContext) throws -> Data
}

extension ApprovalSigning {
    /// Signs `field(domain) || field(canonical) || field(decision)` (an agent grant).
    func sign(canonical: Data, decision: ApprovalDecision, context: LAContext) throws -> Data {
        try sign(payload: ApprovalCrypto.signingPayload(canonical: canonical, decision: decision), context: context)
    }

    /// Signs an unlock approval, the encrypted KEK response included.
    func signUnlock(canonical: Data, response: Data, context: LAContext) throws -> Data {
        try sign(payload: PhoneUnlockCrypto.unlockSigningPayload(canonical: canonical, response: response), context: context)
    }
}

/// A software P-256 key with the same contract, for unit tests. Never used as a production
/// approver key on a device that has a Secure Enclave.
struct SoftwareApprovalSigner: ApprovalSigning {
    let privateKey: P256.Signing.PrivateKey

    init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.privateKey = privateKey
    }

    var publicKeyX963: Data { privateKey.publicKey.x963Representation }

    func sign(payload: Data, context: LAContext) throws -> Data {
        try privateKey.signature(for: payload).derRepresentation
    }
}

// MARK: - Unlock key agreement

/// The phone's second key, for unlocking a locked database.
protocol UnlockKeyAgreeing: Sendable {
    /// x963 uncompressed P-256 public key, sent to the Mac at pairing next to the signing key.
    var publicKeyX963: Data { get }
    /// `ECDH(this key, peer)`.
    func sharedSecret(withX963 peer: Data, context: LAContext) throws -> SharedSecret
}

/// Software stand-in for tests. Never used on a device with a Secure Enclave.
struct SoftwareUnlockKey: UnlockKeyAgreeing {
    let privateKey: P256.KeyAgreement.PrivateKey

    init(privateKey: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey()) {
        self.privateKey = privateKey
    }

    var publicKeyX963: Data { privateKey.publicKey.x963Representation }

    func sharedSecret(withX963 peer: Data, context: LAContext) throws -> SharedSecret {
        try privateKey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer))
    }
}
