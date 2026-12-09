import CryptoKit
import Foundation

/// What the Mac keeps for one (database, phone) unlock enrollment. Useless on its own: the KEK
/// that opens `sealedSecret` exists only as `HKDF(ECDH(phone SE key, E.pub))`, and the phone's
/// key needs that phone's Face ID. Stored in the Mac keychain, this device only.
struct PhoneUnlockEnrollment: Codable, Equatable, Sendable {
    let databaseID: String
    let approverID: UUID
    /// The phone's key-agreement public key the KEK was derived for (x963). Kept to notice a
    /// re-paired phone whose key no longer matches.
    let phoneAgreementPublicKey: Data
    /// `E.pub` (x963); `E.priv` was discarded at enrollment.
    let enrollmentPublicKey: Data
    let salt: Data
    /// AES-GCM `combined`: nonce (12) || ciphertext || tag (16).
    let sealedSecret: Data
    let createdAt: Date
}

/// The key-release construction of "unlock a locked database with the iPhone"
/// Platform-neutral CryptoKit, no I/O;
/// randomness is injectable only so the golden vectors can pin it.
///
/// - Enrollment (Mac, phone offline): ephemeral `E`; `Z = ECDH(E, P_phone)`;
///   `KEK = HKDF-SHA256(Z, salt, kekInfo)`; `sealed = AES-GCM(KEK, secret, aad: secretAAD)`.
///   `E.priv`, `Z` and `KEK` die with this call.
/// - Unlock (phone, Face ID): `Z = ECDH(P_phone, E.pub)`, the same `KEK`, then ECIES to the Mac's
///   fresh per-request key `R`: ephemeral `T`; `K = HKDF-SHA256(ECDH(T, R), SHA256(canonical),
///   responseInfo)`; `AES-GCM(K, KEK, aad: responseAAD)`. The KEK never crosses the (plain) LAN
///   in clear, and a response is bound to exactly one request.
/// - The phone also signs `field(unlockDomain) || field(canonical) || field(0x01) ||
///   field(response)` with its signing key, so a response cannot be swapped on the wire. The
///   Mac deletes an enrollment on a failed open only after that signature verified.
enum PhoneUnlockCrypto {
    static let kekDomain = "passsumo-unlock-kek-v1"
    static let secretDomain = "passsumo-unlock-secret-v1"
    static let responseDomain = "passsumo-unlock-response-v1"
    static let unlockSigningDomain = "passsumo-unlock-approval-v1"
    static let keyLength = 32
    /// AES-GCM combined of a 32-byte KEK: 12 + 32 + 16.
    static let sealedKEKLength = 60

    enum Failure: Error, Equatable {
        case badPublicKey
        case malformedResponse
        /// AES-GCM refused: wrong key, or tampered bytes. Indistinguishable by design.
        case openFailed
    }

    // MARK: - Byte layouts

    /// `field(kekDomain) || field(databaseID UTF-8) || field(approverID, 16 raw bytes)
    ///  || field(E.pub) || field(P_phone)`. Both public keys are in the info so a KEK is bound to
    /// the exact key pair it came from, not only to the shared secret.
    static func kekInfo(databaseID: String, approverID: UUID, enrollmentPublicKey: Data, phoneAgreementPublicKey: Data) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(kekDomain)
        writer.field(databaseID)
        writer.field(ApprovalRequest.uuidBytes(approverID))
        writer.field(enrollmentPublicKey)
        writer.field(phoneAgreementPublicKey)
        return writer.bytes
    }

    /// `field(secretDomain) || field(databaseID) || field(approverID)`: a sealed secret moved to
    /// another database's or phone's record does not open.
    static func secretAAD(databaseID: String, approverID: UUID) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(secretDomain)
        writer.field(databaseID)
        writer.field(ApprovalRequest.uuidBytes(approverID))
        return writer.bytes
    }

    /// `field(responseDomain) || field(T.pub) || field(R.pub)`.
    static func responseInfo(transportPublicKey: Data, responsePublicKey: Data) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(responseDomain)
        writer.field(transportPublicKey)
        writer.field(responsePublicKey)
        return writer.bytes
    }

    /// `field(responseDomain) || field(SHA-256(canonical))`.
    static func responseAAD(canonical: Data) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(responseDomain)
        writer.field(Data(SHA256.hash(data: canonical)))
        return writer.bytes
    }

    /// What the phone signs to approve an unlock, response included.
    static func unlockSigningPayload(canonical: Data, response: Data) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(unlockSigningDomain)
        writer.field(canonical)
        writer.field(ApprovalDecision.approve.rawValue)
        writer.field(response)
        return writer.bytes
    }

    static func isValidUnlockSignature(signature: Data, publicKeyX963: Data, canonical: Data, response: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKeyX963),
              let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature)
        else { return false }
        return key.isValidSignature(parsed, for: unlockSigningPayload(canonical: canonical, response: response))
    }

    // MARK: - KEK

    static func kek(
        sharedSecret: SharedSecret, salt: Data, databaseID: String, approverID: UUID,
        enrollmentPublicKey: Data, phoneAgreementPublicKey: Data
    ) -> SymmetricKey {
        sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: kekInfo(
                databaseID: databaseID, approverID: approverID,
                enrollmentPublicKey: enrollmentPublicKey, phoneAgreementPublicKey: phoneAgreementPublicKey
            ),
            outputByteCount: keyLength
        )
    }

    // MARK: - Mac: enrollment

    /// `secret` is generic so the Mac can seal straight from a `SecureBytes` buffer
    /// (`UnsafeRawBufferPointer`) without an unscrubbed `Data` copy of the master password.
    static func enroll<Secret: DataProtocol>(
        secret: Secret,
        databaseID: String,
        approverID: UUID,
        phoneAgreementPublicKey: Data,
        now: Date = Date(),
        ephemeral: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey(),
        salt: Data? = nil,
        nonce: AES.GCM.Nonce = AES.GCM.Nonce()
    ) throws -> PhoneUnlockEnrollment {
        guard let phoneKey = try? P256.KeyAgreement.PublicKey(x963Representation: phoneAgreementPublicKey) else {
            throw Failure.badPublicKey
        }
        let salt = salt ?? ApprovalRequest.randomNonce()
        let enrollmentPublicKey = ephemeral.publicKey.x963Representation
        let kek = kek(
            sharedSecret: try ephemeral.sharedSecretFromKeyAgreement(with: phoneKey),
            salt: salt, databaseID: databaseID, approverID: approverID,
            enrollmentPublicKey: enrollmentPublicKey, phoneAgreementPublicKey: phoneAgreementPublicKey
        )
        let sealed = try AES.GCM.seal(
            secret, using: kek, nonce: nonce,
            authenticating: secretAAD(databaseID: databaseID, approverID: approverID)
        )
        guard let combined = sealed.combined else { throw Failure.openFailed }
        return PhoneUnlockEnrollment(
            databaseID: databaseID,
            approverID: approverID,
            phoneAgreementPublicKey: phoneAgreementPublicKey,
            enrollmentPublicKey: enrollmentPublicKey,
            salt: salt,
            sealedSecret: combined,
            createdAt: now
        )
    }

    /// Opens the enrollment's sealed secret with a KEK the phone released. The returned `Data` is
    /// the master password: the caller moves it into `SecureBytes` and wipes it.
    /// `AES.GCM.open` has no variant that writes into a caller-owned buffer.
    static func openSecret(_ enrollment: PhoneUnlockEnrollment, kek: SymmetricKey) throws(Failure) -> Data {
        guard let box = try? AES.GCM.SealedBox(combined: enrollment.sealedSecret),
              let secret = try? AES.GCM.open(
                  box, using: kek,
                  authenticating: secretAAD(databaseID: enrollment.databaseID, approverID: enrollment.approverID)
              )
        else { throw .openFailed }
        return secret
    }

    // MARK: - Phone: response

    /// The phone's whole unlock computation after Face ID: `sharedSecret` is
    /// `ECDH(P_phone, request.enrollmentPublicKey)` from the Secure Enclave.
    static func response(
        to request: UnlockRequest,
        canonical: Data,
        sharedSecret: SharedSecret,
        phoneAgreementPublicKey: Data,
        transport: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey(),
        nonce: AES.GCM.Nonce = AES.GCM.Nonce()
    ) throws -> Data {
        let kek = kek(
            sharedSecret: sharedSecret, salt: request.salt, databaseID: request.databaseID,
            approverID: request.approverID, enrollmentPublicKey: request.enrollmentPublicKey,
            phoneAgreementPublicKey: phoneAgreementPublicKey
        )
        guard let macKey = try? P256.KeyAgreement.PublicKey(x963Representation: request.responsePublicKey) else {
            throw Failure.badPublicKey
        }
        let transportPublicKey = transport.publicKey.x963Representation
        let wrapKey = try transport.sharedSecretFromKeyAgreement(with: macKey).hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(SHA256.hash(data: canonical)),
            sharedInfo: responseInfo(transportPublicKey: transportPublicKey, responsePublicKey: request.responsePublicKey),
            outputByteCount: keyLength
        )
        let sealed = try kek.withUnsafeBytes { kekBytes in
            try AES.GCM.seal(kekBytes, using: wrapKey, nonce: nonce, authenticating: responseAAD(canonical: canonical))
        }
        guard let combined = sealed.combined else { throw Failure.malformedResponse }
        var writer = ApprovalCanonical.Writer()
        writer.field(transportPublicKey)
        writer.field(combined)
        return writer.bytes
    }

    // MARK: - Mac: open the response

    /// `response` = `field(T.pub) || field(AES-GCM combined)`; returns the KEK.
    static func openResponse(
        _ response: Data, canonical: Data, responseKey: P256.KeyAgreement.PrivateKey
    ) throws(Failure) -> SymmetricKey {
        var reader = ApprovalCanonical.Reader(response)
        guard let transportPublicKey = try? reader.field(exactly: UnlockRequest.publicKeyLength),
              let combined = try? reader.field(exactly: sealedKEKLength),
              (try? reader.finish()) != nil
        else { throw .malformedResponse }
        guard let transportKey = try? P256.KeyAgreement.PublicKey(x963Representation: transportPublicKey),
              let shared = try? responseKey.sharedSecretFromKeyAgreement(with: transportKey)
        else { throw .badPublicKey }
        let wrapKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(SHA256.hash(data: canonical)),
            sharedInfo: responseInfo(
                transportPublicKey: transportPublicKey, responsePublicKey: responseKey.publicKey.x963Representation
            ),
            outputByteCount: keyLength
        )
        guard let box = try? AES.GCM.SealedBox(combined: combined),
              let kek = try? AES.GCM.open(box, using: wrapKey, authenticating: responseAAD(canonical: canonical)),
              kek.count == keyLength
        else { throw .openFailed }
        return SymmetricKey(data: kek)
    }
}
