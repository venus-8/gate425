import CryptoKit
import Foundation

// What the numeric-comparison pairing (`ApprovalPairingSAS.swift`) shares with
// rest of the pairing code: the key and agreement primitives, the window's deadline and budget,
// and the two sealed payloads. The PIN pairing (the typed 6 digits, `K_pin`,
// `MacPairingExchange` / `PhonePairingExchange` state machines and their proofs) is removed; the
// wire kind names `pairHello`, `pairOffer`, `pairConfirm`, `pairGrant` and `pairFailure` stay in
// `ApprovalWire.swift`, because a device on the old pairing is still answered in `pairFailure`
// (`SASPairingListener.refusal(for:olderPeerText:)`).
//

/// Why a key could not be used.
enum ApprovalPairingError: Error, Sendable, Equatable {
    /// A public key of the wrong size or a point CryptoKit refuses.
    case malformedPublicKey(byteCount: Int)
    /// X25519 refused the peer's key (a low-order point: the shared secret would be all zeros).
    case keyAgreementFailed
}

/// Why a window would not start another attempt.
enum ApprovalPairingWindowError: Error, Sendable, Equatable {
    /// Three attempts were spent, or one succeeded: the window is dead.
    case closed
    /// The 120 seconds are up. Distinct so the UI can say "the window expired".
    case expired
}

/// The pairing window: its deadline and its budget of three attempts.
///
/// The counter belongs to the window, not to a connection: one exchange is one attempt and cannot
/// be advanced past a terminal state, so if the budget lived there, parallel connections would
/// each get three tries. The caller serialises attempts (a second connection is refused while one
/// is in flight). `SASPairingListener` calls `chargeAttempt(at:)` itself as its keys go out and
/// the attempt is never refunded; nothing else spends a try.
struct ApprovalPairingWindow: Sendable, Equatable {
    /// The owner's call: three tries per window.
    static let attemptLimit = 3
    /// How long a window stays open regardless of the tries left.
    static let duration: TimeInterval = 120

    let openedAt: Date
    private(set) var remainingAttempts: Int
    /// Set by exhaustion, expiry or a grant. Never cleared: a window is opened, spent, replaced.
    private(set) var isClosed = false

    init(openedAt: Date, attemptLimit: Int = ApprovalPairingWindow.attemptLimit) {
        self.openedAt = openedAt
        self.remainingAttempts = attemptLimit
    }

    static func open(at now: Date) -> ApprovalPairingWindow {
        ApprovalPairingWindow(openedAt: now)
    }

    var deadline: Date { openedAt.addingTimeInterval(Self.duration) }

    func isExpired(at now: Date) -> Bool { now >= deadline }

    func isOpen(at now: Date) -> Bool { !isClosed && remainingAttempts > 0 && !isExpired(at: now) }

    /// One try, spent as the Mac's keys go out and never refunded, because from then on the peer
    /// can compute the Mac's code whatever it does next; were a dropped connection free, a relay
    /// could redraw that code until it matched. Spending the last try closes the window to new
    /// attempts; the attempt it admitted runs to its end and may still be granted.
    mutating func chargeAttempt(at now: Date) throws(ApprovalPairingWindowError) {
        if isExpired(at: now) {
            isClosed = true
            throw .expired
        }
        guard isOpen(at: now) else { throw .closed }
        remainingAttempts -= 1
        if remainingAttempts == 0 { isClosed = true }
    }

    /// A device was paired: a window grants once.
    mutating func recordSuccess() {
        isClosed = true
        remainingAttempts = 0
    }
}

/// The primitives, in one place so the two roles cannot drift apart. Every constant is a domain
/// separator; changing one is a protocol change.
enum ApprovalPairingCrypto {
    static let publicKeyByteCount = 32
    static let trustKeyByteCount = 32

    /// The X25519 shared secret, or `keyAgreementFailed` for a low-order peer key. The caller
    /// must not rely on CryptoKit refusing one; that is not documented, so the all-zero result RFC 7748 section 6.1
    /// tells implementations to reject is also checked here explicitly.
    static func sharedSecret(
        privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublicKey: Curve25519.KeyAgreement.PublicKey
    ) throws -> SharedSecret {
        let shared: SharedSecret
        do {
            shared = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)
        } catch {
            throw ApprovalPairingError.keyAgreementFailed
        }
        guard shared.withUnsafeBytes({ bytes in bytes.contains { $0 != 0 } }) else {
            throw ApprovalPairingError.keyAgreementFailed
        }
        return shared
    }

    static func publicKey(fromRaw raw: Data) throws -> Curve25519.KeyAgreement.PublicKey {
        guard raw.count == publicKeyByteCount,
              let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
        else { throw ApprovalPairingError.malformedPublicKey(byteCount: raw.count) }
        return key
    }

    static func randomTrustKey() -> Data {
        var generator = SystemRandomNumberGenerator()
        return randomBytes(trustKeyByteCount, using: &generator)
    }

    static func randomBytes(_ count: Int, using generator: inout some RandomNumberGenerator) -> Data {
        Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
}

/// What the phone tells the Mac about itself, sealed in `confirm` under the identity key.
///
/// Sealed rather than in clear: the confirm's proof covers the transcript, not the body, and the
/// Mac stores these keys as the phone's. A plaintext key could be swapped by a relay.
struct PairingPhoneIdentity: Codable, Equatable, Sendable {
    var approverID: UUID
    var deviceName: String
    /// The Secure Enclave signing key (x963): verdict signatures stay an end-to-end check.
    var signingPublicKeyX963: Data
    /// The unlock key-agreement key (x963).
    var agreementPublicKeyX963: Data
    /// Wi-Fi sync: a ``PairingPeerKind`` raw value. Absent (every phone, every Release
    /// peer) means `approver`. A Mac client sends `mac-client` and empty key fields.
    var peerKind: String?
}

/// What the Mac seals in `grant`: the long-term trust key and who granted it. The phone files the key under `macID`, which survives a rename.
struct PairingGrantPayload: Codable, Equatable, Sendable {
    var trustKey: Data
    var macID: String
    var macName: String
    /// Wi-Fi sync: the kind the Mac admitted, echoed so a Mac client can refuse a
    /// grant that does not say `mac-client` (a Release Mac, or a phone window).
    var peerKind: String?
}
