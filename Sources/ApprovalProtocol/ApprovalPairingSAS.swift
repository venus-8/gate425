import CryptoKit
import Foundation

// The numeric-comparison pairing (the owner's variant B of 2026-11-17), which
// replaces the PIN exchange in `ApprovalPairingExchange.swift`: phase 2 moves the callers and
// deletes the PIN.
//
// Roles. The initiator A connects: the phone, or the client Mac of "Pair Mac…". The listener B is
// the Mac whose pairing window is open. Per attempt each side mints a fresh X25519 key pair and 32
// random bytes (its nonce) when the attempt first needs them: A in `start()`, B on A's `hello`.
// Neither role holds them before, so a role copied or kept earlier mints its own.
//
// Order: A -> B `hello` (version 2, commitment to A's key and nonce); B -> A `keys` (B's key and
// nonce, minted and sent only once the commitment arrived); A -> B `reveal` (A's key and nonce,
// which must open the commitment). Both screens now show the same 8 digits in two groups of four,
// derived from both keys and both nonces, and the person taps Match on both. A -> B `confirm`
// (proof A, sealed identity) after A's Match; B -> A `grant` (proof B, sealed grant) once B holds
// a verified confirm AND its own Match, in either order.
//
// Why a relay cannot win: toward A it must send its key and nonce before A reveals `nA`, which
// the commitment hides; toward B its commitment is fixed before B's key and nonce exist. So each
// code is a draw the relay cannot steer: equal codes are a 1-in-10^8 chance per attempt. B charges
// its window one of three tries the moment its keys go out (`advance(_:charging:at:)`), never
// refunded, so a relay that drops every attempt whose code it does not like still pays per draw:
// at most three draws per window, 3 in 10^8.
//
// Why nothing can be ground offline: there is no PIN. Before the person's Match, A sends only a
// version, a hash of two values it reveals later, and those values; B sends only its key and
// nonce. The proofs and sealed boxes are keyed by the X25519 secret, which only the two ends hold.
//
// Deviation from the design sketched: A speaks first, and its
// commitment rides on the opening `pairHello` instead of answering a separate B offer. Same
// security (B's key and nonce still go out only after the commitment arrived); one round trip
// fewer; and both version skews are typed: a v2 Mac receives a PIN-pairing `pairHello` (it carries
// a key and no `pairingVersion`) and answers it with the PIN pairing's own `pairFailure` carrying
// the Mac's text, which an old phone shows; a PIN-pairing Mac answers this keyless `pairHello`
// with its `pairFailure`, which the v2 initiator reads as `olderPeerRefused` and does not answer.

/// The 8 digits both screens show (owner, 2026-11-17). Not a secret: anyone who saw the four
/// public values can compute it. What it proves is that both ends computed it from the same four
/// values.
struct PairingSAS: Sendable, Equatable, Hashable {
    static let digitCount = 8
    static let modulus: UInt64 = 100_000_000

    /// `0 ..< 100_000_000`.
    let value: UInt32

    init?(value: UInt32) {
        guard UInt64(value) < Self.modulus else { return nil }
        self.value = value
    }

    /// Leading zeros kept: `"00421735"`.
    var digits: String { String(format: "%08u", value) }

    /// Two groups of four, as both screens show it: `"0042 1735"`.
    var grouped: String { "\(digits.prefix(4)) \(digits.suffix(4))" }
}

/// Everything that can end a numeric-comparison attempt. Any of them is terminal; the caller sends
/// the role's `refusal(for:)` (when it is not `nil`) and closes the connection. The listener's
/// window was charged when its keys went out (if they did), never here.
enum SASPairingError: Error, Sendable, Equatable {
    /// A message arrived in a phase that does not accept it.
    case unexpectedMessage
    /// A message fed to an initiator that has not started.
    case exchangeNotStarted
    /// `start()` called twice, or anything after the exchange reached a terminal state.
    case exchangeAlreadyFinished
    /// `personAnswered` while no code is on screen.
    case notAwaitingAnswer
    /// A frame of the PIN pairing other than its `pairFailure` arrived: the other device runs an
    /// older version of the companion app. Answered in that pairing's own frame (`refusal(for:)`).
    case peerUsesOlderPairing
    /// The initiator's `pairHello` names a pairing version this build does not speak.
    case unsupportedVersion(Int)
    case malformedPublicKey(byteCount: Int)
    case malformedNonce(byteCount: Int)
    case malformedCommitment(byteCount: Int)
    case malformedTrustKey(byteCount: Int)
    /// The sealed identity opened but its keys, ID, name or kind are not usable here.
    case malformedIdentity
    /// The sealed grant opened but the Mac's identity or the kind echo in it is not usable.
    case malformedGrant
    /// X25519 refused the peer's key (a low-order point: the shared secret would be all zeros).
    case keyAgreementFailed
    /// The reveal does not open the commitment the initiator sent first.
    case commitmentMismatch
    /// A confirmation proof did not verify: the two ends do not hold the same secret and the same
    /// four values. A relay, or a code the people matched without it matching.
    case proofMismatch
    /// The sealed identity did not open under a proof that verified: tampered in flight.
    case identityNotOpened
    /// The sealed grant did not open under a proof that verified: tampered in flight.
    case grantNotOpened
    /// This side could not seal its identity (the initiator) or its grant (the listener): an
    /// encoder or CryptoKit refusal, not the peer's doing.
    case identityNotSealed
    case grantNotSealed
    /// This side's person tapped Doesn't Match.
    case codeMismatch
    /// The listener's window has no try left or its deadline passed: no keys go out.
    case windowClosed(ApprovalPairingWindowError)
    /// The peer ended the attempt with this reason; `nil` is a reason this build does not know.
    /// Nothing is sent back.
    case peerRefused(SASPairingFailureReason?)
    /// The peer ended the attempt with the PIN pairing's `pairFailure`: it runs an older version of the companion app.
    /// A refusal, so nothing is sent back.
    case olderPeerRefused

    /// Why the attempt ended, as the other end is told it; `nil` when the peer ended the attempt
    /// itself or the exchange had already ended. What goes on the wire is the role's
    /// `refusal(for:)`, which answers a device on the PIN pairing in that pairing's own frame.
    var failureReason: SASPairingFailureReason? {
        switch self {
        case .unexpectedMessage, .exchangeNotStarted, .notAwaitingAnswer:
            .outOfOrder
        case .exchangeAlreadyFinished, .peerRefused, .olderPeerRefused:
            nil
        case .peerUsesOlderPairing, .unsupportedVersion:
            .versionMismatch
        case .malformedPublicKey, .malformedNonce, .malformedCommitment, .malformedTrustKey,
             .malformedIdentity, .malformedGrant, .keyAgreementFailed:
            .malformed
        case .commitmentMismatch:
            .badCommitment
        case .proofMismatch, .identityNotOpened, .grantNotOpened:
            .badProof
        case .identityNotSealed, .grantNotSealed:
            .senderFault
        case .codeMismatch:
            .mismatch
        case .windowClosed:
            .windowClosed
        }
    }
}

/// Why an attempt ended, as told to the other end in `pairSasFailure`. Unlike the PIN pairing's
/// reasons these are told apart: nothing secret stands behind any of them, so no reason is an oracle.
enum SASPairingFailureReason: String, Codable, Sendable, CaseIterable {
    /// A person tapped Doesn't Match.
    case mismatch
    /// The reveal did not open the commitment.
    case badCommitment
    /// A confirmation proof did not verify, or a sealed box did not open.
    case badProof
    /// A message out of order.
    case outOfOrder
    /// A field of the wrong size, a refused key, an unusable identity or grant.
    case malformed
    /// The two devices speak different pairing versions: update the older one.
    case versionMismatch
    /// The listener already holds its maximum of peers of this kind (the coordinator's check).
    case atCapacity
    /// The sender could not complete its own side (the Mac's keychain refused, or sealing failed);
    /// the receiver did nothing wrong.
    case senderFault
    /// The listener's pairing window has no try left or expired: a new one must be opened there.
    case windowClosed
}

/// The primitives, in one place so the two roles cannot drift apart on a label or a layout.
/// Every constant is a domain separator; changing one is a protocol change.
enum SASPairingCrypto {
    static let version = 2
    /// Prefix of the transcript `T`.
    static let transcriptLabel = Data("passsumo pairing v2".utf8)
    static let commitLabel = Data("passsumo pairing v2 commit".utf8)
    static let codeLabel = Data("passsumo pairing v2 sas".utf8)
    /// HKDF `info` of the four keys, one per use.
    static let confirmInitiatorInfo = Data("passsumo pairing v2 confirm A".utf8)
    static let confirmListenerInfo = Data("passsumo pairing v2 confirm B".utf8)
    static let identityInfo = Data("passsumo pairing v2 identity".utf8)
    static let grantInfo = Data("passsumo pairing v2 grant".utf8)
    /// Prefix of each proof's message, so neither proof can stand in for the other.
    static let initiatorProofLabel = Data("A".utf8)
    static let listenerProofLabel = Data("B".utf8)

    static let nonceByteCount = 32
    static let commitmentByteCount = SHA256.byteCount
    /// 19 label bytes and four fixed 32-byte fields.
    static let transcriptByteCount = 19 + 4 * 32

    /// The four keys of one attempt, each `HKDF-SHA256(ikm: Z, salt: SHA-256(T), info)`.
    struct Keys: Sendable {
        let confirmInitiator: SymmetricKey
        let confirmListener: SymmetricKey
        let identity: SymmetricKey
        let grant: SymmetricKey
    }

    /// `C = SHA-256("passsumo pairing v2 commit" ‖ A ‖ nA)`.
    static func commitment(publicKey: Data, nonce: Data) -> Data {
        Data(SHA256.hash(data: commitLabel + publicKey + nonce))
    }

    /// `T = "passsumo pairing v2" ‖ A ‖ B ‖ nA ‖ nB`: initiator first in both pairs, whichever end
    /// computes it. Every field is fixed-length (the callers check 32 bytes), so the layout is
    /// unambiguous without length prefixes.
    static func transcript(initiatorKey: Data, listenerKey: Data, initiatorNonce: Data, listenerNonce: Data) -> Data {
        transcriptLabel + initiatorKey + listenerKey + initiatorNonce + listenerNonce
    }

    /// `UInt64(big-endian first 8 bytes of SHA-256("passsumo pairing v2 sas" ‖ T)) mod 10^8`.
    /// Modulo bias: 2^64 mod 10^8 = 9_551_616, so each code below 09551616 has 184_467_440_738
    /// preimages and every other code 184_467_440_737. The likeliest code has probability
    /// 10^-8 × (1 + 4.90 × 10^-12), 1 + 5.42 × 10^-12 times that of the least likely.
    static func code(transcript: Data) -> PairingSAS {
        let prefix = SHA256.hash(data: codeLabel + transcript).prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        return PairingSAS(value: UInt32(prefix % PairingSAS.modulus))!
    }

    static func keys(shared: SharedSecret, transcript: Data) -> Keys {
        let salt = Data(SHA256.hash(data: transcript))
        func key(_ info: Data) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        }
        return Keys(
            confirmInitiator: key(confirmInitiatorInfo), confirmListener: key(confirmListenerInfo),
            identity: key(identityInfo), grant: key(grantInfo)
        )
    }

    /// `HMAC-SHA256(K_confirmA, "A" ‖ T)`.
    static func initiatorProof(keys: Keys, transcript: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: initiatorProofLabel + transcript, using: keys.confirmInitiator))
    }

    /// `HMAC-SHA256(K_confirmB, "B" ‖ T)`.
    static func listenerProof(keys: Keys, transcript: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: listenerProofLabel + transcript, using: keys.confirmListener))
    }

    /// Constant-time checks: `==` on `Data` would leak how much of a forged proof was right.
    static func isValidInitiatorProof(_ proof: Data, keys: Keys, transcript: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: initiatorProofLabel + transcript, using: keys.confirmInitiator)
    }

    static func isValidListenerProof(_ proof: Data, keys: Keys, transcript: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: listenerProofLabel + transcript, using: keys.confirmListener)
    }

    /// `Z = X25519(own key, peer key)`, through the PIN pairing's checks: a key that is not 32
    /// bytes is `malformedPublicKey`, a low-order key (all-zero `Z`) is `keyAgreementFailed`.
    static func sharedSecret(privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublicKey raw: Data) throws -> SharedSecret {
        let peer: Curve25519.KeyAgreement.PublicKey
        do {
            peer = try ApprovalPairingCrypto.publicKey(fromRaw: raw)
        } catch {
            throw SASPairingError.malformedPublicKey(byteCount: raw.count)
        }
        do {
            return try ApprovalPairingCrypto.sharedSecret(privateKey: privateKey, peerPublicKey: peer)
        } catch {
            throw SASPairingError.keyAgreementFailed
        }
    }

    static func randomNonce() -> Data {
        var generator = SystemRandomNumberGenerator()
        return ApprovalPairingCrypto.randomBytes(nonceByteCount, using: &generator)
    }

    static func checkNonce(_ nonce: Data) throws {
        guard nonce.count == nonceByteCount else { throw SASPairingError.malformedNonce(byteCount: nonce.count) }
    }

    /// What one attempt agreed on once both keys and both nonces are known.
    struct Agreement: Sendable {
        let transcript: Data
        let keys: Keys
        let code: PairingSAS
    }

    static func agreement(
        privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublicKey: Data,
        initiatorKey: Data, listenerKey: Data, initiatorNonce: Data, listenerNonce: Data
    ) throws -> Agreement {
        let shared = try Self.sharedSecret(privateKey: privateKey, peerPublicKey: peerPublicKey)
        let t = Self.transcript(
            initiatorKey: initiatorKey, listenerKey: listenerKey, initiatorNonce: initiatorNonce, listenerNonce: listenerNonce
        )
        return Agreement(transcript: t, keys: Self.keys(shared: shared, transcript: t), code: Self.code(transcript: t))
    }
}

/// The numeric-comparison messages. On the wire each is an ``ApprovalEnvelope`` on the plain-TCP
/// pairing listener: `pairHello` (with `pairingVersion`), then `pairSasKeys` ... `pairSasFailure`.
enum SASPairingMessage: Equatable, Sendable {
    /// A -> B: the version and `C`. Nothing else: A's key and nonce come in `reveal`.
    case hello(version: Int, commitment: Data)
    /// B -> A, only after `hello`: B's key and nonce.
    case keys(publicKey: Data, nonce: Data)
    /// A -> B: A's key and nonce, which must open `C`.
    case reveal(publicKey: Data, nonce: Data)
    /// A -> B, after A's person tapped Match: proof A and the sealed ``PairingPhoneIdentity``.
    case confirm(proof: Data, sealedIdentity: Data)
    /// B -> A, after a verified confirm and B's person's Match: proof B and the sealed
    /// ``PairingGrantPayload``.
    case grant(proof: Data, sealedGrant: Data)
    /// Either way: why the attempt ended. Received, `nil` is a reason this build does not know (a
    /// newer peer's); it is still a refusal, and a refusal is never answered.
    case failure(SASPairingFailureReason?)
    /// A frame of the PIN pairing: a `pairHello` without `pairingVersion`, or `pairOffer`,
    /// `pairConfirm`, `pairGrant`, `pairFailure`. Ends the attempt as `olderPeerRefused` (its
    /// `pairFailure`, not answered) or `peerUsesOlderPairing` (the rest, answered in its frame).
    case olderPairing(ApprovalEnvelope.Kind)
}

// MARK: - The initiator (the phone, or the client Mac of "Pair Mac…")

/// One numeric-comparison attempt on the side that connects. Owns no transport, no storage and
/// no UI: `start`, `advance` and `personAnswered` return what to send and what to show.
struct SASPairingInitiator: Sendable {
    enum Step: Sendable, Equatable {
        /// Send the reveal, then show the code and wait for the person (`personAnswered`).
        case sendAndCompare(SASPairingMessage, PairingSAS)
        /// Send this (the confirm, after the person's Match).
        case send(SASPairingMessage)
        /// Nothing to send: the person's Match was already in (a repeated tap).
        case waiting
        /// Terminal: the grant opened. File the trust key under the Mac it names.
        case paired(PairingGrantPayload)
    }

    private enum Phase: Sendable {
        case unstarted
        case awaitingKeys(SASPairingValues.Minted)
        case comparing(SASPairingCrypto.Agreement)
        case awaitingGrant(SASPairingCrypto.Agreement)
        case finished
    }

    let identity: PairingPhoneIdentity
    private var values: SASPairingValues = .fresh
    private var phase: Phase = .unstarted

    /// Raw `A` of this attempt, minted by `start()`; `nil` before.
    private(set) var publicKey: Data?

    /// The code this side shows, from the listener's keys on; `nil` before.
    var code: PairingSAS? {
        switch phase {
        case .comparing(let agreement), .awaitingGrant(let agreement): agreement.code
        default: nil
        }
    }

    /// Holds no key and no nonce: `start()` mints them.
    init(identity: PairingPhoneIdentity) {
        self.identity = identity
    }

    /// The first message (`pairHello`, version 2, `C`). Callable once; mints this attempt's key
    /// pair and nonce.
    mutating func start() throws -> SASPairingMessage {
        guard case .unstarted = phase else { throw SASPairingError.exchangeAlreadyFinished }
        let minted = values.mint()
        publicKey = minted.publicKey
        phase = .awaitingKeys(minted)
        return .hello(
            version: SASPairingCrypto.version, commitment: SASPairingCrypto.commitment(publicKey: minted.publicKey, nonce: minted.nonce)
        )
    }

    /// Terminal on any error: the caller sends `refusal(for:)` (when not `nil`) and closes.
    mutating func advance(_ message: SASPairingMessage) throws -> Step {
        switch phase {
        case .unstarted: throw SASPairingError.exchangeNotStarted
        case .finished: throw SASPairingError.exchangeAlreadyFinished
        default: break
        }
        if let ended = message.endsTheAttempt { throw spend(ended) }

        switch phase {
        case .unstarted, .finished:
            throw SASPairingError.exchangeAlreadyFinished

        case .awaitingKeys(let minted):
            guard case .keys(let listenerKey, let listenerNonce) = message else { throw spend(.unexpectedMessage) }
            let agreement = try spendOnFailure { () -> SASPairingCrypto.Agreement in
                try SASPairingCrypto.checkNonce(listenerNonce)
                return try SASPairingCrypto.agreement(
                    privateKey: minted.privateKey, peerPublicKey: listenerKey,
                    initiatorKey: minted.publicKey, listenerKey: listenerKey, initiatorNonce: minted.nonce, listenerNonce: listenerNonce
                )
            }
            phase = .comparing(agreement)
            // The reveal is public values only; the code is shown as the reveal goes out.
            return .sendAndCompare(.reveal(publicKey: minted.publicKey, nonce: minted.nonce), agreement.code)

        case .comparing:
            // Nothing but a failure may arrive while the person compares.
            throw spend(.unexpectedMessage)

        case .awaitingGrant(let agreement):
            guard case .grant(let proof, let sealedGrant) = message else { throw spend(.unexpectedMessage) }
            // Before the box is opened: a peer that cannot produce proof B does not hold Z and T.
            guard SASPairingCrypto.isValidListenerProof(proof, keys: agreement.keys, transcript: agreement.transcript) else {
                throw spend(.proofMismatch)
            }
            let plaintext: Data
            do {
                plaintext = try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: sealedGrant), using: agreement.keys.grant)
            } catch {
                throw spend(.grantNotOpened)
            }
            // The box opened under a key only the peer holds: what it carries is the peer's doing,
            // so content that is not a grant is malformed, not tampering.
            guard let payload = try? JSONDecoder().decode(PairingGrantPayload.self, from: plaintext) else {
                throw spend(.malformedGrant)
            }
            guard payload.trustKey.count == ApprovalPairingCrypto.trustKeyByteCount else {
                throw spend(.malformedTrustKey(byteCount: payload.trustKey.count))
            }
            guard !payload.macID.isEmpty, payload.macID.utf8.count <= ApprovalRequest.maximumStringBytes else {
                throw spend(.malformedGrant)
            }
            // Unchanged: the grant must echo the kind this side asked. A Mac
            // client refuses a grant without `mac-client`; a phone accepts no echo or `approver`.
            switch PairingPeerKind.parse(identity.peerKind) {
            case .macClient?:
                guard payload.peerKind == PairingPeerKind.macClient.rawValue else { throw spend(.malformedGrant) }
            default:
                guard payload.peerKind == nil || payload.peerKind == PairingPeerKind.approver.rawValue else {
                    throw spend(.malformedGrant)
                }
            }
            phase = .finished
            return .paired(payload)
        }
    }

    /// The person's answer to the code on screen. Match returns the confirm to send; a repeated
    /// Match is `waiting` and sends nothing. Doesn't Match, before or after a Match, ends the
    /// attempt with `codeMismatch` (tell the peer `mismatch`).
    mutating func personAnswered(matches: Bool) throws -> Step {
        let agreement: SASPairingCrypto.Agreement
        switch phase {
        case .comparing(let comparing):
            agreement = comparing
        case .awaitingGrant:
            guard matches else { throw spend(.codeMismatch) }
            return .waiting
        case .finished:
            throw SASPairingError.exchangeAlreadyFinished
        case .unstarted, .awaitingKeys:
            throw spend(.notAwaitingAnswer)
        }
        guard matches else { throw spend(.codeMismatch) }
        let proof = SASPairingCrypto.initiatorProof(keys: agreement.keys, transcript: agreement.transcript)
        // The name is capped here as the listener caps it on receipt, so the confirm stays far
        // below the frame limit whatever the person named this device.
        var sealedContent = identity
        sealedContent.deviceName = ApprovalCanonical.truncated(
            identity.deviceName.trimmingCharacters(in: .whitespacesAndNewlines), maximumBytes: ApprovalRequest.maximumStringBytes
        )
        let sealed: Data
        do {
            sealed = try ChaChaPoly.seal(try JSONEncoder().encode(sealedContent), using: agreement.keys.identity).combined
        } catch {
            throw spend(.identityNotSealed)
        }
        phase = .awaitingGrant(agreement)
        return .send(.confirm(proof: proof, sealedIdentity: sealed))
    }

    private mutating func spend(_ error: SASPairingError) -> SASPairingError {
        phase = .finished
        return error
    }

    private mutating func spendOnFailure<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch {
            phase = .finished
            throw error
        }
    }
}

/// The comparison cap of the side that connects, one rule for all three initiators (the phone's
/// approver pairing, the phone's Wi-Fi sync pairing, the client Mac of "Pair Mac…").
///
/// The listener arms its own cap when the reveal ARRIVES, so later than this side's code appeared,
/// and it stores its record before the grant goes out. A cap that ended as the listener's does
/// would throw this side's fresh identity away while a grant is still on its way (a Match in the
/// last round trip, a slow keychain write on the listener): the listener would then keep a device
/// that can never connect, and it would take a slot. So once this side's person tapped Match the
/// cap runs one listener step longer. Before that Match it stays ``ApprovalPairing/comparisonSeconds``:
/// no grant can come without this side's confirm, and the person sees the same countdown.
struct SASInitiatorCap: Sendable, Equatable {
    /// From the code appearing on this screen until this side's person must have answered.
    var comparison: TimeInterval
    /// From the code appearing until the grant must have opened, once this side's person tapped Match.
    var afterMatch: TimeInterval

    static let standard = SASInitiatorCap(
        comparison: ApprovalPairing.comparisonSeconds,
        afterMatch: ApprovalPairing.comparisonSeconds + ApprovalPairing.listenerStepSeconds
    )

    /// Seconds from `now` until the attempt ends, for a code that appeared at `shownAt`; never negative.
    func remaining(shownAt: Date, answered: Bool, now: Date) -> TimeInterval {
        max(0, shownAt.addingTimeInterval(answered ? afterMatch : comparison).timeIntervalSince(now))
    }
}

// MARK: - The listener (the Mac whose pairing window is open)

/// One numeric-comparison attempt on the Mac. Owns no transport, no storage and no UI. The grant
/// goes out only once BOTH a confirm whose proof verified AND this side's person's Match are in,
/// in either order; the caller stores the record from `paired` first, then sends the grant and
/// calls the window's `recordSuccess()`.
///
/// The window's tries are this type's to spend, not the caller's: `advance(_:charging:at:)`
/// charges one as the keys go out and never refunds it. The caller never calls `recordFailure()`
/// for an attempt of this pairing, and passes the same window to every `advance` of it.
struct SASPairingListener: Sendable {
    enum Step: Sendable, Equatable {
        /// Send this (the keys). The window has been charged one try.
        case send(SASPairingMessage)
        /// Show the code and ask the person (`personAnswered`). Nothing to send.
        case compare(PairingSAS)
        /// One of the two (the verified confirm, the person's Match) is still missing. Nothing to send.
        case waiting
        /// Terminal: store `record` first, then send the grant.
        case paired(SASPairingMessage, PairedApprover)
        /// Terminal, Wi-Fi sync: store `record` (never as an approver) first, then
        /// send the grant.
        case pairedClient(SASPairingMessage, PairedNetworkClient)
    }

    /// What a verified, opened identity became.
    private enum Admitted: Sendable {
        case approver(PairedApprover)
        case client(PairedNetworkClient)
    }

    private enum Phase: Sendable {
        case awaitingHello
        case awaitingReveal(commitment: Data, SASPairingValues.Minted)
        case deciding(SASPairingCrypto.Agreement, confirmed: Admitted?, matched: Bool)
        case finished
    }

    let macID: String
    let macName: String

    private var values: SASPairingValues = .fresh
    private let trustKey: Data
    private let pairedAt: Date
    private var phase: Phase = .awaitingHello
    /// Wi-Fi sync, unchanged: the one kind this attempt's window accepts. A sealed
    /// identity of the other kind ends the attempt with `malformedIdentity`.
    var acceptedPeerKind: PairingPeerKind = .approver

    /// Raw `B` of this attempt, minted on the initiator's hello; `nil` before.
    private(set) var publicKey: Data?

    /// The code this side shows, from the reveal on; `nil` before.
    var code: PairingSAS? {
        if case .deciding(let agreement, _, _) = phase { return agreement.code }
        return nil
    }

    /// Initiator's device name after its confirm opened and before grant; `nil` until then.
    /// Comes from the sealed identity on the wire — not a new field.
    var pendingPeerName: String? {
        guard case .deciding(_, let confirmed?, _) = phase else { return nil }
        switch confirmed {
        case .approver(let record): return record.deviceName
        case .client(let record): return record.deviceName
        }
    }

    /// Holds no key and no nonce: the answer to the initiator's hello mints them.
    init(
        macID: String,
        macName: String,
        trustKey: Data = ApprovalPairingCrypto.randomTrustKey(),
        pairedAt: Date = Date()
    ) throws {
        guard trustKey.count == ApprovalPairingCrypto.trustKeyByteCount else {
            throw SASPairingError.malformedTrustKey(byteCount: trustKey.count)
        }
        self.macID = macID
        self.macName = macName
        self.trustKey = trustKey
        self.pairedAt = pairedAt
    }

    /// Terminal on any error: the caller sends `refusal(for:olderPeerText:)` (when not `nil`) and
    /// closes. A hello that is answered charges `window` one try first; when the window has none
    /// left or its deadline passed, nothing is minted and the attempt ends with `windowClosed`.
    mutating func advance(_ message: SASPairingMessage, charging window: inout ApprovalPairingWindow, at now: Date) throws -> Step {
        if case .finished = phase { throw SASPairingError.exchangeAlreadyFinished }
        if let ended = message.endsTheAttempt { throw spend(ended) }

        switch phase {
        case .finished:
            throw SASPairingError.exchangeAlreadyFinished

        case .awaitingHello:
            guard case .hello(let version, let commitment) = message else { throw spend(.unexpectedMessage) }
            guard version == SASPairingCrypto.version else { throw spend(.unsupportedVersion(version)) }
            guard commitment.count == SASPairingCrypto.commitmentByteCount else {
                throw spend(.malformedCommitment(byteCount: commitment.count))
            }
            // The try is spent here and never refunded: once our key and nonce are out, this
            // attempt's code is drawn whatever happens next. Charged only on failure, a relay
            // that drops every attempt whose code it does not like would draw codes for free.
            do throws(ApprovalPairingWindowError) {
                try window.chargeAttempt(at: now)
            } catch {
                throw spend(.windowClosed(error))
            }
            // Only now, with the initiator bound to its key and nonce, are ours minted and sent.
            let minted = values.mint()
            publicKey = minted.publicKey
            phase = .awaitingReveal(commitment: commitment, minted)
            return .send(.keys(publicKey: minted.publicKey, nonce: minted.nonce))

        case .awaitingReveal(let commitment, let minted):
            guard case .reveal(let initiatorKey, let initiatorNonce) = message else { throw spend(.unexpectedMessage) }
            guard initiatorKey.count == ApprovalPairingCrypto.publicKeyByteCount else {
                throw spend(.malformedPublicKey(byteCount: initiatorKey.count))
            }
            guard initiatorNonce.count == SASPairingCrypto.nonceByteCount else {
                throw spend(.malformedNonce(byteCount: initiatorNonce.count))
            }
            // The commitment is a public value, so a plain comparison leaks nothing.
            guard SASPairingCrypto.commitment(publicKey: initiatorKey, nonce: initiatorNonce) == commitment else {
                throw spend(.commitmentMismatch)
            }
            let agreement = try spendOnFailure {
                try SASPairingCrypto.agreement(
                    privateKey: minted.privateKey, peerPublicKey: initiatorKey,
                    initiatorKey: initiatorKey, listenerKey: minted.publicKey, initiatorNonce: initiatorNonce, listenerNonce: minted.nonce
                )
            }
            phase = .deciding(agreement, confirmed: nil, matched: false)
            return .compare(agreement.code)

        case .deciding(let agreement, let confirmed, let matched):
            guard case .confirm(let proof, let sealedIdentity) = message, confirmed == nil else {
                throw spend(.unexpectedMessage)
            }
            guard SASPairingCrypto.isValidInitiatorProof(proof, keys: agreement.keys, transcript: agreement.transcript) else {
                throw spend(.proofMismatch)
            }
            // The proof binds the box's key to Z and T, so the box's tag authenticates what it carries.
            let plaintext: Data
            do {
                plaintext = try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: sealedIdentity), using: agreement.keys.identity)
            } catch {
                throw spend(.identityNotOpened)
            }
            // Opened, the content is the peer's doing: not an identity is malformed, not tampering.
            guard let identity = try? JSONDecoder().decode(PairingPhoneIdentity.self, from: plaintext) else {
                throw spend(.malformedIdentity)
            }
            // Hoisted out of the closure: reading `self` inside it while `spendOnFailure` holds
            // `self` mutably is an exclusivity violation (as in the PIN pairing).
            let ourTrustKey = trustKey
            let ourPairedAt = pairedAt
            let accepted = acceptedPeerKind
            let admitted = try spendOnFailure {
                try Self.admit(identity, accepting: accepted, trustKey: ourTrustKey, pairedAt: ourPairedAt)
            }
            if matched { return try grant(agreement, admitted) }
            phase = .deciding(agreement, confirmed: admitted, matched: false)
            return .waiting
        }
    }

    /// The person's answer to the code on screen. Match grants if the verified confirm is already
    /// in, otherwise waits for it; a repeated Match is `waiting` and changes nothing. Doesn't
    /// Match, before or after a Match, ends the attempt with `codeMismatch` (tell the peer
    /// `mismatch`).
    mutating func personAnswered(matches: Bool) throws -> Step {
        let agreement: SASPairingCrypto.Agreement
        let confirmed: Admitted?
        switch phase {
        case .deciding(let deciding, let alreadyConfirmed, let matched):
            guard matches else { throw spend(.codeMismatch) }
            if matched { return .waiting }
            agreement = deciding
            confirmed = alreadyConfirmed
        case .finished:
            throw SASPairingError.exchangeAlreadyFinished
        case .awaitingHello, .awaitingReveal:
            throw spend(.notAwaitingAnswer)
        }
        if let confirmed { return try grant(agreement, confirmed) }
        phase = .deciding(agreement, confirmed: nil, matched: true)
        return .waiting
    }

    private static func admit(
        _ identity: PairingPhoneIdentity, accepting accepted: PairingPeerKind, trustKey: Data, pairedAt: Date
    ) throws -> Admitted {
        // The kind is read from inside the sealed box, after proof A verified: only the real peer
        // could have chosen it. Anything but the window's one kind ends the attempt.
        guard let kind = PairingPeerKind.parse(identity.peerKind), kind == accepted else {
            throw SASPairingError.malformedIdentity
        }
        if kind == .macClient { return .client(clientRecord(from: identity, trustKey: trustKey, pairedAt: pairedAt)) }
        return .approver(try record(from: identity, trustKey: trustKey, pairedAt: pairedAt))
    }

    private mutating func grant(_ agreement: SASPairingCrypto.Agreement, _ admitted: Admitted) throws -> Step {
        let proof = SASPairingCrypto.listenerProof(keys: agreement.keys, transcript: agreement.transcript)
        // Capped as the initiator's identity is, so the grant frame stays far below the limit.
        var payload = PairingGrantPayload(
            trustKey: trustKey, macID: macID,
            macName: ApprovalCanonical.truncated(macName, maximumBytes: ApprovalRequest.maximumStringBytes)
        )
        switch admitted {
        case .approver: payload.peerKind = PairingPeerKind.approver.rawValue
        case .client: payload.peerKind = PairingPeerKind.macClient.rawValue
        }
        let sealed: Data
        do {
            sealed = try ChaChaPoly.seal(try JSONEncoder().encode(payload), using: agreement.keys.grant).combined
        } catch {
            throw spend(.grantNotSealed)
        }
        phase = .finished
        let message = SASPairingMessage.grant(proof: proof, sealedGrant: sealed)
        switch admitted {
        case .approver(let record): return .paired(message, record)
        case .client(let record): return .pairedClient(message, record)
        }
    }

    /// The record the Mac stores, from an opened identity: the PIN pairing's rules unchanged. The
    /// keys must be real P-256 points; the name is display text, trimmed and capped.
    private static func record(from identity: PairingPhoneIdentity, trustKey: Data, pairedAt: Date) throws -> PairedApprover {
        guard identity.signingPublicKeyX963.count == UnlockRequest.publicKeyLength,
              identity.agreementPublicKeyX963.count == UnlockRequest.publicKeyLength,
              (try? P256.Signing.PublicKey(x963Representation: identity.signingPublicKeyX963)) != nil,
              (try? P256.KeyAgreement.PublicKey(x963Representation: identity.agreementPublicKeyX963)) != nil
        else { throw SASPairingError.malformedIdentity }
        let name = ApprovalCanonical.truncated(
            identity.deviceName.trimmingCharacters(in: .whitespacesAndNewlines), maximumBytes: ApprovalRequest.maximumStringBytes
        )
        return PairedApprover(
            approverID: identity.approverID,
            deviceName: name.isEmpty ? "iPhone" : name,
            publicKeyX963: identity.signingPublicKeyX963,
            pairedAt: pairedAt,
            agreementPublicKeyX963: identity.agreementPublicKeyX963,
            trustKey: trustKey
        )
    }

    /// A Mac client's record, unchanged: an ID and a name, no keys stored.
    private static func clientRecord(from identity: PairingPhoneIdentity, trustKey: Data, pairedAt: Date) -> PairedNetworkClient {
        let name = ApprovalCanonical.truncated(
            identity.deviceName.trimmingCharacters(in: .whitespacesAndNewlines), maximumBytes: ApprovalRequest.maximumStringBytes
        )
        return PairedNetworkClient(clientID: identity.approverID, deviceName: name.isEmpty ? "Mac" : name, pairedAt: pairedAt, trustKey: trustKey)
    }

    private mutating func spend(_ error: SASPairingError) -> SASPairingError {
        phase = .finished
        return error
    }

    private mutating func spendOnFailure<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch {
            phase = .finished
            throw error
        }
    }
}

// MARK: - Refusals

extension SASPairingInitiator {
    /// The frame to send before closing, for the error this attempt ended on; `nil` when nothing
    /// is sent (the peer refused first, or the exchange had already ended). A Mac on the PIN
    /// pairing is answered in that pairing's own `pairFailure`.
    static func refusal(for error: SASPairingError) -> ApprovalEnvelope? {
        if error == .peerUsesOlderPairing { return SASPairingMessage.olderPairingRefusal(showing: nil) }
        return error.failureReason.map { SASPairingMessage.failure($0).envelope }
    }
}

extension SASPairingListener {
    /// The frame to send before closing, for the error this attempt ended on; `nil` when nothing
    /// is sent (the peer refused first, or the exchange had already ended). A device on the PIN
    /// pairing cannot read `pairSasFailure`, so it gets that pairing's own `pairFailure` carrying
    /// `olderPeerText` (the caller's localized "Update PassSumo on this iPhone." or its Mac
    /// equivalent), which it shows as the Mac's message.
    static func refusal(for error: SASPairingError, olderPeerText: String) -> ApprovalEnvelope? {
        if error == .peerUsesOlderPairing { return SASPairingMessage.olderPairingRefusal(showing: olderPeerText) }
        return error.failureReason.map { SASPairingMessage.failure($0).envelope }
    }
}

/// Where a role's per-attempt key pair and nonce come from. A shipped role always mints fresh
/// ones, at the moment its attempt first needs them; only a test pins them.
fileprivate enum SASPairingValues: Sendable {
    case fresh
    #if DEBUG
    case pinned(privateKey: Curve25519.KeyAgreement.PrivateKey, nonce: Data)
    #endif

    struct Minted: Sendable {
        let privateKey: Curve25519.KeyAgreement.PrivateKey
        let nonce: Data
        var publicKey: Data { privateKey.publicKey.rawRepresentation }
    }

    func mint() -> Minted {
        switch self {
        case .fresh:
            Minted(privateKey: Curve25519.KeyAgreement.PrivateKey(), nonce: SASPairingCrypto.randomNonce())
        #if DEBUG
        case .pinned(let privateKey, let nonce):
            Minted(privateKey: privateKey, nonce: nonce)
        #endif
        }
    }
}

#if DEBUG
extension SASPairingInitiator {
    /// Tests only: an initiator whose attempt uses this key pair and nonce. Debug builds only, so
    /// no shipped caller can fix a role's values ahead of its attempt.
    static func pinned(
        identity: PairingPhoneIdentity, privateKey: Curve25519.KeyAgreement.PrivateKey, nonce: Data
    ) throws -> SASPairingInitiator {
        try SASPairingCrypto.checkNonce(nonce)
        var initiator = SASPairingInitiator(identity: identity)
        initiator.values = .pinned(privateKey: privateKey, nonce: nonce)
        return initiator
    }
}

extension SASPairingListener {
    /// Tests only: a listener whose attempt uses this key pair and nonce. Debug builds only, as
    /// the initiator's.
    static func pinned(
        macID: String, macName: String, privateKey: Curve25519.KeyAgreement.PrivateKey, nonce: Data,
        trustKey: Data = ApprovalPairingCrypto.randomTrustKey(), pairedAt: Date = Date()
    ) throws -> SASPairingListener {
        try SASPairingCrypto.checkNonce(nonce)
        var listener = try SASPairingListener(macID: macID, macName: macName, trustKey: trustKey, pairedAt: pairedAt)
        listener.values = .pinned(privateKey: privateKey, nonce: nonce)
        return listener
    }
}
#endif

// MARK: - Wire mapping

extension SASPairingMessage {
    /// The error a frame that ends the attempt by itself stands for; `nil` for this exchange's
    /// own steps. A refusal is never answered, whatever its reason or pairing version.
    fileprivate var endsTheAttempt: SASPairingError? {
        switch self {
        case .failure(let reason): .peerRefused(reason)
        case .olderPairing(.pairFailure): .olderPeerRefused
        case .olderPairing: .peerUsesOlderPairing
        case .hello, .keys, .reveal, .confirm, .grant: nil
        }
    }

    /// The PIN pairing's `pairFailure`, the one refusal a device on that pairing decodes. Its
    /// reason is that pairing's `malformed`, spelled out here so the frame outlives the PIN
    /// pairing's types: an old phone shows `macMessage` with it as "From the Mac: …".
    fileprivate static func olderPairingRefusal(showing text: String?) -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .pairFailure)
        envelope.failure = "malformed"
        envelope.macMessage = ApprovalMacMessage.sanitized(text)
        return envelope
    }

    /// `nil` only when the envelope is not a pairing message, or a step of this exchange misses a
    /// field it needs: the caller answers `failure(.malformed)` and closes. A refusal never maps
    /// to `nil` (an unknown reason is `failure(nil)`, the PIN pairing's is `olderPairing`), so
    /// that answer never goes to one.
    init?(envelope: ApprovalEnvelope) {
        switch envelope.type {
        case .pairHello:
            guard let version = envelope.pairingVersion else {
                self = .olderPairing(.pairHello)
                return
            }
            // A missing commitment reaches the listener as zero bytes and fails its size check.
            self = .hello(version: version, commitment: envelope.pairingCommit ?? Data())
        case .pairSasKeys:
            guard let key = envelope.pairingPublicKey, let nonce = envelope.pairingNonce else { return nil }
            self = .keys(publicKey: key, nonce: nonce)
        case .pairSasReveal:
            guard let key = envelope.pairingPublicKey, let nonce = envelope.pairingNonce else { return nil }
            self = .reveal(publicKey: key, nonce: nonce)
        case .pairSasConfirm:
            guard let proof = envelope.pairingMAC, let sealed = envelope.sealed else { return nil }
            self = .confirm(proof: proof, sealedIdentity: sealed)
        case .pairSasGrant:
            guard let proof = envelope.pairingMAC, let sealed = envelope.sealed else { return nil }
            self = .grant(proof: proof, sealedGrant: sealed)
        case .pairSasFailure:
            self = .failure(envelope.failure.flatMap(SASPairingFailureReason.init(rawValue:)))
        case .pairOffer, .pairConfirm, .pairGrant, .pairFailure:
            self = .olderPairing(envelope.type)
        default:
            return nil
        }
    }

    var envelope: ApprovalEnvelope {
        switch self {
        case .hello(let version, let commitment):
            var envelope = ApprovalEnvelope(type: .pairHello)
            envelope.pairingVersion = version
            envelope.pairingCommit = commitment
            return envelope
        case .keys(let key, let nonce):
            var envelope = ApprovalEnvelope(type: .pairSasKeys)
            envelope.pairingPublicKey = key
            envelope.pairingNonce = nonce
            return envelope
        case .reveal(let key, let nonce):
            var envelope = ApprovalEnvelope(type: .pairSasReveal)
            envelope.pairingPublicKey = key
            envelope.pairingNonce = nonce
            return envelope
        case .confirm(let proof, let sealed):
            var envelope = ApprovalEnvelope(type: .pairSasConfirm)
            envelope.pairingMAC = proof
            envelope.sealed = sealed
            return envelope
        case .grant(let proof, let sealed):
            var envelope = ApprovalEnvelope(type: .pairSasGrant)
            envelope.pairingMAC = proof
            envelope.sealed = sealed
            return envelope
        case .failure(let reason):
            var envelope = ApprovalEnvelope(type: .pairSasFailure)
            envelope.failure = reason?.rawValue
            return envelope
        case .olderPairing(let kind):
            return ApprovalEnvelope(type: kind)
        }
    }

    /// Short name for log lines (never the content).
    var kindName: String {
        switch self {
        case .hello: "hello"
        case .keys: "keys"
        case .reveal: "reveal"
        case .confirm: "confirm"
        case .grant: "grant"
        case .failure: "failure"
        case .olderPairing(let kind): "older:\(kind.rawValue)"
        }
    }
}
