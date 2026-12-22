import Foundation

/// One message on the Mac <-> Mac link (pairing, session, relay).
///
/// One flat Codable struct instead of an enum with payloads: the type tag selects which fields
/// are meaningful, and every receiver validates the ones it needs.
struct ApprovalEnvelope: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        /// Gate -> relay, once the TLS-PSK session is up: who the gate is (`macID`, `macName`) and
        /// the `attachChallenge` the relay must answer in its `attach`.
        case hello
        /// Relay -> gate, on the session: which peer it is, proved by `attachProof`, an HMAC
        /// under the per-pair trust key over the gate's challenge (`ApprovalSessionProof`).
        case attach
        /// The pairing exchange on the plain-TCP pairing listener (hello/offer/confirm/grant/failure); see ``SASPairingMessage``.
        /// The opener of numeric-comparison pairing (``SASPairingMessage``), told apart by
        /// `pairingVersion`: `pairingVersion` 2 and `pairingCommit`, no key. A `pairHello` without
        /// `pairingVersion` is the PIN pairing's, which a v2 Mac refuses as outdated.
        case pairHello
        /// Retired with the PIN pairing; the name stays so a frame of that pairing still decodes to `olderPairing`.
        case pairOffer
        /// Retired, as `pairOffer`.
        case pairConfirm
        /// Retired, as `pairOffer`.
        case pairGrant
        /// The old pairing's refusal, which a v2 Mac still sends to a peer on that pairing (`failure` is its `malformed`); ``SASPairingMessage`` reads it as `olderPairing`.
        case pairFailure
        // The numeric-comparison pairing, after
        // `pairHello` that carries `pairingVersion` 2; see ``SASPairingMessage``. Same plain-TCP
        // pairing listener. Nothing in them authorises without the person's Match on both screens.
        /// Mac -> initiator, only once the commitment arrived: `pairingPublicKey` (`B`),
        /// `pairingNonce` (`nB`).
        case pairSasKeys
        /// Initiator -> Mac: `pairingPublicKey` (`A`), `pairingNonce` (`nA`); must open the commitment.
        case pairSasReveal
        /// Initiator -> Mac, after its person tapped Match: `pairingMAC` (proof A), `sealed` (identity).
        case pairSasConfirm
        /// Mac -> initiator, after the confirm verified and its person tapped Match: `pairingMAC`
        /// (proof B), `sealed` (trust key and the Mac's identity).
        case pairSasGrant
        /// Either way: `failure` is a ``SASPairingFailureReason`` raw value.
        case pairSasFailure
        /// Relay -> gate heartbeat, no other fields. The gate answers with `pong`.
        case ping
        /// Gate -> relay: the answer to a `ping`. An unexpected one is ignored.
        case pong
        // Remote gate relay: Mac mini → MacBook over `_gate425-relay._tcp`.
        /// Relay → gate: `callID`, `relayOp`, `relayArgs`, `relayIdentity`, `relayReason`.
        /// No `host`: GrantKey / audit host comes from the gate's pairing record.
        case relayCall
        /// Gate → relay: `callID`, `relayResult` or `relayError`.
        case relayReply
    }

    /// 2 (authenticated link, new pairing messages): a version-1 peer is
    /// refused by the decoder before any body is read, and it could not complete the TLS-PSK
    /// handshake anyway.
    static let currentVersion = 2

    var v: Int = ApprovalEnvelope.currentVersion
    var type: Kind
    /// The peer's ID: the TLS-PSK identity and the `attach` subject.
    var approverID: UUID?
    var deviceName: String?
    /// `pairSasFailure` / `pairFailure`: the reason.
    var failure: String?
    /// `pairFailure` (Mac -> peer): the Mac's own human-readable text for a refusal, in the Mac's
    /// language, shown by the peer as received behind a short "from the Mac" prefix. Optional and
    /// display-only: an older Mac omits it and the peer falls back to its own text for `failure`.
    /// Never carries a secret or key material; the receiver passes it through
    /// ``ApprovalMacMessage/sanitized(_:)``.
    var macMessage: String?
    /// `hello`: the Mac's stable identifier and display name.
    var macID: String?
    var macName: String?
    /// `hello`: 32 fresh random bytes per session connection; `attach` must prove the trust key
    /// over them.
    var attachChallenge: Data?
    /// `attach`: `ApprovalSessionProof.attachProof(...)`.
    var attachProof: Data?
    /// `pairSasKeys` / `pairSasReveal`: a raw 32-byte X25519 public key, fresh per attempt.
    var pairingPublicKey: Data?
    /// `pairSasConfirm` / `pairSasGrant`: the proof of the sender.
    var pairingMAC: Data?
    /// `pairSasConfirm` / `pairSasGrant`: a ChaChaPoly combined box under the v2 direction keys.
    var sealed: Data?
    /// `pairHello`: the pairing version, 2 for the numeric comparison. Absent on the
    /// PIN pairing's `pairHello`.
    var pairingVersion: Int?
    /// `pairHello` with `pairingVersion` 2: `SHA-256("passsumo pairing v2 commit" ‖ A ‖ nA)`.
    var pairingCommit: Data?
    /// `pairSasKeys` / `pairSasReveal`: the sender's 32 fresh bytes for this attempt.
    var pairingNonce: Data?
    /// `attach`: the connection's role, `"relay"` (``ApprovalRelayWire/role``). Outside the attach
    /// proof on purpose: a role never changes the trust key.
    var role: String?
    /// Offered only in a paired Mac's hello and echoed in its authenticated relay attach.
    var relayLargeFrames: Bool?
    /// `relayCall` / `relayReply`: correlation id for one forwarded agent op.
    var callID: String?
    /// `relayCall`: `catalog` | `status` | `github_token` | `infisical_token` | `host_status`
    /// (``ApprovalRelayWire/ops``; `host_status` is relay-session only).
    var relayOp: String?
    /// `relayCall`: JSON bytes of the agent args object.
    var relayArgs: Data?
    /// `relayCall`: JSON bytes of ``RelayWireIdentity``.
    var relayIdentity: Data?
    /// `relayCall`: agent reason text (sanitised on the gate before the sheet / audit).
    var relayReason: String?
    /// `relayReply`: JSON bytes of the success result.
    var relayResult: Data?
    /// `relayReply`: JSON bytes of `{code,message}`.
    var relayError: Data?

    init(type: Kind) { self.type = type }
}

/// The Mac's error text as the peer may show it: it crosses the link as plain
/// display text, so it is trimmed, stripped of control characters and length-capped, and an empty
/// result counts as absent.
///
/// Adds a byte cap: 300 characters alone do not bound a frame, because one character
/// can hold any number of combining scalars, and `ApprovalFraming.encode` throws on an oversized
/// frame. `JSONEncoder` writes non-ASCII as raw UTF-8 and at most doubles an ASCII byte (`/` is
/// written `\/`, `"` and `\` are escaped; control characters are gone), so 2,048 UTF-8 bytes stay
/// under 4,200 bytes of JSON, a quarter of the frame cap.
enum ApprovalMacMessage {
    static let maximumLength = 300
    static let maximumUTF8Bytes = 2048

    static func sanitized(_ text: String?) -> String? {
        guard let text else { return nil }
        let cleaned = String(String.UnicodeScalarView(text.unicodeScalars.filter {
            !$0.properties.generalCategory.isControlLike
        })).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }
        var result = ""
        var bytes = 0
        for character in cleaned.prefix(maximumLength) {
            let size = character.utf8.count
            guard bytes + size <= maximumUTF8Bytes else { break }
            bytes += size
            result.append(character)
        }
        return result.isEmpty ? nil : result
    }
}

private extension Unicode.GeneralCategory {
    var isControlLike: Bool { self == .control || self == .format || self == .lineSeparator || self == .paragraphSeparator }
}

/// Length-prefixed framing: `u32` big-endian length, then that many bytes of JSON.
enum ApprovalFraming {
    /// A hostile peer can claim any length; a request is a few hundred bytes.
    static let maximumFrameLength = 16 * 1024

    enum FramingError: Error, Equatable {
        case frameTooLarge
        case malformedEnvelope
        case unsupportedVersion
    }

    enum Limit {
        case standard, relayCall, relayReply

        var bytes: Int {
            switch self {
            case .standard: maximumFrameLength
            case .relayCall: 512 * 1024
            case .relayReply: 2 * 1024 * 1024
            }
        }

        func allows(_ envelope: ApprovalEnvelope, length: Int) -> Bool {
            if length <= maximumFrameLength { return true }
            guard length <= bytes else { return false }
            switch (self, envelope.type) {
            case (.relayCall, .relayCall), (.relayReply, .relayReply): return true
            default: return false
            }
        }
    }

    static func encode(_ envelope: ApprovalEnvelope, limit: Limit = .standard) throws -> Data {
        let encoder = JSONEncoder()
        // Base64 grows by 4/3. Escaping every slash could double it again.
        if limit != .standard { encoder.outputFormatting = .withoutEscapingSlashes }
        let body = try encoder.encode(envelope)
        guard limit.allows(envelope, length: body.count) else { throw FramingError.frameTooLarge }
        var length = UInt32(body.count).bigEndian
        var frame = withUnsafeBytes(of: &length) { Data($0) }
        frame.append(body)
        return frame
    }

    /// Accumulates received bytes and yields whole envelopes. After a thrown error the stream is
    /// unusable and the connection must be closed.
    struct Decoder {
        private var buffer = Data()

        init() {}

        mutating func append(_ data: Data) throws(FramingError) -> [ApprovalEnvelope] {
            var result: [ApprovalEnvelope] = []
            var next = try pop(data)
            while let envelope = next {
                result.append(envelope)
                next = try pop()
            }
            return result
        }

        /// A TCP read can coalesce attach and the first call. Deliver attach before
        /// applying the negotiated limit to the next header in the same buffer.
        mutating func pop(_ data: Data = Data(), limit: Limit = .standard) throws(FramingError) -> ApprovalEnvelope? {
            buffer.append(data)
            if buffer.count >= 4 {
                let header = [UInt8](buffer.prefix(4))
                let length = header.reduce(0) { ($0 << 8) | Int($1) }
                guard length <= limit.bytes else { throw .frameTooLarge }
                guard buffer.count >= 4 + length else { return nil }
                let body = Data(buffer.dropFirst(4).prefix(length))
                buffer = Data(buffer.dropFirst(4 + length))
                guard let envelope = try? JSONDecoder().decode(ApprovalEnvelope.self, from: body) else {
                    throw .malformedEnvelope
                }
                guard envelope.v == ApprovalEnvelope.currentVersion else { throw .unsupportedVersion }
                guard limit.allows(envelope, length: length) else { throw .frameTooLarge }
                return envelope
            }
            return nil
        }
    }
}

/// Service names and the pairing limits.
enum ApprovalPairing {
    /// Remote-gate session service: TLS-PSK under each paired relay's trust key.
    static let relayServiceType = "_gate425-relay._tcp"
    /// Remote-gate pairing service: plain TCP while a "Pair Mac…" window is open.
    static let relayPairingServiceType = "_gate425-pair._tcp"
    /// The TXT key carrying the Mac's stable identifier in the Bonjour record of both services:
    /// the session service, and every pairing window too, so a Mac client can tell a window of a
    /// Mac it already paired with. Display and filtering only, never trust: the paired ID comes
    /// from the sealed grant.
    static let macIDTXTKey = "mid"
    /// The TXT key naming the kind a pairing window accepts. Only a "Pair Mac…" window
    /// sets it (`mac-client`).
    static let pairingKindTXTKey = "pk"
    /// How long a person has to compare the 8-digit code and answer, from the moment it appears
    /// on their screen. While a person compares, no step timer runs on either side;
    /// when this runs out the attempt ends and the try is already spent (the Mac charges it as its
    /// keys go out). Both devices use this value; the initiator keeps one listener step more once
    /// its own person tapped Match (``SASInitiatorCap``).
    static let comparisonSeconds: TimeInterval = 60
    /// The listener ignores a Match that comes less than this long after the code appeared on its
    /// screen. A network peer can end the attempt the person is comparing
    /// start the next at once, so a new code takes the old one's place; a click already on its way
    /// must not answer it. Ignored silently: the person clicks again. Doesn't Match is never ignored.
    static let matchGuardSeconds: TimeInterval = 1
    /// How long one step of the pairing exchange may take on the listener before it drops the
    /// attempt, and the margin the initiator's cap keeps over the listener's after the
    /// initiator's own Match (``SASInitiatorCap``).
    static let listenerStepSeconds: TimeInterval = 10
    /// Relays (remote Macs) one gate may pair with.
    static let maximumPairedRelays = 5
}
