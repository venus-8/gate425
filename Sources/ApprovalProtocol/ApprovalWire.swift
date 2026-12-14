import Foundation

/// One message on the Mac <-> iPhone link.
///
/// One flat Codable struct instead of an enum with payloads: the type tag selects which fields
/// are meaningful, and every receiver validates the ones it needs. Signed data never travels as
/// JSON text: `canonical` is the base64 of the exact bytes the Mac registered, and the phone signs
/// those received bytes. Nothing here is trusted for authorisation; only a signature is.
struct ApprovalEnvelope: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        /// Mac -> phone, once the TLS-PSK session is up: who the Mac is (`macID`, `macName`) and
        /// the `attachChallenge` the phone must answer in its `attach`.
        case hello
        /// Phone -> Mac, on the session: which approver it is, proved by `attachProof`, an HMAC
        /// under the per-pair trust key over the Mac's challenge (`ApprovalSessionProof`).
        case attach
        /// The pairing exchange on the plain-TCP pairing listener (hello/offer/confirm/grant/failure); see ``SASPairingMessage``.
        /// Phone -> Mac: `pairingPublicKey` (`A`). Also the opener of
        /// numeric-comparison pairing (``SASPairingMessage``), told apart by `pairingVersion`:
        /// `pairingVersion` 2 and `pairingCommit`, no key. A `pairHello` without `pairingVersion` is
        /// the PIN pairing's, which a v2 Mac refuses as outdated.
        case pairHello
        /// Retired with the PIN pairing; the name stays so a frame of that pairing still decodes to `olderPairing`.
        case pairOffer
        /// Retired, as `pairOffer`.
        case pairConfirm
        /// Retired, as `pairOffer`.
        case pairGrant
        /// The old pairing's refusal, which a v2 Mac still sends to a device on that pairing (`failure` is its `malformed`); ``SASPairingMessage`` reads it as `olderPairing`.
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
        /// Mac -> phone: `requestID`, `canonical` (an agent grant or an unlock, by its `kind`).
        case request
        /// Phone -> Mac: `requestID`, `decision`, `approverID`, `signature` (absent on a deny),
        /// `unlockResponse` (unlock approvals), `failure` (an unsigned deny's reason).
        case verdict
        /// Mac -> phone: `requestID`; the Mac gave up, the phone dismisses the request. Since issue
        /// Also the Mac's OUTCOME of an answered request: after the phone's `verdict`, when
        /// Mac rejected or could not use the answer, `cancel` carries `macMessage`, the Mac's own
        /// text, which the phone shows behind "From the Mac:". An older phone has already dropped
        /// that request from its queue, so it ignores the frame and the field. A
        /// withdrawal because the Face ID window ended also carries `failure` =
        /// ``ApprovalAnswerDeadline/expiredFailure``; the phone shows its own "Expired on the Mac".
        case cancel
        /// Phone -> Mac: `requestID`; the request screen is on screen now. A delivery
        /// receipt, DISPLAY-ONLY and unsigned: it starts the Face ID window on the Mac and
        /// approves nothing. Outside every signed canonical encoding. An older phone never sends
        /// it, so the Mac withdraws that phone's request as `notDelivered` after 5 s.
        /// Mac -> phone: the same kind, with `answerDeadline`, acknowledges that
        /// receipt. The phone's own `shown` leaves `answerDeadline` unset.
        case shown
        /// Phone -> Mac heartbeat, no other fields. The Mac answers with `pong`.
        case ping
        /// Mac -> phone: the answer to a `ping`. An unexpected one is ignored.
        case pong
        // Phone-initiated unlock. Sent only to a peer whose
        // `hello.features` carried ``ApprovalUnlockAsk/feature``: an older peer fails the decode of
        // an unknown kind and closes the connection. None of them authorises anything: an accepted
        // ask only makes the Mac send today's signed `UnlockRequest` (section 9).
        /// Phone -> Mac, no fields: send me the databases I may unlock. Also subscribes this
        /// connection to fresh `unlockTargets` whenever the list changes.
        case unlockTargetsGet
        /// Mac -> phone: `unlockTargets`, the locked open databases this phone holds a current
        /// unlock record for (at most 20, names sanitised and capped).
        case unlockTargets
        /// Phone -> Mac: `askID`, `databaseID`. Please start an unlock of that database aimed at me.
        case unlockAsk
        /// Mac -> phone: `askID`, `failure` (an ``ApprovalUnlockAskFailure`` raw value) and the
        /// Mac's own text in `macMessage`. Display only.
        case unlockAskFailure
        // Live agent grants. Same gate as the unlock ask:
        // an unknown kind fails the decode and `ApprovalFramedConnection` closes, so these are
        // sent only to a peer whose `hello` carried ``ApprovalLiveGrants/feature`` and that then
        // asked. Display only: no grant id, no path, no secret, and nothing here authorises.
        /// Phone -> Mac, no fields: send the current list and push a new full snapshot whenever
        /// it changes.
        case liveGrantsGet
        /// Mac -> phone: `liveGrants`, every live grant for this phone (database name, AI client
        /// display name, mode, granted at, expires at). A later frame replaces the list.
        case liveGrants
        // Wi-Fi sync (shipped in Debug and Release by). They travel only on a connection that attached
        // `role = "sync"`; fields and meaning: `WiFiSyncMessage` (`Sources/WiFiSync/Shared`).
        case syncList
        case syncOffer
        case syncGet
        case syncBegin
        case syncChunk
        case syncEnd
        case syncFailure
        // Open from Network, phase 2: a Mac client saves back.
        case syncPutBegin
        case syncPutChunk
        case syncPutEnd
        case syncPutDone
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
    var requestID: UUID?
    /// Base64 in JSON (Codable's default for `Data`).
    var canonical: Data?
    /// `"approve"` or `"deny"`.
    var decision: String?
    var approverID: UUID?
    var signature: Data?
    var deviceName: String?
    /// `verdict` on an unlock approve: `field(T.pub) || field(sealed KEK)`.
    var unlockResponse: Data?
    /// `verdict` on a deny: why the phone could not approve. Unsigned, so display text only;
    /// the Mac never deletes anything because of it. `pairFailure`: the reason.
    var failure: String?
    /// `pairFailure` (Mac -> phone): the Mac's own human-readable text for
    /// refusal, in the Mac's language, shown by the phone as received behind a short "from the
    /// Mac" prefix. Optional and display-only: an older Mac omits it and the phone falls back to
    /// its own text for `failure`. Never carries a secret or key material; the receiver passes it
    /// through ``ApprovalMacMessage/sanitized(_:)``.
    /// `cancel` (Mac -> phone): the Mac's outcome of a request the phone answered,
    /// when the Mac rejected or could not use the answer (``macOutcome(requestID:text:)``).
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
    /// `hello`: the Mac's capabilities, e.g. `["passsumo.wifi-sync.v1"]` (Wi-Fi sync),
    /// `"passsumo.phone-unlock-ask.v1"` and `"passsumo.live-grants.v1"`.
    /// Outside the Wi-Fi sync condition; same JSON key, so wire-compatible both ways.
    var features: [String]?
    /// `syncGet`, `syncBegin`, `unlockAsk`: the database's stable ID
    /// (`Meta/CustomData`, D4). Outside the Wi-Fi sync condition same JSON key.
    var databaseID: UUID?
    /// `unlockAsk`, `unlockAskFailure`: the phone's fresh ID for one ask.
    var askID: UUID?
    /// `unlockTargets`.
    var unlockTargets: [ApprovalUnlockTarget]?
    /// `liveGrants`. Full snapshot each time; capped in ``ApprovalLiveGrants/snapshot(_:)``.
    var liveGrants: [ApprovalLiveGrant]?
    /// Mac -> phone, on the `shown` it sends back: unix seconds, the Mac's clock,
    /// when the Face ID window ends. Absent on the phone's own `shown`.
    var answerDeadline: UInt64?
    // Wi-Fi sync, in Debug and Release. Optional stored properties: they are encoded
    // only when set (`encodeIfPresent`), and a peer that has no property for a key ignores it
    // (`JSONDecoder` skips unknown keys).
    /// `attach`: absent or `"approver"` = the approver session; `"sync"` = a sync connection;
    /// `"relay"` = a remote-gate relay (``ApprovalRelayWire/role``). Outside the attach proof
    /// on purpose: every role needs the same trust key.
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
    /// `syncOffer`.
    var syncDatabases: [WiFiSyncDatabaseSummary]?
    /// `syncBegin`: byte count of the file being sent.
    var size: Int?
    /// `syncBegin`: SHA-256 of exactly those bytes.
    var sha256: Data?
    /// `syncBegin`: how many `syncChunk`s follow.
    var chunkCount: Int?
    /// `syncChunk`: 0-based index.
    var chunkIndex: Int?
    /// `syncChunk`: at most `WiFiSyncWire.chunkBytes` raw bytes (base64 in JSON).
    var chunk: Data?
    /// `syncPutBegin`: SHA-256 of the file the client's edits started from; the Mac
    /// writes only while its file on disk still hashes to it.
    var baseSha256: Data?
    /// `syncPutDone`: the modification date of the file the Mac just wrote.
    var modified: Date?

    init(type: Kind) { self.type = type }

    static func decisionName(_ decision: ApprovalDecision) -> String {
        decision == .approve ? "approve" : "deny"
    }

    var parsedDecision: ApprovalDecision? {
        switch decision {
        case "approve": .approve
        case "deny": .deny
        default: nil
        }
    }

    /// The Mac's outcome of a request the phone answered, as a `cancel` carrying
    /// Mac's own text. `nil` when the text is empty after sanitising (nothing worth sending).
    static func macOutcome(requestID: UUID, text: String) -> ApprovalEnvelope? {
        guard let message = ApprovalMacMessage.sanitized(text) else { return nil }
        var envelope = ApprovalEnvelope(type: .cancel)
        envelope.requestID = requestID
        envelope.macMessage = message
        return envelope
    }

    /// The verdict as the Mac's pending table judges it; `nil` when a field is missing or the
    /// decision is unknown (the caller ignores such a message).
    var verdictMessage: ApprovalVerdictMessage? {
        guard type == .verdict, let requestID, let approverID, let parsedDecision else { return nil }
        return ApprovalVerdictMessage(
            requestID: requestID, decision: parsedDecision, approverID: approverID, signature: signature,
            response: unlockResponse
        )
    }
}

/// The phone's request countdown. The signed `expiresAt` is the 120 s request
/// window. The Mac's Face ID window is shorter and starts when the phone sends `shown`.
enum ApprovalAnswerDeadline {
    /// `cancel.failure` when that window ended with no answer.
    static let expiredFailure = "expired"

    /// Unix seconds the request screen counts down to. `answerDeadline` is the instant the Mac
    /// sends back on `shown` (`shown` + its answer window), clamped to `expiresAt` when the
    /// signed window ends first. `nil` until that acknowledgement: the screen still shows
    /// `expiresAt`.
    static func countdown(expiresAt: UInt64, answerDeadline: UInt64?) -> UInt64 {
        guard let answerDeadline else { return expiresAt }
        return min(expiresAt, answerDeadline)
    }
}

/// The Mac's error text as the phone may show it: it crosses the link as plain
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
    /// The session service: TLS-PSK under each phone's trust key, advertised while the switch is
    /// on and at least one phone holds a trust key.
    static let serviceType = "_passsumo-approve._tcp"
    /// The pairing service: plain TCP, advertised only while a pairing window is open on the Mac
    /// A second service type and listener, because an `NWListener`'s parameters fix
    /// its security for every connection it accepts. Thirteen
    /// characters, inside the fifteen RFC 6763 allows.
    static let pairingServiceType = "_passsumo-pair._tcp"
    /// Remote-gate session service: TLS-PSK under each paired relay's trust key. Own types
    /// so the companion password-manager app on the same Mac does not collide; the phone path keeps that app's names.
    static let relayServiceType = "_gate425-relay._tcp"
    /// Remote-gate pairing service: plain TCP while a "Pair Mac…" window is open.
    static let relayPairingServiceType = "_gate425-pair._tcp"
    /// The TXT key carrying the Mac's stable identifier in the Bonjour record of both services:
    /// the session service, and every pairing window too, so a phone or a Mac
    /// client can tell a window of a Mac it already paired with. Display and filtering only, never
    /// trust: the paired ID comes from the sealed grant.
    static let macIDTXTKey = "mid"
    /// The TXT key naming the kind a pairing window accepts. Only a "Pair Mac…" window
    /// sets it (`mac-client`); a "Pair iPhone…" window carries none, which is how a phone skips the
    /// windows that are not meant for it.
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
    /// attempt (`PhoneApprovalCoordinator.pairingStepSeconds`), and the margin the initiator's cap
    /// keeps over the listener's after the initiator's own Match (``SASInitiatorCap``).
    static let listenerStepSeconds: TimeInterval = 10
    /// Owner-changeable limits. iPhones one Mac may pair with.
    static let maximumPairedApprovers = 5
    /// Macs one iPhone may pair with: the Approver app holds a list and refuses the
    /// next pairing at this count.
    static let maximumPairedMacs = 5
    /// Relays (remote Macs) one gate may pair with. Same number as the companion app's limit
    /// for paired network clients.
    static let maximumPairedRelays = 5
    /// Databases per Mac that may be enrolled for "Open with iPhone".
    static let maximumPhoneUnlockDatabases = 20
    /// `failure` value: the phone's keys are gone (Face ID re-enrolled); pair it again.
    static let failureKeyInvalidated = "key-invalidated"
}
