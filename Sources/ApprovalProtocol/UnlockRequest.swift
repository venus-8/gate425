import Foundation

/// A request from the Mac to unlock one locked database with the phone's Face ID
/// Same rules as ``ApprovalRequest``:
/// Mac encodes it once, keeps those bytes in its pending table and sends them; the phone decodes
/// them only to display and to read the public inputs of the key derivation, and signs the bytes
/// it RECEIVED.
///
/// Nothing in here is secret. The enrollment public key and salt are public inputs of the KEK
/// derivation (useless without the phone's Secure Enclave key), and the response key is a fresh
/// public key whose private half never leaves this request on the Mac.
struct UnlockRequest: Equatable, Sendable {
    /// 2: `requester` and `reason` moved from the unsigned envelope
    /// into these bytes, so the signature and the binding code cover what the phone displays.
    /// Version 1 (no such fields) is refused.
    static let version: UInt8 = 2
    static let kind = "unlock"
    static let saltLength = 32
    /// P-256 public keys are x963 uncompressed: `0x04 || X || Y`.
    static let publicKeyLength = 65

    let requestID: UUID
    let nonce: Data
    let macID: String
    let databaseName: String
    /// Who asked (an agent-initiated unlock names the agent), display text; empty
    /// an unlock the person started on the Mac. Inside the signed bytes.
    let requester: String
    /// The agent's reason, display text, may be empty. Inside the signed bytes.
    let reason: String
    /// The database's stable identifier (`VaultKeyIdentifier.rawValue`, the UUID in
    /// `Meta/CustomData`). An input of the KEK derivation, so an enrollment for one database can
    /// never produce the key of another.
    let databaseID: String
    /// The phone this enrollment belongs to. The phone refuses a request naming another approver.
    let approverID: UUID
    /// `E.pub` from the enrollment (x963).
    let enrollmentPublicKey: Data
    let salt: Data
    /// `R.pub`, fresh per request (x963). The phone encrypts the KEK to it.
    let responsePublicKey: Data
    let issuedAt: UInt64
    let expiresAt: UInt64

    enum InvalidRequest: Error, Equatable {
        case malformed(ApprovalCanonical.DecodingError)
        case unsupportedVersion(UInt8)
        case unsupportedKind
        case badNonce
        case badKey
        case badSalt
        case badWindow
    }

    static func make(
        requestID: UUID = UUID(),
        macID: String,
        databaseName: String,
        requester: String = "",
        reason: String = "",
        databaseID: String,
        approverID: UUID,
        enrollmentPublicKey: Data,
        salt: Data,
        responsePublicKey: Data,
        now: Date,
        window: UInt64 = ApprovalRequest.maximumWindow,
        nonce: Data? = nil
    ) -> UnlockRequest {
        precondition(window > 0 && window <= ApprovalRequest.maximumWindow, "approval window out of range")
        let issuedAt = UInt64(max(0, now.timeIntervalSince1970.rounded(.down)))
        let cap = ApprovalRequest.maximumStringBytes
        return UnlockRequest(
            requestID: requestID,
            nonce: nonce ?? ApprovalRequest.randomNonce(),
            macID: ApprovalCanonical.truncated(macID, maximumBytes: cap),
            databaseName: ApprovalCanonical.truncated(databaseName, maximumBytes: cap),
            requester: ApprovalCanonical.truncated(requester, maximumBytes: cap),
            reason: ApprovalCanonical.truncated(reason, maximumBytes: ApprovalRequest.maximumReasonBytes),
            // Never truncated: a cut identifier would silently derive a different KEK. A database
            // ID is a 36-character UUID string; anything longer is a programming error.
            databaseID: databaseID,
            approverID: approverID,
            enrollmentPublicKey: enrollmentPublicKey,
            salt: salt,
            responsePublicKey: responsePublicKey,
            issuedAt: issuedAt,
            expiresAt: issuedAt + window
        )
    }

    /// Field order is the wire contract: v (2), kind, requestID, nonce, macID, databaseName,
    /// requester, reason, databaseID, approverID, enrollmentPublicKey, salt, responsePublicKey,
    /// issuedAt, expiresAt.
    /// The first two fields are the same as an agent-grant request's, so a decoder can dispatch
    /// on `kind`; any change is a new version.
    func canonicalBytes() -> Data {
        precondition(nonce.count == ApprovalRequest.nonceLength, "nonce must be 32 bytes")
        precondition(databaseID.utf8.count <= ApprovalRequest.maximumStringBytes, "database ID too long")
        precondition(enrollmentPublicKey.count == Self.publicKeyLength, "enrollment key must be x963")
        precondition(responsePublicKey.count == Self.publicKeyLength, "response key must be x963")
        precondition(salt.count == Self.saltLength, "salt must be 32 bytes")
        var writer = ApprovalCanonical.Writer()
        writer.field(Self.version)
        writer.field(Self.kind)
        writer.field(ApprovalRequest.uuidBytes(requestID))
        writer.field(nonce)
        writer.field(macID)
        writer.field(databaseName)
        writer.field(requester)
        writer.field(reason)
        writer.field(databaseID)
        writer.field(ApprovalRequest.uuidBytes(approverID))
        writer.field(enrollmentPublicKey)
        writer.field(salt)
        writer.field(responsePublicKey)
        writer.field(issuedAt)
        writer.field(expiresAt)
        return writer.bytes
    }

    init(canonical: Data) throws(InvalidRequest) {
        let cap = ApprovalRequest.maximumStringBytes
        do {
            var reader = ApprovalCanonical.Reader(canonical)
            let version = try reader.uint8()
            guard version == Self.version else { throw InvalidRequest.unsupportedVersion(version) }
            guard try reader.string(maximumBytes: cap) == Self.kind else { throw InvalidRequest.unsupportedKind }
            requestID = ApprovalRequest.uuid(try reader.field(exactly: 16))
            nonce = try reader.field()
            guard nonce.count == ApprovalRequest.nonceLength else { throw InvalidRequest.badNonce }
            macID = try reader.string(maximumBytes: cap)
            databaseName = try reader.string(maximumBytes: cap)
            requester = try reader.string(maximumBytes: cap)
            reason = try reader.string(maximumBytes: ApprovalRequest.maximumReasonBytes)
            databaseID = try reader.string(maximumBytes: cap)
            approverID = ApprovalRequest.uuid(try reader.field(exactly: 16))
            enrollmentPublicKey = try reader.field()
            salt = try reader.field()
            responsePublicKey = try reader.field()
            issuedAt = try reader.uint64()
            expiresAt = try reader.uint64()
            try reader.finish()
        } catch let error as InvalidRequest {
            throw error
        } catch let error as ApprovalCanonical.DecodingError {
            throw .malformed(error)
        } catch {
            throw .malformed(.truncated)
        }
        guard enrollmentPublicKey.count == Self.publicKeyLength, enrollmentPublicKey.first == 0x04,
              responsePublicKey.count == Self.publicKeyLength, responsePublicKey.first == 0x04
        else { throw .badKey }
        guard salt.count == Self.saltLength else { throw .badSalt }
        guard expiresAt > issuedAt, expiresAt - issuedAt <= ApprovalRequest.maximumWindow else { throw .badWindow }
    }

    private init(
        requestID: UUID, nonce: Data, macID: String, databaseName: String, requester: String, reason: String,
        databaseID: String,
        approverID: UUID, enrollmentPublicKey: Data, salt: Data, responsePublicKey: Data,
        issuedAt: UInt64, expiresAt: UInt64
    ) {
        self.requestID = requestID
        self.nonce = nonce
        self.macID = macID
        self.databaseName = databaseName
        self.requester = requester
        self.reason = reason
        self.databaseID = databaseID
        self.approverID = approverID
        self.enrollmentPublicKey = enrollmentPublicKey
        self.salt = salt
        self.responsePublicKey = responsePublicKey
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }
}

/// What a phone received in a `request` frame: the canonical bytes decide which kind it is.
enum IncomingApprovalRequest: Equatable, Sendable {
    case agentGrant(ApprovalRequest)
    case unlock(UnlockRequest)

    /// `nil` for bytes that decode as neither kind; the phone ignores such a frame.
    init?(canonical: Data) {
        if let request = try? ApprovalRequest(canonical: canonical) {
            self = .agentGrant(request)
        } else if let request = try? UnlockRequest(canonical: canonical) {
            self = .unlock(request)
        } else {
            return nil
        }
    }

    var requestID: UUID {
        switch self {
        case .agentGrant(let request): request.requestID
        case .unlock(let request): request.requestID
        }
    }

    var macID: String {
        switch self {
        case .agentGrant(let request): request.macID
        case .unlock(let request): request.macID
        }
    }

    var expiresAt: UInt64 {
        switch self {
        case .agentGrant(let request): request.expiresAt
        case .unlock(let request): request.expiresAt
        }
    }
}
