import Foundation

/// One request from the Mac for the phone owner's Face ID decision
///
///
/// The Mac builds it, encodes it once with ``canonicalBytes()``, stores those bytes in its
/// pending table and sends them. The phone decodes the bytes only to DISPLAY them and signs the
/// bytes it received, never a re-encoding (``ApprovalCrypto/signingPayload(canonical:verdict:)``).
struct ApprovalRequest: Equatable, Sendable {
    static let version: UInt8 = 1
    static let kindAgentGrant = "agent-grant"
    static let nonceLength = 32
    static let maximumStringBytes = 256
    static let maximumReasonBytes = 512
    /// The approval window, not the grant length: a verdict for an older request is worthless.
    static let maximumWindow: UInt64 = 120

    let kind: String
    let requestID: UUID
    let nonce: Data
    let macID: String
    let databaseName: String
    let requester: String
    let reason: String
    /// The grant length being approved; 0 when the database policy is not known yet.
    let ttlMinutes: UInt32
    /// Seconds since the Unix epoch, by the Mac's clock. The phone's clock is never trusted.
    let issuedAt: UInt64
    let expiresAt: UInt64

    enum InvalidRequest: Error, Equatable {
        case malformed(ApprovalCanonical.DecodingError)
        case unsupportedVersion(UInt8)
        case unsupportedKind
        case badNonce
        case badWindow
    }

    /// Builds a request for the Mac to send. Strings are truncated to their caps here, so a
    /// request that leaves the Mac always decodes on the phone. A fresh CSPRNG nonce per call.
    static func make(
        requestID: UUID = UUID(),
        macID: String,
        databaseName: String,
        requester: String,
        reason: String,
        ttlMinutes: UInt32,
        now: Date,
        window: UInt64 = maximumWindow,
        nonce: Data? = nil
    ) -> ApprovalRequest {
        precondition(window > 0 && window <= maximumWindow, "approval window out of range")
        let issuedAt = UInt64(max(0, now.timeIntervalSince1970.rounded(.down)))
        return ApprovalRequest(
            kind: kindAgentGrant,
            requestID: requestID,
            nonce: nonce ?? randomNonce(),
            macID: ApprovalCanonical.truncated(macID, maximumBytes: maximumStringBytes),
            databaseName: ApprovalCanonical.truncated(databaseName, maximumBytes: maximumStringBytes),
            requester: ApprovalCanonical.truncated(requester, maximumBytes: maximumStringBytes),
            reason: ApprovalCanonical.truncated(reason, maximumBytes: maximumReasonBytes),
            ttlMinutes: ttlMinutes,
            issuedAt: issuedAt,
            expiresAt: issuedAt + window
        )
    }

    static func randomNonce() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<nonceLength).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    /// Field order is the wire contract: v, kind, requestID, nonce, macID, databaseName,
    /// requester, reason, ttlMinutes, issuedAt, expiresAt. Any change is a new version.
    func canonicalBytes() -> Data {
        precondition(nonce.count == Self.nonceLength, "nonce must be 32 bytes")
        var writer = ApprovalCanonical.Writer()
        writer.field(Self.version)
        writer.field(kind)
        writer.field(Self.uuidBytes(requestID))
        writer.field(nonce)
        writer.field(macID)
        writer.field(databaseName)
        writer.field(requester)
        writer.field(reason)
        writer.field(ttlMinutes)
        writer.field(issuedAt)
        writer.field(expiresAt)
        return writer.bytes
    }

    init(canonical: Data) throws(InvalidRequest) {
        do {
            var reader = ApprovalCanonical.Reader(canonical)
            let version = try reader.uint8()
            guard version == Self.version else { throw InvalidRequest.unsupportedVersion(version) }
            kind = try reader.string(maximumBytes: Self.maximumStringBytes)
            guard kind == Self.kindAgentGrant else { throw InvalidRequest.unsupportedKind }
            requestID = Self.uuid(try reader.field(exactly: 16))
            nonce = try reader.field()
            guard nonce.count == Self.nonceLength else { throw InvalidRequest.badNonce }
            macID = try reader.string(maximumBytes: Self.maximumStringBytes)
            databaseName = try reader.string(maximumBytes: Self.maximumStringBytes)
            requester = try reader.string(maximumBytes: Self.maximumStringBytes)
            reason = try reader.string(maximumBytes: Self.maximumReasonBytes)
            ttlMinutes = try reader.uint32()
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
        guard expiresAt > issuedAt, expiresAt - issuedAt <= Self.maximumWindow else { throw .badWindow }
    }

    private init(
        kind: String, requestID: UUID, nonce: Data, macID: String, databaseName: String,
        requester: String, reason: String, ttlMinutes: UInt32, issuedAt: UInt64, expiresAt: UInt64
    ) {
        self.kind = kind
        self.requestID = requestID
        self.nonce = nonce
        self.macID = macID
        self.databaseName = databaseName
        self.requester = requester
        self.reason = reason
        self.ttlMinutes = ttlMinutes
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }

    static func uuidBytes(_ uuid: UUID) -> Data {
        withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }

    static func uuid(_ bytes: Data) -> UUID {
        let b = [UInt8](bytes)
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }
}
