import Foundation

/// One live agent grant as the phone may show it. Display only: no grant id (nothing
/// to replay), no file path, no secret. `mode` is ``ApprovalLiveGrants/readMode`` or
/// ``ApprovalLiveGrants/readWriteMode`` (`AgentGrantMode.rawValue`).
struct ApprovalLiveGrant: Codable, Equatable, Hashable, Sendable {
    var databaseName: String
    var clientName: String
    var mode: String
    var grantedAt: Date
    var expiresAt: Date
}

/// The live-grant snapshot on the Mac ↔ iPhone link.
///
/// An unknown `type` fails `ApprovalFraming.Decoder` (`.malformedEnvelope`) and
/// `ApprovalFramedConnection.receive` closes the link. The same gate as phone-initiated unlock
/// The Mac names ``feature`` in `hello.features`, the phone sends ``get()`` only then, and
/// the Mac sends ``snapshot(_:)`` only to a connection that asked. An older peer never sees the
/// new kind.
enum ApprovalLiveGrants {
    /// `hello.features` marker. A phone without it never sends ``get()``.
    static let feature = "passsumo.live-grants.v1"
    /// `AgentGrantMode.read` / `.readWrite` raw values. Anything else is dropped, not shown.
    static let readMode = "read"
    static let readWriteMode = "readWrite"
    /// Ceiling before the byte budget. Soonest expiry is kept (`activeGrants` order).
    static let maximumGrants = 32
    /// Half of ``ApprovalFraming/maximumFrameLength``. `JSONEncoder` writes `/` as `\/` and `"` as
    /// `\"`, so a name is sized as ``ApprovalUnlockAsk/sanitizedName(_:)`` (120 UTF-8 bytes, at
    /// most 240 of JSON) and the list stops before this.
    static var maximumFrameBytes: Int { ApprovalFraming.maximumFrameLength / 2 }

    static func macSupports(features: [String]?) -> Bool {
        features?.contains(feature) ?? false
    }

    static func isKnownMode(_ mode: String) -> Bool {
        mode == readMode || mode == readWriteMode
    }

    static func get() -> ApprovalEnvelope {
        ApprovalEnvelope(type: .liveGrantsGet)
    }

    /// Full snapshot. Names are sanitised, unknown modes dropped, and the list is cut so the
    /// encoded frame stays at or under ``maximumFrameBytes``. Empty is an empty array, so a phone
    /// that had grants clears them.
    static func snapshot(_ grants: [ApprovalLiveGrant]) -> ApprovalEnvelope {
        var kept: [ApprovalLiveGrant] = []
        // Unknown modes are dropped before the count and the byte budget, so they cannot push a
        // real grant past either cap.
        for grant in grants where isKnownMode(grant.mode) {
            if kept.count == maximumGrants { break }
            let sanitized = ApprovalLiveGrant(
                databaseName: ApprovalUnlockAsk.sanitizedName(grant.databaseName),
                clientName: ApprovalUnlockAsk.sanitizedName(grant.clientName),
                mode: grant.mode,
                grantedAt: grant.grantedAt,
                expiresAt: grant.expiresAt
            )
            var trial = ApprovalEnvelope(type: .liveGrants)
            trial.liveGrants = kept + [sanitized]
            guard let frame = try? ApprovalFraming.encode(trial), frame.count <= maximumFrameBytes else { break }
            kept.append(sanitized)
        }
        var envelope = ApprovalEnvelope(type: .liveGrants)
        envelope.liveGrants = kept
        return envelope
    }

    /// The list a `liveGrants` frame carries, or empty when the field is absent.
    static func grants(in envelope: ApprovalEnvelope) -> [ApprovalLiveGrant] {
        guard envelope.type == .liveGrants else { return [] }
        return envelope.liveGrants ?? []
    }
}
