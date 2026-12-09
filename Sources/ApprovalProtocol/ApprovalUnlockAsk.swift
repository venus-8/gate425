import Foundation

/// One database the Mac offers a connected phone to unlock:
/// a locked open tab whose unlock record for THIS phone is current. Display data plus the stable
/// ID the phone names in its `unlockAsk`; nothing in it is secret or authorises anything.
struct ApprovalUnlockTarget: Codable, Equatable, Hashable, Sendable {
    /// The database's stable ID (`Meta/CustomData`, D4), the same ID its unlock record is filed under.
    var databaseID: UUID
    /// Display text: control characters stripped, at most ``ApprovalUnlockAsk/maximumNameBytes``
    /// UTF-8 bytes (``ApprovalUnlockAsk/sanitizedName(_:)``).
    var name: String
}

/// Why the Mac refused an `unlockAsk` (`unlockAskFailure.failure`). The raw value is the wire and
/// log string; the phone shows the Mac's own `macMessage`, never a text of its own for these.
enum ApprovalUnlockAskFailure: String, Codable, Sendable, CaseIterable {
    /// The database is not in this phone's list now (unlocked, closed, no current record for it).
    case notOffered
    /// Another unlock of it is out, this phone already has an ask in flight, or it asked again
    /// within ``ApprovalUnlockAsk/minimumAskInterval``.
    case busy
    /// The Mac could not start the unlock for a reason of its own.
    case macFault
}

/// The phone-initiated unlock contract: "ask, then the usual request". The phone pulls
/// the list (`unlockTargetsGet`), asks for one database (`unlockAsk`), and the Mac answers either
/// with a refusal (`unlockAskFailure`) or with today's signed `UnlockRequest` aimed at that phone
/// only (section 9), which the phone recognises and opens Face ID for at once
///
enum ApprovalUnlockAsk {
    /// The capability a Mac puts in `hello.features` while it serves phones and its iPhone switch
    /// is on. A phone sends none of the new kinds to a Mac without it (an older Mac would fail the
    /// decode and close the link), and a Mac sends `unlockTargets` only to a connection that asked.
    static let feature = "passsumo.phone-unlock-ask.v1"
    /// At most this many targets in one list: the limit of databases a Mac may enrol.
    static let maximumTargets = ApprovalPairing.maximumPhoneUnlockDatabases
    /// A target's name cap, as Wi-Fi sync names.
    static let maximumNameBytes = 120
    /// The Mac refuses a phone's next ask within this long of its previous one (`busy`).
    static let minimumAskInterval: TimeInterval = 2
    /// The phone treats an unlock request as the answer to its ask only within this long.
    static let answerWindow: TimeInterval = 10

    /// Whether a Mac's `hello.features` offers phone-initiated unlock.
    static func macSupportsAsk(features: [String]?) -> Bool {
        features?.contains(feature) ?? false
    }

    /// Display text for the wire: control and format characters dropped, trimmed, at most
    /// ``maximumNameBytes`` UTF-8 bytes on a character boundary. JSON at most doubles an ASCII byte
    /// (`/` is written `\/`), so a name costs at most 240 bytes in a frame.
    static func sanitizedName(_ raw: String) -> String {
        let cleaned = String(String.UnicodeScalarView(raw.unicodeScalars.filter { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: false
            default: true
            }
        })).trimmingCharacters(in: .whitespacesAndNewlines)
        var result = ""
        var bytes = 0
        for character in cleaned {
            let size = String(character).utf8.count
            guard bytes + size <= maximumNameBytes else { break }
            bytes += size
            result.append(character)
        }
        return result
    }

    // MARK: - Envelopes

    static func targetsGet() -> ApprovalEnvelope {
        ApprovalEnvelope(type: .unlockTargetsGet)
    }

    /// The list frame: at most ``maximumTargets`` entries, each name sanitised. A name that is
    /// empty after sanitising is sent as is (empty); the phone shows a placeholder.
    static func targets(_ targets: [ApprovalUnlockTarget]) -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .unlockTargets)
        envelope.unlockTargets = targets.prefix(maximumTargets).map {
            ApprovalUnlockTarget(databaseID: $0.databaseID, name: sanitizedName($0.name))
        }
        return envelope
    }

    static func ask(askID: UUID, databaseID: UUID) -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .unlockAsk)
        envelope.askID = askID
        envelope.databaseID = databaseID
        return envelope
    }

    static func failure(askID: UUID, reason: ApprovalUnlockAskFailure, macMessage: String?) -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .unlockAskFailure)
        envelope.askID = askID
        envelope.failure = reason.rawValue
        envelope.macMessage = ApprovalMacMessage.sanitized(macMessage)
        return envelope
    }
}
