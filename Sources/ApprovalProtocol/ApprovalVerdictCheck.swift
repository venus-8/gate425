import Foundation

/// A phone the Mac has paired. The keys and the trust key matter
/// for security; the name is display text the phone chose.
struct PairedApprover: Equatable, Sendable, Codable {
    let approverID: UUID
    let deviceName: String
    /// P-256, x963 uncompressed (65 bytes), from the phone's Secure Enclave key.
    let publicKeyX963: Data
    let pairedAt: Date
    /// P-256 key-agreement public key (x963) for unlocking a locked database. `nil` for a phone
    /// paired before unlock existed: it must be paired again to unlock.
    var agreementPublicKeyX963: Data? = nil
    /// The 32-byte per-pair trust key from the PIN-authenticated pairing: the TLS-PSK
    /// secret of this phone's session and the key of its `attach` proof. A SECRET; never logged.
    /// `nil` for a phone paired: it cannot connect and must be paired again
    /// ("Needs re-pairing" in Settings; never deleted automatically).
    var trustKey: Data? = nil

    /// Paired with the older protocol: kept, shown, but unusable until re-paired.
    var needsRepairing: Bool { trustKey == nil }
}

/// A verdict as it arrived from the wire, still untrusted.
struct ApprovalVerdictMessage: Equatable, Sendable {
    let requestID: UUID
    let decision: ApprovalDecision
    let approverID: UUID
    /// X9.62 DER. May be absent on a deny, never on an approve that is to count.
    let signature: Data?
    /// Unlock only: `field(T.pub) || field(sealed KEK)`, covered by the signature.
    var response: Data? = nil
}

/// The Mac's table of requests it has sent and not yet settled, and the one place a verdict is
/// judged. In memory only: a restart expires every outstanding request.
///
/// Main-actor isolated because the broker and its verifiers are; the steps below must not
/// interleave with another verdict for the same request (single use).
@MainActor
final class ApprovalPendingTable {
    enum Outcome: Equatable, Sendable {
        /// A valid, signed approval by a paired approver, inside the window. The only success.
        case approved(approverID: UUID)
        /// The phone said no. Safe whether or not it was signed.
        case denied
        /// Unknown or already-settled request, expired, unknown approver, bad or missing
        /// signature. Treated by the caller exactly like a deny.
        case rejected(Reason)
    }

    enum Reason: Equatable, Sendable {
        case unknownRequest
        case expired
        case unknownApprover
        case badSignature
        /// An unlock verdict from a phone other than the one the enrollment belongs to.
        case wrongApprover
    }

    private enum Kind {
        case agentGrant
        /// Only this approver's signature counts, and only over the response it carried.
        case unlock(approverID: UUID)
    }

    private struct Entry {
        let canonical: Data
        let expiresAt: UInt64
        let kind: Kind
    }

    private var entries: [UUID: Entry] = [:]

    init() {}

    /// Encodes `request` ONCE and keeps those bytes; returns them for sending. The Mac never
    /// re-encodes a request to check a verdict.
    func register(_ request: ApprovalRequest) -> Data {
        let canonical = request.canonicalBytes()
        entries[request.requestID] = Entry(canonical: canonical, expiresAt: request.expiresAt, kind: .agentGrant)
        return canonical
    }

    /// The same for an unlock request: stored once, judged against its own approver only.
    func register(_ request: UnlockRequest) -> Data {
        let canonical = request.canonicalBytes()
        entries[request.requestID] = Entry(
            canonical: canonical, expiresAt: request.expiresAt, kind: .unlock(approverID: request.approverID)
        )
        return canonical
    }

    /// The Mac gave up on a request (local check won, prompt closed, cancel()).
    func withdraw(_ requestID: UUID) {
        entries[requestID] = nil
    }

    /// The signed `expiresAt` of a request still in the table, for the answer-window acknowledgement.
    func expiresAt(of requestID: UUID) -> UInt64? {
        entries[requestID]?.expiresAt
    }

    var pendingCount: Int { entries.count }

    /// Judges one verdict, in the fixed protocol order, failing closed at every
    /// step. The entry is consumed BEFORE any signature work, so a second verdict for the same
    /// request — concurrent or replayed — finds nothing.
    func settle(
        _ verdict: ApprovalVerdictMessage,
        approvers: [PairedApprover],
        now: Date
    ) -> Outcome {
        guard let entry = entries.removeValue(forKey: verdict.requestID) else {
            return .rejected(.unknownRequest)
        }
        let nowSeconds = UInt64(max(0, now.timeIntervalSince1970.rounded(.down)))
        guard nowSeconds <= entry.expiresAt else { return .rejected(.expired) }

        if verdict.decision == .deny {
            // A deny needs no proof: the worst a forged deny can do is what the person could do
            // by pressing Deny on the Mac.
            return .denied
        }

        guard let approver = approvers.first(where: { $0.approverID == verdict.approverID }) else {
            return .rejected(.unknownApprover)
        }
        guard let signature = verdict.signature else { return .rejected(.badSignature) }
        switch entry.kind {
        case .agentGrant:
            guard ApprovalCrypto.isValid(
                signature: signature,
                publicKeyX963: approver.publicKeyX963,
                canonical: entry.canonical,
                decision: .approve
            ) else { return .rejected(.badSignature) }
        case .unlock(let expected):
            guard approver.approverID == expected else { return .rejected(.wrongApprover) }
            guard let response = verdict.response,
                  PhoneUnlockCrypto.isValidUnlockSignature(
                      signature: signature,
                      publicKeyX963: approver.publicKeyX963,
                      canonical: entry.canonical,
                      response: response
                  )
            else { return .rejected(.badSignature) }
        }
        return .approved(approverID: approver.approverID)
    }
}
