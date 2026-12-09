import Foundation

/// Outcome of one agent call the mini forwarded to the gate. In-memory for this app run.
enum RelayCallOutcome: Equatable, Sendable {
    case served
    case denied
    case gateUnreachable
    case error

    /// Maps the gate's answer error code onto a row badge. Success → ``served``.
    static func from(errorCode: AgentErrorCode?) -> RelayCallOutcome {
        guard let errorCode else { return .served }
        switch errorCode {
        case .denied: return .denied
        case .gateUnreachable: return .gateUnreachable
        default: return .error
        }
    }
}

/// One forwarded agent request while waiting or after it finished. Cap of recent rows is
/// on the coordinator; this type is the row payload only.
struct RelayForwardedCall: Identifiable, Equatable, Sendable {
    let id: String
    let clientLabel: String
    let providerLabel: String
    let op: String
    let summary: String
    let reason: String?
    let startedAt: Date
    var outcome: RelayCallOutcome?
    var endedAt: Date?

    var isWaiting: Bool { outcome == nil }
}

/// One live grant the gate holds for this relay Mac. Parsed from `host_status` JSON.
/// Tier is omitted: `GrantSummary` / status JSON do not carry login vs elevation.
struct RelayHostGrantRow: Identifiable, Equatable, Sendable {
    let id: UUID
    let provider: AuditProvider
    let callerClassLabel: String
    let ownerOrIdentity: String
    let expiresAt: Date
}
