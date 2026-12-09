import Foundation

/// Persisted `events.outcome` values. Served rows default to ``served``; refusals
/// written from the broker use the three non-served cases.
enum HistoryOutcome: String, Sendable, Equatable {
    case served
    case denied
    case timedOut
    case failed

    /// Maps a recent-request served-how onto a history outcome. Served variants → ``served``.
    static func from(servedHow: RecentRequestServedHow) -> HistoryOutcome {
        switch servedHow {
        case .denied: return .denied
        case .timedOut: return .timedOut
        case .failed: return .failed
        case .approvedByPerson, .servedUnderExistingGrant, .tokenReusedFromCache:
            return .served
        }
    }
}
