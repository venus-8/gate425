import Foundation

/// Failures from installation lookup and token minting.
///
/// `upstream` maps to the wire code `upstream_error` (status + GitHub's `message`).
/// `notInstalled` is distinct: both `/users/{o}/installation` and `/orgs/{o}/installation`
/// returned 404.
enum GitHubProviderError: Error, Equatable, Sendable {
    /// The App is not installed on this user or org. `app` is a display label (alias or App id)
    /// when the caller named one App; otherwise nil and the message stays generic.
    case notInstalled(owner: String, app: String? = nil)
    /// GitHub answered non-2xx. Carries the HTTP status and GitHub's `message` field.
    case upstream(status: Int, message: String)
    /// The response body was not the JSON shape this build expects.
    case malformedResponse(String)
    /// `installationToken` after `drainEndedGrant` / `endGrant`, or a mint whose `store` saw ended.
    case grantEnded
    /// GitHub minted a token that cannot satisfy the caller's requested minimum lifetime.
    case minimumRemainingLifetimeNotMet(minutes: Int)

    /// Wire / CLI vocabulary for this failure. Broker maps through this.
    var code: AgentErrorCode {
        switch self {
        case .notInstalled: .appNotInstalled
        case .upstream: .upstreamError
        case .malformedResponse: .internalError
        case .grantEnded: .denied
        case .minimumRemainingLifetimeNotMet: .upstreamError
        }
    }

    var message: String {
        switch self {
        case .notInstalled(let owner, let app):
            if let app, !app.isEmpty {
                return "GitHub App \(app) is not installed on \(owner)"
            }
            return "GitHub App is not installed on \(owner)"
        case .upstream(let status, let message):
            return message.isEmpty ? "GitHub HTTP \(status)" : "GitHub HTTP \(status): \(message)"
        case .malformedResponse(let detail):
            return detail
        case .grantEnded:
            return "GitHub grant has ended"
        case .minimumRemainingLifetimeNotMet(let minutes):
            return "GitHub issued a token with less than the requested \(minutes) minutes remaining. Retry without min_remaining_minutes or use a shorter minimum."
        }
    }
}
