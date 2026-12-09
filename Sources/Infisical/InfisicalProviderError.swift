import Foundation

/// Failures from Infisical Universal Auth login / revoke and the per-grant minter.
///
/// `upstream` maps to wire `upstream_error` (status + Infisical's `message`; never the request
/// body). `redirectRefused` is a 3xx that was not followed.
enum InfisicalProviderError: Error, Equatable, Sendable {
    /// Infisical answered non-2xx. Carries the HTTP status and Infisical's `message` field.
    case upstream(status: Int, message: String)
    /// The response body was not the JSON shape this build expects.
    case malformedResponse(String)
    /// A 3xx was returned; the redirect target is never requested.
    case redirectRefused(status: Int)
    /// `token()` after `endGrant()`.
    case grantEnded

    var code: AgentErrorCode {
        switch self {
        case .upstream, .redirectRefused: .upstreamError
        case .malformedResponse: .internalError
        case .grantEnded: .denied
        }
    }

    var message: String {
        switch self {
        case .upstream(let status, let message):
            return message.isEmpty ? "Infisical HTTP \(status)" : "Infisical HTTP \(status): \(message)"
        case .malformedResponse(let detail):
            return detail
        case .redirectRefused(let status):
            return "Infisical HTTP \(status): redirect refused"
        case .grantEnded:
            return "Infisical grant has ended"
        }
    }
}
