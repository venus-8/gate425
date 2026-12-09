import Foundation

/// Errors from the R2 store / credential hand-out. No network path, so no `upstream`.
enum R2ProviderError: Error, Equatable, Sendable {
    case malformedResponse(String)
    case grantEnded
    /// Kept for wire mapping; HS256 minting was withdrawn.
    case signingFailed(String)

    var wireCode: AgentErrorCode {
        switch self {
        case .malformedResponse, .signingFailed: return .internalError
        case .grantEnded: return .internalError
        }
    }
}
