import Foundation

/// Failures from the TokenRequest client and the per-grant minter.
///
/// No new wire codes: `upstream` and `redirectRefused` are `upstream_error`,
/// `badRequest` is `bad_request`, `grantEnded` is `denied`. Messages never carry the master
/// key, the master token, or the minted ServiceAccount token.
enum KubernetesProviderError: Error, Equatable, Sendable {
    /// The API server answered non-2xx, or returned a token outside the accepted expiry window.
    case upstream(status: Int, message: String)
    /// The response or the stored blob was not the shape this build expects.
    case malformedResponse(String)
    /// A 3xx was returned; the redirect target is never requested.
    case redirectRefused(status: Int)
    /// `token()` after `endGrant()`, or a mint that finished after `endGrant` started.
    case grantEnded
    /// `expiration_seconds` below 600, or the lifetime clamped to the grant is below 600 and
    /// no cached token is left to serve.
    case badRequest(String)
    /// Unsigned build: the data-protection keychain needs the keychain-access-groups entitlement.
    case missingEntitlement
    /// `SecItem` refused to install or find the client identity. The status is an OSStatus, not key material.
    case clientIdentity(OSStatus)

    static let expiredToken = Self.upstream(status: 200, message: "token expirationTimestamp is already expired")

    var code: AgentErrorCode {
        switch self {
        case .upstream, .redirectRefused: .upstreamError
        case .malformedResponse, .missingEntitlement, .clientIdentity: .internalError
        case .grantEnded: .denied
        case .badRequest: .badRequest
        }
    }

    var message: String {
        switch self {
        case .upstream(let status, let message):
            return message.isEmpty ? "Kubernetes HTTP \(status)" : "Kubernetes HTTP \(status): \(message)"
        case .malformedResponse(let detail):
            return detail
        case .redirectRefused(let status):
            return "Kubernetes HTTP \(status): redirect refused"
        case .grantEnded:
            return "Kubernetes grant has ended"
        case .badRequest(let detail):
            return detail
        case .missingEntitlement:
            return "Kubernetes client certificate needs the keychain entitlement"
        case .clientIdentity(let status):
            return "Kubernetes client certificate could not be installed (\(status))"
        }
    }
}
