import Foundation

/// The validated `args` of `kubernetes_token`: `cluster?`, `ttl_hours?`, `expiration_seconds?`.
///
/// Lives in Shared, not Broker: `Gate425MCP.swift` is compiled into the CLI target, which does
/// not compile Broker. Throws `AgentCallError` so MCP can refuse before the channel.
///
/// `reason` is the request's top-level field, not an arg. MCP `delivery` is stripped before
/// parse. An argument this build does not know is refused rather than ignored. `cluster` is a
/// catalog id or alias; empty is the same as omitted. The broker resolves it.
struct ValidatedKubernetesTokenArguments: Sendable, Equatable {
    /// Trimmed selector, or nil when omitted or blank.
    let cluster: String?
    let ttlHours: Int?
    /// Requested TokenRequest lifetime in seconds, before the grant clamp. Nil → 3600.
    let expirationSeconds: Int?

    static let knownKeys: Set<String> = ["cluster", "ttl_hours", "expiration_seconds"]
    static let maxClusterCharacters = 512
    /// Same ceiling as `ValidatedGitHubTokenArguments.maxTTLHours` (Broker is not linked here).
    static let maxTTLHours = 24 * 365
    /// Apiserver floor; a request below this is `bad_request` before the API.
    static let minimumExpirationSeconds = 600
    static let maxExpirationSeconds = 24 * 3600 * 365

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedKubernetesTokenArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest(
                "Unknown argument; kubernetes_token takes cluster, ttl_hours, expiration_seconds."
            )
        }
        return ValidatedKubernetesTokenArguments(
            cluster: try parseCluster(args["cluster"]),
            ttlHours: try parseTTL(args["ttl_hours"]),
            expirationSeconds: try parseExpirationSeconds(args["expiration_seconds"])
        )
    }

    /// Args to put back on the wire after MCP validation (no `reason`, no `delivery`).
    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [:]
        if let cluster {
            object["cluster"] = .string(cluster)
        }
        if let ttlHours {
            object["ttl_hours"] = .number(Double(ttlHours))
        }
        if let expirationSeconds {
            object["expiration_seconds"] = .number(Double(expirationSeconds))
        }
        return object
    }

    private static func parseCluster(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard trimmed.count <= maxClusterCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("cluster must be a catalog id or alias; call catalog.")
            }
            return trimmed
        default:
            throw Self.badRequest("cluster must be a catalog id or alias; call catalog.")
        }
    }

    private static func parseTTL(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?:
            return nil
        case .number(let hours)? where hours.isFinite && hours.rounded() == hours
            && hours >= 1 && hours <= Double(maxTTLHours):
            return Int(hours)
        default:
            throw Self.badRequest("ttl_hours must be a whole number of hours, at least 1.")
        }
    }

    private static func parseExpirationSeconds(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?:
            return nil
        case .number(let seconds)? where seconds.isFinite && seconds.rounded() == seconds
            && seconds >= Double(minimumExpirationSeconds)
            && seconds <= Double(maxExpirationSeconds):
            return Int(seconds)
        case .number(let seconds)? where seconds.isFinite && seconds.rounded() == seconds
            && seconds < Double(minimumExpirationSeconds):
            throw Self.badRequest("expiration_seconds must be at least 600")
        default:
            throw Self.badRequest(
                "expiration_seconds must be a whole number of seconds, at least 600."
            )
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}
