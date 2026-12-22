import Foundation

/// The validated `args` of `infisical_token`: `identity?`, `ttl_seconds?` (legacy `ttl_hours?`).
///
/// Lives in Shared, not Broker: `Gate425MCP.swift` is compiled into the CLI target, which does
/// not compile Broker (`BrokerFailure` stays there). Throws `AgentCallError` so MCP can refuse
/// before the channel and the app handler can map the code back onto the wire.
///
/// `reason` is the request's top-level field, not an arg. MCP `delivery` is stripped before
/// parse. An argument this build does not know is refused rather than ignored. `identity` is a
/// catalog id or display name; empty is the same as omitted. The broker resolves it.
struct ValidatedInfisicalTokenArguments: Sendable, Equatable {
    /// Trimmed selector, or nil when omitted or blank.
    let identity: String?
    let ttlSeconds: Int?
    var ttlHours: Int? { ttlSeconds.map { ($0 + 3_599) / 3_600 } }

    static let knownKeys: Set<String> = ["identity", "ttl_seconds", "ttl_hours"]
    static let maxIdentityCharacters = 512
    /// Same ceiling as `ValidatedGitHubTokenArguments.maxTTLHours` (Broker is not linked here).
    static let maxTTLSeconds = 24 * 365 * 3_600

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedInfisicalTokenArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; infisical_token takes identity, ttl_seconds (legacy ttl_hours is accepted).")
        }
        let duration = try parseDuration(args["ttl_seconds"], legacyHours: args["ttl_hours"])
        return ValidatedInfisicalTokenArguments(
            identity: try parseIdentity(args["identity"]),
            ttlSeconds: duration
        )
    }

    /// Args to put back on the wire after MCP validation (no `reason`, no `delivery`).
    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [:]
        if let identity {
            object["identity"] = .string(identity)
        }
        if let ttlSeconds {
            object["ttl_seconds"] = .number(Double(ttlSeconds))
        }
        return object
    }

    private static func parseIdentity(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard trimmed.count <= maxIdentityCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("identity must be a catalog id or display name; call catalog.")
            }
            return trimmed
        default:
            throw Self.badRequest("identity must be a catalog id or display name; call catalog.")
        }
    }

    private static func parseDuration(_ value: AgentJSON?, legacyHours: AgentJSON?) throws(AgentCallError) -> Int? {
        if value != nil && legacyHours != nil { throw Self.badRequest("Pass ttl_seconds or legacy ttl_hours, not both.") }
        if let legacyHours {
            let hours = try parseLegacyHours(legacyHours)
            return hours.map { $0 * 3_600 }
        }
        switch value {
        case nil, .null?:
            return nil
        case .number(let seconds)? where seconds.isFinite && seconds.rounded() == seconds
            && seconds >= 1 && seconds <= Double(maxTTLSeconds):
            return Int(seconds)
        default:
            throw Self.badRequest("ttl_seconds must be a whole number of seconds, at least 1.")
        }
    }

    private static func parseLegacyHours(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?: return nil
        case .number(let hours)? where hours.isFinite && hours.rounded() == hours && hours >= 1 && hours <= 24 * 365:
            return Int(hours)
        default: throw Self.badRequest("ttl_hours must be a whole number of hours, at least 1.")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}
