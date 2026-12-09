import Foundation

/// The validated `args` of `infisical_token`: `identity?`, `ttl_hours?`.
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
    let ttlHours: Int?

    static let knownKeys: Set<String> = ["identity", "ttl_hours"]
    static let maxIdentityCharacters = 512
    /// Same ceiling as `ValidatedGitHubTokenArguments.maxTTLHours` (Broker is not linked here).
    static let maxTTLHours = 24 * 365

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedInfisicalTokenArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; infisical_token takes identity, ttl_hours.")
        }
        return ValidatedInfisicalTokenArguments(
            identity: try parseIdentity(args["identity"]),
            ttlHours: try parseTTL(args["ttl_hours"])
        )
    }

    /// Args to put back on the wire after MCP validation (no `reason`, no `delivery`).
    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [:]
        if let identity {
            object["identity"] = .string(identity)
        }
        if let ttlHours {
            object["ttl_hours"] = .number(Double(ttlHours))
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

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}
