import Foundation

/// Validated `args` of `repositories`: `owner`, optional `app`.
///
/// Lives in Shared like Infisical/Kubernetes args: `Gate425MCP` is in the CLI target, which does
/// not compile Broker. Throws `AgentCallError`. `reason` is top-level, not an arg.
struct ValidatedRepositoriesArguments: Sendable, Equatable {
    /// As given (case kept); the broker lowercases it.
    let owner: String
    /// Optional App selector: App id digits or catalog alias.
    let app: String?

    static let knownKeys: Set<String> = ["owner", "app"]
    /// Same ceiling as `ValidatedGitHubTokenArguments.maxAppSelectorCharacters`.
    static let maxAppSelectorCharacters = 100

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedRepositoriesArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; repositories takes owner, app.")
        }
        guard case .string(let owner)? = args["owner"], Self.isValidOwner(owner) else {
            throw Self.badRequest("owner must be a GitHub user or organization login.")
        }
        return ValidatedRepositoriesArguments(
            owner: owner,
            app: try parseApp(args["app"])
        )
    }

    /// Args to put back on the wire after MCP validation (no `reason`).
    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = ["owner": .string(owner)]
        if let app {
            object["app"] = .string(app)
        }
        return object
    }

    private static func parseApp(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, trimmed.count <= maxAppSelectorCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest(
                    "app must be a GitHub App id (digits) or the alias catalog shows; call catalog for configured Apps."
                )
            }
            return trimmed
        default:
            throw Self.badRequest(
                "app must be a GitHub App id (digits) or the alias catalog shows; call catalog for configured Apps."
            )
        }
    }

    /// GitHub login: 1–39 of `[A-Za-z0-9-]`, not starting with `-`.
    static func isValidOwner(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...39).contains(bytes.count), bytes.first != UInt8(ascii: "-") else { return false }
        return bytes.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0)
                || $0 == UInt8(ascii: "-")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}
