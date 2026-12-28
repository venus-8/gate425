import Foundation

/// Parsed `gate425 github-token` argv, and the shared builder for the wire `github_token` op
/// (CLI and MCP). Pure: no I/O.
struct GitHubTokenInvocation: Equatable, Sendable {
    var owner: String
    var repo: String?
    /// Bare repository names when the caller asked for several; mutually exclusive with `repo`.
    var repos: [String]?
    var permissions: [String: String]
    var ttlSeconds: Int? = nil
    /// Optional App selector for MCP: GitHub App id or catalog alias. CLI leaves this nil.
    var app: String?
    /// MCP-only minimum remaining token lifetime; does not change the grant lifetime.
    var minRemainingMinutes: Int? = nil
    var reason: String
}

struct GitHubTokenUsageError: Error, Equatable, Sendable {
    var message: String
}

/// MCP-only task presets for `github_token`. Names and levels match `policy/gate425.cue`
/// and GitHub App permission names (`contents`, `pull_requests`, `issues` → read|write).
enum GitHubTokenPreset: String, CaseIterable, Sendable {
    case readRepo = "read_repo"
    case openPR = "open_pr"
    case manageIssues = "manage_issues"

    /// Minimal permission set this preset expands to.
    var permissions: [String: String] {
        switch self {
        case .readRepo:
            ["contents": "read"]
        case .openPR:
            ["contents": "write", "pull_requests": "write"]
        case .manageIssues:
            ["issues": "write"]
        }
    }

    static var knownNames: [String] { allCases.map(\.rawValue) }
}

/// argv → `GitHubTokenInvocation`, and MCP/CLI args → `AgentRequest`.
enum GitHubTokenArguments {
    /// Upper bound for the MCP/wire `repos` array (broker validates the same ceiling).
    static let maxRepos = 10
    static let maxTTLSeconds = 24 * 365 * 3_600
    static let minRemainingMinutesRange = 1...59

    static func parseMinRemainingMinutes(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?:
            return nil
        default:
            break
        }
        guard case .number(let raw)? = value,
              let minutes = Int(exactly: raw), minRemainingMinutesRange.contains(minutes)
        else {
            throw AgentCallError(AgentWireError(
                code: .badRequest,
                message: "min_remaining_minutes must be an integer from 1 to 59."
            ))
        }
        return minutes
    }

    /// `gate425 github-token (--repo owner/repo | --owner owner) [--permission k=v]… [--ttl-seconds N] --reason text`
    ///
    /// Flags may appear in any order. Exactly one of `--repo` / `--owner`. `--reason` is required.
    static func parseCLI(_ arguments: [String]) throws(GitHubTokenUsageError) -> GitHubTokenInvocation {
        var owner: String?
        var repo: String?
        var sawRepo = false
        var sawOwner = false
        var permissions: [String: String] = [:]
        var ttlSeconds: Int?
        var ttlHours: Int?
        var reason: String?
        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            switch flag {
            case "--repo":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                let parts = value.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
                guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
                    throw GitHubTokenUsageError(message: "--repo needs owner/repo.")
                }
                owner = parts[0]
                repo = parts[1]
                sawRepo = true
            case "--owner":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty, !trimmed.contains("/") else {
                    throw GitHubTokenUsageError(message: "--owner needs a single owner name.")
                }
                owner = trimmed
                repo = nil
                sawOwner = true
            case "--permission":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                guard let eq = value.firstIndex(of: "=") else {
                    throw GitHubTokenUsageError(message: "--permission needs key=level.")
                }
                let key = String(value[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines)
                let level = String(value[value.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !key.isEmpty, !level.isEmpty else {
                    throw GitHubTokenUsageError(message: "--permission needs key=level.")
                }
                permissions[key] = level
            case "--ttl-hours":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                guard let hours = Int(value), hours > 0 else {
                    throw GitHubTokenUsageError(message: "--ttl-hours needs a positive integer.")
                }
                guard hours <= maxTTLSeconds / 3_600 else {
                    throw GitHubTokenUsageError(message: "--ttl-hours exceeds the maximum lifetime.")
                }
                ttlHours = hours
            case "--ttl-seconds":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                guard let seconds = Int(value), seconds > 0, seconds <= maxTTLSeconds else {
                    throw GitHubTokenUsageError(message: "--ttl-seconds needs a positive integer.")
                }
                ttlSeconds = seconds
            case "--reason":
                let value = try requireValue(after: flag, at: index, in: arguments)
                index += 2
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    throw GitHubTokenUsageError(message: "--reason is required.")
                }
                reason = trimmed
            default:
                throw GitHubTokenUsageError(message: "Unknown argument \(flag).")
            }
        }
        if sawRepo && sawOwner {
            throw GitHubTokenUsageError(message: "Use either --repo or --owner, not both.")
        }
        if ttlSeconds != nil && ttlHours != nil {
            throw GitHubTokenUsageError(message: "Use --ttl-seconds or legacy --ttl-hours, not both.")
        }
        guard let owner else {
            throw GitHubTokenUsageError(message: "Need --repo owner/repo or --owner owner.")
        }
        guard let reason else {
            throw GitHubTokenUsageError(message: "--reason is required.")
        }
        return GitHubTokenInvocation(
            owner: owner,
            repo: repo,
            repos: nil,
            permissions: permissions,
            ttlSeconds: ttlSeconds ?? ttlHours.map { $0 * 3_600 },
            app: nil,
            reason: reason
        )
    }

    /// Builds the wire request. `reason` is the top-level field; args hold owner / repo / …
    static func makeRequest(_ invocation: GitHubTokenInvocation) -> AgentRequest {
        var args: [String: AgentJSON] = ["owner": .string(invocation.owner)]
        if let repos = invocation.repos {
            args["repos"] = .array(repos.map(AgentJSON.string))
        } else if let repo = invocation.repo {
            args["repo"] = .string(repo)
        }
        if !invocation.permissions.isEmpty {
            args["permissions"] = .object(invocation.permissions.mapValues { .string($0) })
        }
        if let ttlSeconds = invocation.ttlSeconds {
            args["ttl_seconds"] = .number(Double(ttlSeconds))
        }
        if let app = invocation.app {
            args["app"] = .string(app)
        }
        if let minRemainingMinutes = invocation.minRemainingMinutes {
            args["min_remaining_minutes"] = .number(Double(minRemainingMinutes))
        }
        return AgentRequest(op: AgentOp.githubToken, args: args, reason: invocation.reason)
    }

    /// MCP `github_token` arguments → the same wire request. Throws `AgentCallError` with
    /// `bad_request` / `permissions_required` so the MCP layer can answer without hitting the channel.
    ///
    /// Permissions come from a non-empty `permissions` object, or from an optional `preset`
    /// (`read_repo` / `open_pr` / `manage_issues`) that expands here. Explicit non-empty
    /// `permissions` replace the preset entirely. Neither → `permissions_required`. Unknown
    /// preset (when permissions are empty) → `bad_request` listing the three names. The broker
    /// still treats absent/empty permissions as the matching rule's full set so the frozen CLI
    /// (`makeRequest(_:)` from argv, which may omit `--permission`) keeps its shipped behaviour;
    /// only this MCP entry refuses the full-set default.
    static func makeRequest(fromMCP arguments: [String: AgentJSON]) throws(AgentCallError) -> AgentRequest {
        let reason = try requiredReason(arguments)
        guard case .string(let ownerRaw) = arguments["owner"] ?? .null else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "github_token needs owner."))
        }
        let owner = ownerRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !owner.isEmpty else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "github_token needs owner."))
        }
        let repo = try optionalString(arguments, "repo")
        let repos = try optionalRepos(arguments)
        if repo != nil && repos != nil {
            throw AgentCallError(AgentWireError(
                code: .badRequest,
                message: "github_token takes repo or repos, not both."
            ))
        }
        let permissions = try mcpPermissions(arguments)
        let seconds = try optionalPositiveInt(arguments, "ttl_seconds")
        let hours = try optionalPositiveInt(arguments, "ttl_hours")
        if seconds != nil && hours != nil {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "Pass ttl_seconds or legacy ttl_hours, not both."))
        }
        guard seconds.map({ $0 <= maxTTLSeconds }) ?? true,
              hours.map({ $0 <= maxTTLSeconds / 3_600 }) ?? true else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "Token lifetime exceeds the maximum."))
        }
        let ttlSeconds = seconds ?? hours.map { $0 * 3_600 }
        let app = try optionalString(arguments, "app")
        let minRemainingMinutes = try parseMinRemainingMinutes(arguments["min_remaining_minutes"])
        return makeRequest(
            GitHubTokenInvocation(
                owner: owner,
                repo: repo,
                repos: repos,
                permissions: permissions,
                ttlSeconds: ttlSeconds,
                app: app,
                minRemainingMinutes: minRemainingMinutes,
                reason: reason
            )
        )
    }

    /// The `token` string of a successful `github_token` result, or nil when the shape is wrong.
    static func token(from result: AgentJSON) -> String? {
        guard case .object(let object) = result,
              case .string(let token) = object["token"],
              !token.isEmpty
        else { return nil }
        return token
    }

    private static func requireValue(
        after flag: String,
        at index: Int,
        in arguments: [String]
    ) throws(GitHubTokenUsageError) -> String {
        let next = index + 1
        guard next < arguments.count else {
            throw GitHubTokenUsageError(message: "\(flag) needs a value.")
        }
        return arguments[next]
    }

    private static func requiredReason(_ arguments: [String: AgentJSON]) throws(AgentCallError) -> String {
        guard case .string(let reason) = arguments["reason"] ?? .null else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "reason is required."))
        }
        let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "reason is required."))
        }
        return trimmed
    }

    /// Non-empty permissions for MCP: explicit map wins; else a known preset expands; else
    /// `permissions_required` or `bad_request` for an unknown preset.
    private static func mcpPermissions(
        _ arguments: [String: AgentJSON]
    ) throws(AgentCallError) -> [String: String] {
        let map = try optionalStringMap(arguments, "permissions")
        if !map.isEmpty {
            return map
        }
        let presetName = try optionalString(arguments, "preset")
        if let presetName {
            guard let preset = GitHubTokenPreset(rawValue: presetName) else {
                let known = GitHubTokenPreset.knownNames.joined(separator: ", ")
                throw AgentCallError(AgentWireError(
                    code: .badRequest,
                    message: "Unknown preset \(presetName); known presets: \(known)."
                ))
            }
            return preset.permissions
        }
        throw AgentCallError(AgentWireError(
            code: .permissionsRequired,
            message:
                "github_token needs a non-empty permissions object or a preset (read_repo, open_pr, manage_issues); call catalog for the normal tier; example: {\"contents\":\"read\"}."
        ))
    }

    private static func optionalString(
        _ arguments: [String: AgentJSON],
        _ key: String
    ) throws(AgentCallError) -> String? {
        switch arguments[key] {
        case nil, .null?:
            return nil
        case .string(let value)?:
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        default:
            throw AgentCallError(AgentWireError(code: .badRequest, message: "\(key) must be a string."))
        }
    }

    /// Optional `repos` array: 1…10 unique bare names. Absent/null → nil.
    private static func optionalRepos(_ arguments: [String: AgentJSON]) throws(AgentCallError) -> [String]? {
        switch arguments["repos"] {
        case nil, .null?:
            return nil
        case .array(let items)?:
            guard (1...maxRepos).contains(items.count) else {
                throw AgentCallError(AgentWireError(
                    code: .badRequest,
                    message: "repos must be an array of 1 to \(maxRepos) bare repository names."
                ))
            }
            var names: [String] = []
            var seen = Set<String>()
            for item in items {
                guard case .string(let raw) = item else {
                    throw AgentCallError(AgentWireError(
                        code: .badRequest,
                        message: "repos entries must be strings."
                    ))
                }
                let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty else {
                    throw AgentCallError(AgentWireError(
                        code: .badRequest,
                        message: "repos entries must be non-empty strings."
                    ))
                }
                let key = name.lowercased()
                guard seen.insert(key).inserted else {
                    throw AgentCallError(AgentWireError(
                        code: .badRequest,
                        message: "repos names must be unique."
                    ))
                }
                names.append(name)
            }
            return names
        default:
            throw AgentCallError(AgentWireError(code: .badRequest, message: "repos must be an array."))
        }
    }

    private static func optionalStringMap(
        _ arguments: [String: AgentJSON],
        _ key: String
    ) throws(AgentCallError) -> [String: String] {
        switch arguments[key] {
        case nil, .null?:
            return [:]
        case .object(let object)?:
            var map: [String: String] = [:]
            for (name, value) in object {
                guard case .string(let level) = value else {
                    throw AgentCallError(AgentWireError(
                        code: .badRequest,
                        message: "\(key) values must be strings."
                    ))
                }
                map[name] = level
            }
            return map
        default:
            throw AgentCallError(AgentWireError(code: .badRequest, message: "\(key) must be an object."))
        }
    }

    private static func optionalPositiveInt(
        _ arguments: [String: AgentJSON],
        _ key: String
    ) throws(AgentCallError) -> Int? {
        switch arguments[key] {
        case nil, .null?:
            return nil
        case .number(let value)?:
            guard value.isFinite, value == value.rounded(.towardZero), value > 0, value <= Double(Int.max) else {
                throw AgentCallError(AgentWireError(
                    code: .badRequest,
                    message: "\(key) must be a positive integer."
                ))
            }
            return Int(value)
        default:
            throw AgentCallError(AgentWireError(
                code: .badRequest,
                message: "\(key) must be a positive integer."
            ))
        }
    }
}
