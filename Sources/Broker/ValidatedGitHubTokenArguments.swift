import Foundation

/// A refused request: the wire code and a fixed, app-written message.
struct BrokerFailure: Error, Equatable, Sendable {
    let code: AgentErrorCode
    let message: String

    init(_ code: AgentErrorCode, _ message: String) {
        self.code = code
        self.message = message
    }

    /// Wire code + one-line hint from a policy deny. Hint lives in `message` so the wire schema
    /// and the frozen CLI stay unchanged. The only policy deny is a zero TTL
    /// ceiling (deny-all / malformed bundle).
    init(_ reason: PolicyDenyReason) {
        switch reason {
        case .ttlUnavailable:
            self.init(.policyDenied, "The policy does not allow this request; call catalog.")
        }
    }
}

/// The validated `args` of `github_token`: `owner`, `repo?` XOR `repos?`, `permissions?`,
/// `ttl_hours?`, `app?`, `min_remaining_minutes?`.
///
/// Strict on purpose: owner and repository names reach a system authentication sheet and the
/// GitHub API, so they are held to GitHub's own character sets; an argument this build does not
/// know is refused rather than ignored, so a client that means something else fails loudly.
struct ValidatedGitHubTokenArguments: Sendable, Equatable {
    /// As given (case kept); the broker lowercases it.
    let owner: String
    /// A bare repository name (`gate425`, not `owner/gate425`); `nil` when `repos` is set or the
    /// request is owner-wide.
    let repo: String?
    /// Several bare repository names (1…`maxRepos`, unique ignoring case). Mutually exclusive
    /// with `repo`. `nil` when `repo` is set or the request is owner-wide.
    let repos: [String]?
    let permissions: [String: PolicyPermissionLevel]?
    /// Canonical request lifetime.
    let ttlSeconds: Int?
    /// Legacy input retained with its original unit.
    let ttlHours: Int?
    /// Optional App selector: GitHub App id (digits) or the alias `catalog` shows as
    /// `display_name`. The broker resolves it against the live App list; unknown → `bad_request`.
    let app: String?
    /// Optional minimum remaining token lifetime; independent of grant `ttlSeconds`.
    let minRemainingMinutes: Int?

    init(
        owner: String,
        repo: String?,
        repos: [String]?,
        permissions: [String: PolicyPermissionLevel]?,
        ttlHours: Int?,
        ttlSeconds: Int? = nil,
        app: String? = nil,
        minRemainingMinutes: Int? = nil
    ) {
        self.owner = owner
        self.repo = repo
        self.repos = repos
        self.permissions = permissions
        self.ttlHours = ttlHours
        self.ttlSeconds = ttlSeconds ?? ttlHours.map { $0 * 3_600 }
        self.app = app
        self.minRemainingMinutes = minRemainingMinutes
    }

    static let knownKeys: Set<String> = ["owner", "repo", "repos", "permissions", "ttl_seconds", "ttl_hours", "app", "min_remaining_minutes"]
    static let maxTTLHours = 24 * 365
    static let maxPermissionEntries = 64
    static let maxRepos = GitHubTokenArguments.maxRepos
    /// App id is 1–20 ASCII digits (`VaultConfig.isValidAppID`); an alias is at most
    /// `VaultConfig.aliasMaxCharacters` and has no control characters.
    static let maxAppSelectorCharacters = 100

    /// The repository names to evaluate and mint: one from `repo`, the list from `repos`, or
    /// `nil` for owner-wide (every repo the matching rule allows).
    var requestedRepositories: [String]? {
        if let repos { return repos }
        if let repo { return [repo] }
        return nil
    }

    static func parse(_ args: [String: AgentJSON]?) throws(BrokerFailure) -> ValidatedGitHubTokenArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw BrokerFailure(
                .badRequest,
                "Unknown argument; github_token takes owner, repo, repos, permissions, ttl_seconds, app, min_remaining_minutes (legacy ttl_hours is accepted)."
            )
        }
        guard case .string(let owner)? = args["owner"], isValidOwner(owner) else {
            throw BrokerFailure(.badRequest, "owner must be a GitHub user or organization login.")
        }
        let repo = try parseRepo(args["repo"])
        let repos = try parseRepos(args["repos"])
        if repo != nil && repos != nil {
            throw BrokerFailure(.badRequest, "github_token takes repo or repos, not both.")
        }
        let duration = try parseDuration(seconds: args["ttl_seconds"], hours: args["ttl_hours"])
        let minRemainingMinutes: Int?
        do {
            minRemainingMinutes = try GitHubTokenArguments.parseMinRemainingMinutes(args["min_remaining_minutes"])
        } catch {
            throw BrokerFailure(.badRequest, error.message)
        }
        return ValidatedGitHubTokenArguments(
            owner: owner,
            repo: repo,
            repos: repos,
            permissions: try parsePermissions(args["permissions"]),
            ttlHours: duration.legacyHours,
            ttlSeconds: duration.seconds,
            app: try parseApp(args["app"]),
            minRemainingMinutes: minRemainingMinutes
        )
    }

    private static func parseApp(_ value: AgentJSON?) throws(BrokerFailure) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, trimmed.count <= maxAppSelectorCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw BrokerFailure(
                    .badRequest,
                    "app must be a GitHub App id (digits) or the alias catalog shows; call catalog for configured Apps."
                )
            }
            return trimmed
        default:
            throw BrokerFailure(
                .badRequest,
                "app must be a GitHub App id (digits) or the alias catalog shows; call catalog for configured Apps."
            )
        }
    }

    private static func parseRepo(_ value: AgentJSON?) throws(BrokerFailure) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let name)? where isValidRepo(name):
            return name
        default:
            throw BrokerFailure(.badRequest, "repo must be a bare repository name (letters, digits, '.', '-', '_').")
        }
    }

    private static func parseRepos(_ value: AgentJSON?) throws(BrokerFailure) -> [String]? {
        switch value {
        case nil, .null?:
            return nil
        case .array(let items)?:
            guard (1...maxRepos).contains(items.count) else {
                throw BrokerFailure(
                    .badRequest,
                    "repos must be an array of 1 to \(maxRepos) bare repository names."
                )
            }
            var names: [String] = []
            var seen = Set<String>()
            for item in items {
                guard case .string(let raw) = item, isValidRepo(raw) else {
                    throw BrokerFailure(
                        .badRequest,
                        "repos entries must be bare repository names (letters, digits, '.', '-', '_')."
                    )
                }
                let key = raw.lowercased()
                guard seen.insert(key).inserted else {
                    throw BrokerFailure(.badRequest, "repos names must be unique.")
                }
                names.append(raw)
            }
            return names
        default:
            throw BrokerFailure(.badRequest, "repos must be an array.")
        }
    }

    private static func parsePermissions(_ value: AgentJSON?) throws(BrokerFailure) -> [String: PolicyPermissionLevel]? {
        switch value {
        case nil, .null?:
            return nil
        case .object(let entries)?:
            guard entries.count <= maxPermissionEntries else {
                throw BrokerFailure(.badRequest, "Too many permissions.")
            }
            var result: [String: PolicyPermissionLevel] = [:]
            for (name, level) in entries {
                guard isValidPermissionName(name),
                      case .string(let raw) = level,
                      let parsed = PolicyPermissionLevel(rawValue: raw)
                else {
                    throw BrokerFailure(.badRequest, "permissions must map GitHub permission names to read, write or admin.")
                }
                result[name] = parsed
            }
            return result.isEmpty ? nil : result
        default:
            throw BrokerFailure(.badRequest, "permissions must be an object.")
        }
    }

    private static func parseDuration(seconds: AgentJSON?, hours: AgentJSON?) throws(BrokerFailure) -> (seconds: Int?, legacyHours: Int?) {
        if seconds != nil && hours != nil {
            throw BrokerFailure(.badRequest, "Pass ttl_seconds or legacy ttl_hours, not both.")
        }
        if let hours {
            let parsed = try parseTTL(hours)
            return (parsed.map { $0 * 3_600 }, parsed)
        }
        guard let seconds else { return (nil, nil) }
        switch seconds {
        case .null:
            return (nil, nil)
        case .number(let value) where value.isFinite && value.rounded() == value
            && value >= 1 && value <= Double(maxTTLHours * 3_600):
            return (Int(value), nil)
        default:
            throw BrokerFailure(.badRequest, "ttl_seconds must be a whole number of seconds, at least 1.")
        }
    }

    private static func parseTTL(_ value: AgentJSON?) throws(BrokerFailure) -> Int? {
        switch value {
        case nil, .null?: return nil
        case .number(let hours)? where hours.isFinite && hours.rounded() == hours
            && hours >= 1 && hours <= Double(maxTTLHours): return Int(hours)
        default: throw BrokerFailure(.badRequest, "ttl_hours must be a whole number of hours, at least 1.")
        }
    }

    /// GitHub login: 1–39 of `[A-Za-z0-9-]`, not starting with `-`.
    static func isValidOwner(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...39).contains(bytes.count), bytes.first != UInt8(ascii: "-") else { return false }
        return bytes.allSatisfy { isASCIIAlphanumeric($0) || $0 == UInt8(ascii: "-") }
    }

    /// Repository name: 1–100 of `[A-Za-z0-9._-]`, not `.` or `..`.
    static func isValidRepo(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...100).contains(bytes.count), value != ".", value != ".." else { return false }
        return bytes.allSatisfy {
            isASCIIAlphanumeric($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: "_")
        }
    }

    /// Permission name: 1–64 of `[a-z_]` (`contents`, `pull_requests`).
    static func isValidPermissionName(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard (1...64).contains(bytes.count) else { return false }
        return bytes.allSatisfy { (0x61...0x7A).contains($0) || $0 == UInt8(ascii: "_") }
    }

    private static func isASCIIAlphanumeric(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }
}
