import Foundation

/// Git credential helper stdin: `key=value` lines until a blank line or EOF.
///
/// Only `protocol`, `host`, `path` and `url` are read; every other key is ignored. `url=` fills
/// missing fields; an explicit `protocol` / `host` / `path` wins over the URL.
enum GitCredentialProtocol {
    /// What the helper was asked to do.
    enum Action: String {
        case get
        case store
        case erase
    }

    /// Parsed attribute bag. Fields stay optional until `resolve` decides.
    struct Input: Equatable, Sendable {
        var protocolName: String?
        var host: String?
        var path: String?
    }

    /// Outcome of matching a parsed input to a `github_token` scope.
    enum ResolveResult: Equatable, Sendable {
        /// Wrong protocol/host, or no usable `owner/repo` path: the helper must exit non-zero with
        /// no stdout so git can fall through to the next helper.
        case unsupported
        case request(owner: String, repo: String, reason: String)
    }

    /// Reads `key=value` lines. Stops at the first blank line. Unknown keys are skipped.
    static func parse(_ text: String) -> Input {
        var input = Input()
        var urlValue: String?
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.isEmpty { break }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq])
            let value = String(line[line.index(after: eq)...])
            switch key {
            case "protocol": input.protocolName = value
            case "host": input.host = value
            case "path": input.path = value
            case "url": urlValue = value
            default: continue
            }
        }
        if let urlValue {
            applyURL(urlValue, to: &input)
        }
        return input
    }

    /// Only `https` + `github.com` with a two-part path. Owner-wide (no path) is never requested.
    static func resolve(_ input: Input) -> ResolveResult {
        guard let protocolName = input.protocolName?.lowercased(), protocolName == "https" else {
            return .unsupported
        }
        guard let host = input.host?.lowercased(), host == "github.com" else {
            return .unsupported
        }
        guard let path = input.path, let scope = ownerRepo(fromPath: path) else {
            return .unsupported
        }
        return .request(owner: scope.owner, repo: scope.repo, reason: reason(host: host, path: "\(scope.owner)/\(scope.repo)"))
    }

    /// Fixed approval text: `git <host>/<owner>/<repo>`.
    static func reason(host: String, path: String) -> String {
        "git \(host)/\(path)"
    }

    /// Exact success stdout for `get`. Trailing newline after `password` included.
    static func successOutput(token: String) -> String {
        "username=x-access-token\npassword=\(token)\n"
    }

    /// `owner/repo` from a credential path: leading `/` stripped, optional `.git` suffix dropped,
    /// deeper paths keep the first two parts. One segment or empty → nil.
    static func ownerRepo(fromPath path: String) -> (owner: String, repo: String)? {
        var trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.hasPrefix("/") {
            trimmed.removeFirst()
        }
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasSuffix(".git") {
            trimmed = String(trimmed.dropLast(4))
        }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard parts.count >= 2 else { return nil }
        let owner = parts[0]
        let repo = parts[1]
        guard !owner.isEmpty, !repo.isEmpty else { return nil }
        return (owner, repo)
    }

    /// Fills only fields that are still nil, so an explicit attribute wins over `url=`.
    private static func applyURL(_ raw: String, to input: inout Input) {
        guard let components = URLComponents(string: raw) else { return }
        if input.protocolName == nil, let scheme = components.scheme {
            input.protocolName = scheme
        }
        if input.host == nil, let host = components.host {
            input.host = host
        }
        if input.path == nil {
            let path = components.path
            if !path.isEmpty {
                input.path = path
            }
        }
    }
}
