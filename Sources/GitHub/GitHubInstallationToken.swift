import Foundation

/// A GitHub App installation access token narrowed to repositories and permissions.
///
/// The raw `token` value must never appear in a log, `description`, or `debugDescription`.
struct GitHubInstallationToken: Sendable, Equatable {
    let token: String
    let expiresAt: Date
    /// Permission name → access level as returned by GitHub (`read` / `write` / `admin`).
    let permissions: [String: String]
    /// Repository names (not full names) GitHub scoped the token to. Empty when owner-wide.
    let repositories: [String]
    /// True only when this call returned the token from the provider's cache.
    var cached = false

    func hasMinimumRemainingLifetime(minutes: Int?, at now: Date) -> Bool {
        let remaining = expiresAt.timeIntervalSince(now)
        if let minutes { return remaining >= TimeInterval(minutes * 60) }
        return remaining > GitHubTokenCache.defaultReuseLifetime
    }
}

extension GitHubInstallationToken: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "GitHubInstallationToken(redacted, expiresAt: \(expiresAt.timeIntervalSince1970), "
            + "permissions: \(permissions.count), repositories: \(repositories.count))"
    }

    var debugDescription: String { description }
}
