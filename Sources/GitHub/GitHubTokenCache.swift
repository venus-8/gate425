import Foundation

/// In-memory caches for the installation each owner resolved to (App and installation id) and
/// for installation access tokens. One cache per grant (the broker's minter factory), so the
/// owner → App choice is remembered for that grant's lifetime and no further.
///
/// Token key: `(installationID, sorted repositories, sorted permission pairs)`. An installation id
/// belongs to one App, so the key needs no App.
/// A cached token is reused only while its remaining lifetime meets the request threshold;
/// the omitted threshold defaults to strictly more than 45 minutes.
///
/// `issued` keeps every token `store` accepted (including ones replaced in `tokens` and ones
/// inside the reuse skew). `drainEndedGrant` returns the still-unexpired strings so the minter
/// can revoke them.
actor GitHubTokenCache {
    /// The App whose installation at an owner serves that owner's tokens.
    struct Installation: Hashable, Sendable {
        let app: GitHubAppRecord.ID
        let installationID: Int
    }

    /// Default lifetime required to reuse a token when the caller supplied no minimum.
    static let defaultReuseLifetime: TimeInterval = 45 * 60

    /// Result of `store`: `.kept` while the grant is live; `.ended` after `drainEndedGrant`.
    enum StoreResult: Sendable, Equatable {
        case kept
        case ended
    }

    struct TokenKey: Hashable, Sendable {
        let installationID: Int
        let repositories: [String]
        let permissions: [PermissionPair]

        struct PermissionPair: Hashable, Sendable, Comparable {
            let name: String
            let access: String

            static func < (lhs: Self, rhs: Self) -> Bool {
                if lhs.name != rhs.name { return lhs.name < rhs.name }
                return lhs.access < rhs.access
            }
        }

        init(installationID: Int, repositories: [String]?, permissions: [String: String]?) {
            self.installationID = installationID
            self.repositories = (repositories ?? []).sorted()
            self.permissions = (permissions ?? [:])
                .map { PermissionPair(name: $0.key, access: $0.value) }
                .sorted()
        }
    }

    private var tokens: [TokenKey: GitHubInstallationToken] = [:]
    private var installations: [String: Installation] = [:]
    /// Every token `store` kept while not ended; replaced cache slots stay here until drain.
    private var issued: [GitHubInstallationToken] = []
    private var ended = false
    private let clock: any GitHubClock
    init(clock: any GitHubClock) {
        self.clock = clock
    }

    func hasEnded() -> Bool { ended }

    func installation(for owner: String) -> Installation? {
        installations[owner]
    }

    func storeInstallation(_ installation: Installation, for owner: String) {
        installations[owner] = installation
    }

    /// Explicit thresholds are inclusive; the default uses a strict 45-minute edge.
    func token(for key: TokenKey, minimumRemainingMinutes: Int? = nil) -> GitHubInstallationToken? {
        guard let cached = tokens[key] else { return nil }
        guard meetsMinimumRemainingLifetime(cached, minutes: minimumRemainingMinutes) else { return nil }
        var hit = cached
        hit.cached = true
        return hit
    }

    func meetsMinimumRemainingLifetime(_ token: GitHubInstallationToken, minutes: Int?) -> Bool {
        token.hasMinimumRemainingLifetime(minutes: minutes, at: clock.now())
    }

    /// Caches `token` and appends it to `issued` while the grant is live. After drain, does neither.
    func store(_ token: GitHubInstallationToken, for key: TokenKey) -> StoreResult {
        guard !ended else { return .ended }
        tokens[key] = token
        issued.append(token)
        return .kept
    }

    /// Marks the grant ended, returns still-unexpired token strings (including reuse-skew and
    /// replaced slots), and forgets every cache entry. Expired strings are not returned.
    func drainEndedGrant() -> [String] {
        ended = true
        let now = clock.now()
        let live = issued.filter { $0.expiresAt > now }.map(\.token)
        issued.removeAll()
        tokens.removeAll()
        installations.removeAll()
        return live
    }
}
