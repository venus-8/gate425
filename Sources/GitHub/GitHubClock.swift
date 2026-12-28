import Foundation

/// Wall clock for token-cache expiry. Injected so tests can pin cache reuse boundaries.
protocol GitHubClock: Sendable {
    func now() -> Date
}

struct SystemGitHubClock: GitHubClock {
    func now() -> Date { Date() }
}
