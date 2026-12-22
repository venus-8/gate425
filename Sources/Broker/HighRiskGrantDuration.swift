import Foundation

/// Lifetime of a grant for a high-risk source (#512): its own timer. The ordinary Settings range
/// (`GrantTTLRange`) never raises it. The broker also caps it at what the same request would get
/// unmarked, so marking a source never lengthens a grant.
enum HighRiskGrantDuration {
    static let defaultSeconds = 3_600
    /// A Kubernetes token is at least 600 s after the minter's 60 s clock-skew margin; another
    /// 60 s let an approved cluster grant mint its first token up to a minute after it starts.
    static let minSeconds = 720
    static let secondsKey = "grants.highRiskTtlSeconds"

    /// `raw` within `minSeconds`…the policy ceiling. Zero or less (unset) is the default.
    static func storedSeconds(_ raw: Int, policyCeilingSeconds: Int) -> Int {
        let value = raw > 0 ? raw : defaultSeconds
        return min(max(value, minSeconds), max(policyCeilingSeconds, 1))
    }

    static func loadSeconds(from defaults: UserDefaults, policyCeilingSeconds: Int) -> Int {
        storedSeconds(defaults.integer(forKey: secondsKey), policyCeilingSeconds: policyCeilingSeconds)
    }

    static func saveSeconds(_ seconds: Int, to defaults: UserDefaults, policyCeilingSeconds: Int) {
        defaults.set(storedSeconds(seconds, policyCeilingSeconds: policyCeilingSeconds), forKey: secondsKey)
    }
}
