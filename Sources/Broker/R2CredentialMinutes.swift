import Foundation

/// Settings integer for the R2 login window, in minutes. Default 15. User
/// range 1…720; the hard ceiling is the signed policy's `max_r2_ttl_minutes`. Stored like
/// `GrantTTLRange` in UserDefaults. A missing key reads as 15. The CLI cannot pass a duration.
struct R2CredentialMinutes: Sendable, Equatable {
    static let defaultMinutes = 15
    static let minutesKey = "grants.r2TtlMinutes"
    /// User-facing upper bound; policy may be lower.
    static let userCeiling = 720

    /// Minutes shown in R2 approval copy when a request predates or omits its snapshot.
    static func forApproval(_ minutes: Int?) -> Int {
        minutes ?? defaultMinutes
    }

    /// `0` (unset) or negative → default 15. Clamped to `1…min(userCeiling, policyCeiling)`.
    static func stored(_ raw: Int, policyCeiling: Int) -> Int {
        let ceiling = max(1, min(userCeiling, max(policyCeiling, 1)))
        let value = raw > 0 ? raw : defaultMinutes
        return min(max(value, 1), ceiling)
    }

    static func load(from defaults: UserDefaults, policyCeiling: Int) -> Int {
        stored(defaults.integer(forKey: minutesKey), policyCeiling: policyCeiling)
    }

    static func save(_ minutes: Int, to defaults: UserDefaults, policyCeiling: Int) {
        defaults.set(stored(minutes, policyCeiling: policyCeiling), forKey: minutesKey)
    }
}
