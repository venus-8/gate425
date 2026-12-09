import Foundation

/// The grant lifetimes a request may ask for, from the app's Settings (UserDefaults).
///
/// Owner (2026-11-27): default 4 h; a request may ask more within the range set in Settings. Any
/// process running as the owner can rewrite UserDefaults, so this range is a preference, not a
/// limit: the hard ceiling is the signed policy's `max_ttl_hours`, applied after this clamp by
/// `PolicyEvaluator`. Unset Settings allow nothing above the default (fail short): the owner
/// widens the range on purpose.
struct GrantTTLRange: Sendable, Equatable {
    /// The lifetime of a grant whose request names no `ttl_hours`.
    static let defaultHours = 4
    static let minHoursKey = "grants.ttlMinHours"
    static let maxHoursKey = "grants.ttlMaxHours"
    static let standard = GrantTTLRange(minHours: 1, maxHours: defaultHours)

    let minHours: Int
    let maxHours: Int

    /// Stored values: `0` (unset) or negative takes the standard bound; a range with
    /// `min > max` is discarded whole for the standard one.
    static func stored(minHours: Int, maxHours: Int) -> GrantTTLRange {
        let lower = minHours > 0 ? minHours : standard.minHours
        let upper = maxHours > 0 ? maxHours : standard.maxHours
        guard lower <= upper else { return standard }
        return GrantTTLRange(minHours: lower, maxHours: upper)
    }

    static func load(from defaults: UserDefaults) -> GrantTTLRange {
        stored(minHours: defaults.integer(forKey: minHoursKey), maxHours: defaults.integer(forKey: maxHoursKey))
    }

    /// The request's `ttl_hours` (or the default) moved into this range.
    func clamp(requested: Int?) -> Int {
        min(max(requested ?? Self.defaultHours, minHours), maxHours)
    }

    /// Settings range with every bound capped by the policy ceiling, plus the default a request
    /// with no `ttl_hours` gets inside that capped range. Used by MCP `catalog`.
    func catalogBounds(policyMaxHours: Int) -> CatalogTTLBounds {
        let policyMax = max(policyMaxHours, 0)
        var lower = min(minHours, policyMax)
        let upper = min(maxHours, policyMax)
        if lower > upper { lower = upper }
        let capped = GrantTTLRange(minHours: lower, maxHours: upper)
        return CatalogTTLBounds(
            minHours: lower,
            defaultHours: capped.clamp(requested: nil),
            maxHours: upper,
            policyMaxHours: policyMax
        )
    }
}

/// Effective TTL numbers `catalog` returns: Settings range capped by the policy ceiling.
struct CatalogTTLBounds: Sendable, Equatable {
    let minHours: Int
    let defaultHours: Int
    let maxHours: Int
    let policyMaxHours: Int

    var json: AgentJSON {
        .object([
            "min": .number(Double(minHours)),
            "default": .number(Double(defaultHours)),
            "max": .number(Double(maxHours)),
            "policy_max": .number(Double(policyMaxHours)),
        ])
    }
}
