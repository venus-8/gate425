import Foundation

/// Persistent grant lifetime bounds. Seconds are canonical; hour projections remain for broker
/// call sites that have not yet moved to the seconds contract.
struct GrantTTLRange: Sendable, Equatable {
    static let defaultSeconds = 4 * 3_600
    static let defaultHours = 4
    static let minSecondsKey = "grants.ttlMinSeconds"
    static let maxSecondsKey = "grants.ttlMaxSeconds"
    static let minHoursKey = "grants.ttlMinHours"
    static let maxHoursKey = "grants.ttlMaxHours"
    static let standard = GrantTTLRange(minSeconds: 3_600, maxSeconds: defaultSeconds)

    let minSeconds: Int
    let maxSeconds: Int
    var minHours: Int { Self.roundedHours(minSeconds) }
    var maxHours: Int { Self.roundedHours(maxSeconds) }

    init(minSeconds: Int, maxSeconds: Int) {
        self.minSeconds = minSeconds
        self.maxSeconds = maxSeconds
    }

    /// Transitional initializer for internal hour-based call sites and existing tests.
    init(minHours: Int, maxHours: Int) {
        self.init(minSeconds: minHours * 3_600, maxSeconds: maxHours * 3_600)
    }

    static func stored(minSeconds: Int, maxSeconds: Int) -> GrantTTLRange {
        let lower = minSeconds > 0 ? minSeconds : standard.minSeconds
        let upper = maxSeconds > 0 ? maxSeconds : standard.maxSeconds
        guard lower <= upper else { return standard }
        return GrantTTLRange(minSeconds: lower, maxSeconds: upper)
    }

    static func stored(minHours: Int, maxHours: Int) -> GrantTTLRange {
        stored(minSeconds: Self.seconds(fromHours: minHours), maxSeconds: Self.seconds(fromHours: maxHours))
    }

    static func load(from defaults: UserDefaults) -> GrantTTLRange {
        let lower = defaults.object(forKey: minSecondsKey) != nil
            ? defaults.integer(forKey: minSecondsKey)
            : seconds(fromHours: defaults.integer(forKey: minHoursKey))
        let upper = defaults.object(forKey: maxSecondsKey) != nil
            ? defaults.integer(forKey: maxSecondsKey)
            : seconds(fromHours: defaults.integer(forKey: maxHoursKey))
        return stored(minSeconds: lower, maxSeconds: upper)
    }

    static func save(_ range: GrantTTLRange, to defaults: UserDefaults) {
        defaults.set(range.minSeconds, forKey: minSecondsKey)
        defaults.set(range.maxSeconds, forKey: maxSecondsKey)
    }

    /// The bounds Settings persists: min ≥ 1, max ≤ the policy ceiling, min ≤ max.
    static func editedInSettings(minSeconds: Int, maxSeconds: Int, policyCeilingSeconds: Int) -> GrantTTLRange {
        let ceiling = max(policyCeilingSeconds, 1)
        var lower = max(1, minSeconds)
        let upper = max(1, min(maxSeconds, ceiling))
        if lower > upper { lower = upper }
        return GrantTTLRange(minSeconds: lower, maxSeconds: upper)
    }

    func clampSeconds(requested: Int?) -> Int {
        min(max(requested ?? Self.defaultSeconds, minSeconds), maxSeconds)
    }

    /// Transitional hour projection for the broker's existing authorization path.
    func clamp(requested: Int?) -> Int {
        let value = requested.map { Self.seconds(fromHours: $0) }
        return Self.roundedHours(clampSeconds(requested: value))
    }

    private static func seconds(fromHours hours: Int) -> Int {
        guard hours > 0 else { return hours }
        let (seconds, overflow) = hours.multipliedReportingOverflow(by: 3_600)
        return overflow ? Int.max : seconds
    }

    private static func roundedHours(_ seconds: Int) -> Int {
        guard seconds > 0 else { return 0 }
        return seconds / 3_600 + (seconds % 3_600 == 0 ? 0 : 1)
    }

    func catalogBounds(policyMaxSeconds: Int) -> CatalogTTLBounds {
        let policyMax = max(policyMaxSeconds, 0)
        var lower = min(minSeconds, policyMax)
        let upper = min(maxSeconds, policyMax)
        if lower > upper { lower = upper }
        let bounded = GrantTTLRange(minSeconds: lower, maxSeconds: upper)
        return CatalogTTLBounds(
            minSeconds: bounded.minSeconds,
            defaultSeconds: bounded.clampSeconds(requested: nil),
            maxSeconds: bounded.maxSeconds,
            policyMaxSeconds: policyMax
        )
    }
}

/// Canonical seconds bounds advertised by catalog.
struct CatalogTTLBounds: Sendable, Equatable {
    let minSeconds: Int
    let defaultSeconds: Int
    let maxSeconds: Int
    let policyMaxSeconds: Int

    var json: AgentJSON {
        .object([
            "min": .number(Double(minSeconds)),
            "default": .number(Double(defaultSeconds)),
            "max": .number(Double(maxSeconds)),
            "policy_max": .number(Double(policyMaxSeconds)),
        ])
    }
}
