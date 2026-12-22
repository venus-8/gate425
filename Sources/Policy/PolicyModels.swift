import Foundation

/// Permission level on a GitHub App installation token. Ordered `read` < `write` < `admin`.
enum PolicyPermissionLevel: String, Codable, Sendable, Comparable, CaseIterable {
    case read
    case write
    case admin

    private var rank: Int {
        switch self {
        case .read: 0
        case .write: 1
        case .admin: 2
        }
    }

    static func < (lhs: PolicyPermissionLevel, rhs: PolicyPermissionLevel) -> Bool {
        lhs.rank < rhs.rank
    }

    /// Intersection of a request with a ceiling: the lower of the two levels.
    static func intersection(_ requested: PolicyPermissionLevel, _ ceiling: PolicyPermissionLevel) -> PolicyPermissionLevel {
        min(requested, ceiling)
    }
}

/// TTL ceiling, default, and elevation lifetime from the bundled policy (`grant`).
struct PolicyGrantLimits: Codable, Sendable, Equatable {
    let defaultTTLSeconds: Int
    let maxTTLSeconds: Int
    let elevationTTLSeconds: Int
    let maxR2TTLSeconds: Int

    var defaultTTLHours: Int { Self.rounded(defaultTTLSeconds, by: 3_600) }
    var maxTTLHours: Int { Self.rounded(maxTTLSeconds, by: 3_600) }
    var elevationTTLHours: Int { Self.rounded(elevationTTLSeconds, by: 3_600) }
    var maxR2TTLMinutes: Int { Self.rounded(maxR2TTLSeconds, by: 60) }

    private static func rounded(_ value: Int, by unit: Int) -> Int {
        guard value > 0 else { return 0 }
        return value / unit + (value % unit == 0 ? 0 : 1)
    }

    enum CodingKeys: String, CodingKey {
        case defaultTTLSeconds = "default_ttl_seconds"
        case maxTTLSeconds = "max_ttl_seconds"
        case elevationTTLSeconds = "elevation_ttl_seconds"
        case maxR2TTLSeconds = "max_r2_ttl_seconds"
        case defaultTTLHours = "default_ttl_hours"
        case maxTTLHours = "max_ttl_hours"
        case elevationTTLHours = "elevation_ttl_hours"
        case maxR2TTLMinutes = "max_r2_ttl_minutes"
    }

    init(defaultTTLSeconds: Int, maxTTLSeconds: Int, elevationTTLSeconds: Int, maxR2TTLSeconds: Int) {
        self.defaultTTLSeconds = defaultTTLSeconds
        self.maxTTLSeconds = maxTTLSeconds
        self.elevationTTLSeconds = elevationTTLSeconds
        self.maxR2TTLSeconds = maxR2TTLSeconds
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        defaultTTLSeconds = try Self.seconds(
            in: c, seconds: .defaultTTLSeconds, legacy: .defaultTTLHours, multiplier: 3_600
        )
        maxTTLSeconds = try Self.seconds(
            in: c, seconds: .maxTTLSeconds, legacy: .maxTTLHours, multiplier: 3_600
        )
        elevationTTLSeconds = try Self.seconds(
            in: c, seconds: .elevationTTLSeconds, legacy: .elevationTTLHours, multiplier: 3_600
        )
        maxR2TTLSeconds = try Self.seconds(
            in: c, seconds: .maxR2TTLSeconds, legacy: .maxR2TTLMinutes, multiplier: 60
        )
    }

    private static func seconds(
        in container: KeyedDecodingContainer<CodingKeys>,
        seconds: CodingKeys,
        legacy: CodingKeys,
        multiplier: Int
    ) throws -> Int {
        if let value = try container.decodeIfPresent(Int.self, forKey: seconds) { return value }
        let value = try container.decode(Int.self, forKey: legacy)
        let (converted, overflow) = value.multipliedReportingOverflow(by: multiplier)
        guard !overflow else {
            throw DecodingError.dataCorruptedError(
                forKey: legacy,
                in: container,
                debugDescription: "Legacy duration overflows seconds."
            )
        }
        return converted
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(defaultTTLSeconds, forKey: .defaultTTLSeconds)
        try c.encode(maxTTLSeconds, forKey: .maxTTLSeconds)
        try c.encode(elevationTTLSeconds, forKey: .elevationTTLSeconds)
        try c.encode(maxR2TTLSeconds, forKey: .maxR2TTLSeconds)
    }
}

/// Login vs elevation for a request. Elevation carries the BroadGrant reasons.
enum PolicyTier: Sendable, Equatable {
    case normal
    case elevated(reasons: [BroadReason])
}

/// The decoded bundled policy. Empty `normal` and zero TTLs deny every request (fail closed).
///
/// denyAll choice: `normal` is empty so every non-empty permission request is elevated;
/// TTLs are zero so the evaluator still refuses with `ttlUnavailable` — no grant can be issued
/// from a missing or malformed bundle.
struct PolicyDocument: Codable, Sendable, Equatable {
    let version: Int
    let grant: PolicyGrantLimits
    let normal: [String: PolicyPermissionLevel]

    /// Empty normal, zero TTLs: every evaluation denies via `ttlUnavailable`.
    static let denyAll = PolicyDocument(
        version: 2,
        grant: PolicyGrantLimits(
            defaultTTLSeconds: 0,
            maxTTLSeconds: 0,
            elevationTTLSeconds: 0,
            maxR2TTLSeconds: 0
        ),
        normal: [:]
    )
}

/// Effective scope returned when the policy allows a request.
struct PolicyAllowance: Sendable, Equatable {
    /// Repo names for the token. `["*"]` means owner-wide (request named no repo).
    let repositories: [String]
    let permissions: [String: PolicyPermissionLevel]
    let ttlSeconds: Int
    var ttlHours: Int {
        guard ttlSeconds > 0 else { return 0 }
        return ttlSeconds / 3_600 + (ttlSeconds % 3_600 == 0 ? 0 : 1)
    }
    let tier: PolicyTier
}

/// Why the evaluator refused a request. The only refusal is a zero TTL ceiling
/// (deny-all / malformed bundle). Owner/repo/client are never refused by policy.
enum PolicyDenyReason: Error, Sendable, Equatable {
    /// Policy TTL ceiling/default/elevation is zero (deny-all / malformed bundle).
    case ttlUnavailable
}

/// Outcome of `PolicyEvaluator.evaluate`.
enum PolicyDecision: Sendable, Equatable {
    case allow(PolicyAllowance)
    case deny(PolicyDenyReason)
}
