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
    let defaultTTLHours: Int
    let maxTTLHours: Int
    let elevationTTLHours: Int
    /// Ceiling for the R2 aws-credential minutes window.
    let maxR2TTLMinutes: Int

    enum CodingKeys: String, CodingKey {
        case defaultTTLHours = "default_ttl_hours"
        case maxTTLHours = "max_ttl_hours"
        case elevationTTLHours = "elevation_ttl_hours"
        case maxR2TTLMinutes = "max_r2_ttl_minutes"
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
            defaultTTLHours: 0,
            maxTTLHours: 0,
            elevationTTLHours: 0,
            maxR2TTLMinutes: 0
        ),
        normal: [:]
    )
}

/// Effective scope returned when the policy allows a request.
struct PolicyAllowance: Sendable, Equatable {
    /// Repo names for the token. `["*"]` means owner-wide (request named no repo).
    let repositories: [String]
    let permissions: [String: PolicyPermissionLevel]
    let ttlHours: Int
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
