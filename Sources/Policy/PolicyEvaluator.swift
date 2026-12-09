import Foundation

/// Evaluates `(owner, repos?, permissions?, ttl?)` against a loaded policy.
///
/// The bundled policy names no owners, repos or clients: which owners are reachable is where
/// the GitHub App is installed. This step never refuses on owner/repo/client grounds. It returns
/// effective permissions (absent → the `normal` set), tier (normal or elevated + reasons), and
/// TTL. The only deny is `ttlUnavailable` when the policy ceiling is zero (deny-all).
enum PolicyEvaluator {
    /// Decide the effective scope and tier for a request.
    ///
    /// - Parameters:
    ///   - owner: GitHub owner (carried through for BroadGrant reason lines; not matched).
    ///   - requestedRepositories: Optional bare repo names. `nil` / empty is owner-wide `["*"]`.
    ///   - requestedPermissions: When `nil` or empty, the policy's `normal` set is used.
    ///     Otherwise the requested map is used as-is (levels above or outside `normal` elevate).
    ///   - requestedTTLHours: For a normal request: when `nil`, `grant.default_ttl_hours`;
    ///     otherwise clamped into `1...grant.max_ttl_hours`. Ignored for elevation
    ///     (`grant.elevation_ttl_hours` is used).
    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        requestedRepositories: [String]?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLHours: Int?
    ) -> PolicyDecision {
        let repositories = effectiveRepositories(requestedRepositories: requestedRepositories)
        let permissions = effectivePermissions(normal: policy.normal, requested: requestedPermissions)
        let reasons = BroadGrant.reasons(
            repositories: repositories,
            permissions: permissions,
            normal: policy.normal
        )
        let tier: PolicyTier = reasons.isEmpty ? .normal : .elevated(reasons: reasons)
        let ttl: Int
        switch tier {
        case .normal:
            ttl = effectiveTTL(policy.grant, requested: requestedTTLHours)
        case .elevated:
            ttl = policy.grant.elevationTTLHours
        }
        guard ttl > 0 else {
            return .deny(.ttlUnavailable)
        }
        return .allow(PolicyAllowance(
            repositories: repositories,
            permissions: permissions,
            ttlHours: ttl,
            tier: tier
        ))
    }

    /// Convenience: single `repo` → `requestedRepositories`.
    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        repo: String?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLHours: Int?
    ) -> PolicyDecision {
        evaluate(
            policy: policy,
            owner: owner,
            requestedRepositories: repo.map { [$0] },
            requestedPermissions: requestedPermissions,
            requestedTTLHours: requestedTTLHours
        )
    }

    // MARK: - Catalog

    /// Short strings catalog returns as `elevated_when`.
    static let elevatedWhenDescriptions: [String] = [
        "owner-wide repositories",
        "admin",
        "any permission outside normal or above its level",
    ]

    // MARK: - Matching

    private static func effectiveRepositories(requestedRepositories: [String]?) -> [String] {
        if let requestedRepositories, !requestedRepositories.isEmpty {
            return requestedRepositories
        }
        return ["*"]
    }

    /// Absent or empty request → the `normal` set; otherwise the request map unchanged.
    private static func effectivePermissions(
        normal: [String: PolicyPermissionLevel],
        requested: [String: PolicyPermissionLevel]?
    ) -> [String: PolicyPermissionLevel] {
        guard let requested, !requested.isEmpty else {
            return normal
        }
        return requested
    }

    private static func effectiveTTL(_ grant: PolicyGrantLimits, requested: Int?) -> Int {
        let ceiling = grant.maxTTLHours
        let defaultTTL = grant.defaultTTLHours
        guard ceiling > 0, defaultTTL > 0 else { return 0 }
        guard let requested else { return min(defaultTTL, ceiling) }
        if requested <= 0 { return min(defaultTTL, ceiling) }
        return min(requested, ceiling)
    }
}
