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
    ///   - requestedTTLSeconds: For a normal request, clamped to the policy maximum. Ignored for
    ///     elevation, which uses the policy's exact elevation duration.
    ///   - highRiskSource: The App that serves the request (or an automatic candidate) is
    ///     high-risk. Then an owner-wide request stays elevated.
    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        requestedRepositories: [String]?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLSeconds: Int?,
        highRiskSource: Bool = false
    ) -> PolicyDecision {
        let repositories = effectiveRepositories(requestedRepositories: requestedRepositories)
        let permissions = effectivePermissions(normal: policy.normal, requested: requestedPermissions)
        let reasons = BroadGrant.reasons(
            repositories: repositories,
            permissions: permissions,
            normal: policy.normal,
            highRiskSource: highRiskSource
        )
        let tier: PolicyTier = reasons.isEmpty ? .normal : .elevated(reasons: reasons)
        let ttl: Int
        switch tier {
        case .normal:
            ttl = effectiveTTL(policy.grant, requested: requestedTTLSeconds)
        case .elevated:
            ttl = policy.grant.elevationTTLSeconds
        }
        guard ttl > 0 else {
            return .deny(.ttlUnavailable)
        }
        return .allow(PolicyAllowance(
            repositories: repositories,
            permissions: permissions,
            ttlSeconds: ttl,
            tier: tier
        ))
    }

    /// Convenience: single `repo` → `requestedRepositories`.
    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        repo: String?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLSeconds: Int?
    ) -> PolicyDecision {
        evaluate(
            policy: policy,
            owner: owner,
            requestedRepositories: repo.map { [$0] },
            requestedPermissions: requestedPermissions,
            requestedTTLSeconds: requestedTTLSeconds
        )
    }

    /// Compatibility overload for hour-based callers. New callers pass seconds.
    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        requestedRepositories: [String]?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLHours: Int?
    ) -> PolicyDecision {
        evaluate(policy: policy, owner: owner, requestedRepositories: requestedRepositories,
                 requestedPermissions: requestedPermissions,
                 requestedTTLSeconds: requestedTTLHours.map { $0 * 3_600 })
    }

    static func evaluate(
        policy: PolicyDocument,
        owner: String,
        repo: String?,
        requestedPermissions: [String: PolicyPermissionLevel]?,
        requestedTTLHours: Int?
    ) -> PolicyDecision {
        evaluate(policy: policy, owner: owner, repo: repo,
                 requestedPermissions: requestedPermissions,
                 requestedTTLSeconds: requestedTTLHours.map { $0 * 3_600 })
    }

    // MARK: - Catalog

    /// Short strings catalog returns as `elevated_when`.
    static let elevatedWhenDescriptions: [String] = [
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
        let ceiling = grant.maxTTLSeconds
        let defaultTTL = grant.defaultTTLSeconds
        guard ceiling > 0, defaultTTL > 0 else { return 0 }
        guard let requested else { return min(defaultTTL, ceiling) }
        if requested <= 0 { return min(defaultTTL, ceiling) }
        return min(requested, ceiling)
    }
}
