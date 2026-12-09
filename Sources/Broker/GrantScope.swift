import Foundation

/// Repositories and permission levels the owner approved for one grant.
///
/// A request is covered only when every repository it names is in `repositories`
/// (or `repositories` is owner-wide `*`) and every permission it names is present
/// at the same or a higher level (`read` < `write` < `admin`). An owner-wide `*`
/// request is not covered by a list of names. Names are compared as the policy
/// returned them.
///
/// `union` is the scope stored when a later request is approved: `*` absorbs
/// concrete names, and each permission keeps the higher level.
struct GrantScope: Sendable, Equatable {
    /// Sorted repository names, or `["*"]` when every repository of the owner is approved.
    let repositories: [String]
    /// Highest approved level per permission name.
    let permissions: [String: PolicyPermissionLevel]

    init(repositories: [String], permissions: [String: PolicyPermissionLevel]) {
        if repositories.contains("*") {
            self.repositories = ["*"]
        } else {
            self.repositories = Array(Set(repositories)).sorted()
        }
        self.permissions = permissions
    }

    /// Whether `request` asks only for repositories and permission levels already approved here.
    func covers(_ request: GrantScope) -> Bool {
        let repositoriesCovered: Bool
        if repositories.contains("*") {
            repositoriesCovered = true
        } else {
            repositoriesCovered = request.repositories.allSatisfy { name in
                name != "*" && repositories.contains(name)
            }
        }
        let permissionsCovered = request.permissions.allSatisfy { name, level in
            guard let approved = permissions[name] else { return false }
            return approved >= level
        }
        return repositoriesCovered && permissionsCovered
    }

    /// Approved scope after the owner accepts `other` on top of this one.
    func union(_ other: GrantScope) -> GrantScope {
        let mergedRepositories: [String]
        if repositories.contains("*") || other.repositories.contains("*") {
            mergedRepositories = ["*"]
        } else {
            mergedRepositories = Array(Set(repositories).union(other.repositories)).sorted()
        }
        var mergedPermissions = permissions
        for (name, level) in other.permissions {
            mergedPermissions[name] = max(mergedPermissions[name] ?? level, level)
        }
        return GrantScope(repositories: mergedRepositories, permissions: mergedPermissions)
    }
}
