import Foundation

/// Why an authorization request is treated as elevated. Empty → normal login.
enum BroadReason: Sendable, Equatable, Hashable {
    /// The owner marked the selected App, or an automatic selection candidate, important.
    case importantSource
    /// Repositories are owner-wide (`["*"]`).
    case allRepositories
    /// A permission is at `admin`.
    case adminPermission(String)
    /// A permission outside the normal tier or above its level there.
    case elevatedPermission(name: String, level: String)
}

/// How alarming the 7b elevation sheet should look.
/// `severe` when any reason is owner-wide, admin, or `administration` at write (it edits
/// rulesets and branch protection it would get past); otherwise `mild` (above-tier permission only).
enum BroadGrantSeverity: Sendable, Equatable {
    case mild
    case severe
}

/// Pure elevation detection and confirmation gate for screen 7b. No UI.
///
/// Detection always runs on the **effective** scope the grant will carry
/// (`PolicyAllowance.repositories` / `.permissions`), never on the raw wire/CLI request map.
/// A CLI call with no `--permission` mints the `normal` set — that path is elevated only when
/// repositories are owner-wide.
enum BroadGrant {
    /// Reasons that make a request elevated. Stable order: owner-wide, then named permissions (sorted).
    /// - Parameters:
    ///   - permissions: Effective levels from `PolicyAllowance.permissions` (what will be minted).
    ///   - normal: The bundled normal-tier ceiling (`PolicyDocument.normal`).
    static func reasons(
        repositories: [String],
        permissions: [String: PolicyPermissionLevel],
        normal: [String: PolicyPermissionLevel]
    ) -> [BroadReason] {
        var out: [BroadReason] = []
        if repositories == ["*"] {
            out.append(.allRepositories)
        }

        let effective = normalized(permissions)
        let normalLevels = normalized(normal)
        for key in effective.keys.sorted() {
            let level = effective[key]!
            let displayName = displayKey(key, in: permissions) ?? key
            if level == .admin {
                out.append(.adminPermission(displayName))
                continue
            }
            guard let ceiling = normalLevels[key] else {
                out.append(.elevatedPermission(name: displayName, level: level.rawValue))
                continue
            }
            if level > ceiling {
                out.append(.elevatedPermission(name: displayName, level: level.rawValue))
            }
        }
        return out
    }

    /// Permission names (lowercased) whose chips the 7b sheet emphasises, from the elevation reasons.
    static func emphasisedPermissionKeys(reasons: [BroadReason]) -> Set<String> {
        var keys: Set<String> = []
        for reason in reasons {
            switch reason {
            case .adminPermission(let name):
                keys.insert(name.lowercased())
            case .elevatedPermission(let name, _):
                keys.insert(name.lowercased())
            case .allRepositories, .importantSource:
                break
            }
        }
        return keys
    }

    /// Sheet severity from elevation reasons. Empty reasons are not a 7b sheet.
    static func severity(of reasons: [BroadReason]) -> BroadGrantSeverity {
        for reason in reasons {
            switch reason {
            case .allRepositories, .adminPermission:
                return .severe
            case .elevatedPermission(let name, let level):
                if name.lowercased() == "administration", level != PolicyPermissionLevel.read.rawValue {
                    return .severe
                }
            case .importantSource:
                break
            }
        }
        return .mild
    }

    /// One line for the "why flagged" list.
    static func reasonLine(_ reason: BroadReason, owner: String) -> String {
        switch reason {
        case .importantSource:
            return String(localized: "Important source")
        case .allRepositories:
            return String(localized: "All repositories of \(owner)")
        case .adminPermission(let name):
            return "\(name): admin"
        case .elevatedPermission(let name, let level):
            return "\(name): \(level) (above the normal tier)"
        }
    }

    /// Chip label matching Stitch (`contents: write`). One formatter with ``UIFormatting/permissionChipText``.
    static func permissionChipText(name: String, level: String) -> String {
        UIFormatting.permissionChipText(name: name, level: level)
    }

    /// Parse `AuthorizationRequest.permissions` (effective string map) into levels for chip emphasis.
    static func levels(fromStringMap permissions: [String: String]) -> [String: PolicyPermissionLevel] {
        var result: [String: PolicyPermissionLevel] = [:]
        for (name, raw) in permissions {
            guard let level = PolicyPermissionLevel(rawValue: raw.lowercased()) else { continue }
            result[name] = level
        }
        return result
    }

    private static func normalized(
        _ permissions: [String: PolicyPermissionLevel]
    ) -> [String: PolicyPermissionLevel] {
        Dictionary(uniqueKeysWithValues: permissions.map { ($0.key.lowercased(), $0.value) })
    }

    private static func displayKey(
        _ lower: String,
        in permissions: [String: PolicyPermissionLevel]
    ) -> String? {
        permissions.keys.first { $0.lowercased() == lower }
    }
}

/// View-model gate for the 7b confirmation checkbox.
/// Mild: Allow is ready at once (no checkbox). Severe: Allow stays off until ticked.
struct BroadGrantConfirmationState: Equatable, Sendable {
    var severity: BroadGrantSeverity
    var understood: Bool = false

    var canAllow: Bool {
        switch severity {
        case .mild: true
        case .severe: understood
        }
    }

    mutating func setUnderstood(_ value: Bool) {
        understood = value
    }
}
