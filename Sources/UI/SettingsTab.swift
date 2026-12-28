import SwiftUI

/// Settings tab tags persisted so the menu bar can open a specific tab.
enum SettingsTab: String, CaseIterable {
    case sources
    case labels
    case grants
    case gate
    case mcp
    case backup
    case about

    static let storageKey = "settings.selectedTab"

    static func visibleTabs(mode _: AppMode) -> [SettingsTab] {
        allCases
    }

    static func resolvedRawValue(_ raw: String) -> String {
        switch raw {
        case "githubApp", "infisical", "kubernetes", "r2": sources.rawValue
        case "remoteMacs": gate.rawValue
        default: SettingsTab(rawValue: raw)?.rawValue ?? sources.rawValue
        }
    }

    var title: String {
        switch self {
        case .sources: String(localized: "Sources")
        case .labels: String(localized: "Labels")
        case .grants: String(localized: "Grants")
        case .gate: String(localized: "Gate & Relays")
        case .mcp: String(localized: "MCP")
        case .backup: String(localized: "Backup")
        case .about: String(localized: "About")
        }
    }

    var systemImage: String {
        switch self {
        case .sources: "key"
        case .labels: "tag"
        case .grants: "clock"
        case .gate: "lock.laptopcomputer"
        case .mcp: "wrench.and.screwdriver"
        case .backup: "icloud.and.arrow.up"
        case .about: "info.circle"
        }
    }
}
