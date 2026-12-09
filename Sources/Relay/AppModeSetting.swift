import Foundation

/// Whether this Mac holds the vault (gate) or forwards agent calls to a paired gate (relay).
/// Default is gate so an existing install keeps today's behaviour.
enum AppMode: String, Codable, Sendable, CaseIterable {
    case gate
    case relay
}

/// UserDefaults-backed mode. Key is stable; unknown values read as `.gate`.
enum AppModeSetting {
    static let defaultsKey = "app.gate425.mode"

    static func load(from defaults: UserDefaults = .standard) -> AppMode {
        guard let raw = defaults.string(forKey: defaultsKey),
              let mode = AppMode(rawValue: raw)
        else { return .gate }
        return mode
    }

    static func save(_ mode: AppMode, to defaults: UserDefaults = .standard) {
        defaults.set(mode.rawValue, forKey: defaultsKey)
    }
}
