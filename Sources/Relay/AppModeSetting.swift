import Foundation

/// Whether this Mac holds the vault (gate), forwards agent calls to a paired gate (relay), or
/// forwards them except requests naming a record held here (mixed, D14).
/// Default is gate so an existing install keeps today's behaviour.
enum AppMode: String, Codable, Sendable, CaseIterable {
    case gate
    case relay
    case mixed

    /// Leaving mixed mode ends what was approved here: in gate mode those grants would keep
    /// serving, to paired relay Macs too; in relay mode they would be hidden and come back.
    static func switchEndsLocalGrants(from previous: AppMode, to next: AppMode) -> Bool {
        previous == .mixed && next != .mixed
    }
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
