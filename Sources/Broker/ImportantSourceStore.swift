import Foundation

/// User-selected source labels. Updates are serialized by Broker.
struct ImportantSourceStore: @unchecked Sendable {
    private static let key = "sources.importantIDs"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    var ids: Set<UUID> {
        Set((defaults.stringArray(forKey: Self.key) ?? []).compactMap(UUID.init(uuidString:)))
    }

    func save(_ ids: Set<UUID>) {
        defaults.set(ids.map(\.uuidString).sorted(), forKey: Self.key)
    }
}
