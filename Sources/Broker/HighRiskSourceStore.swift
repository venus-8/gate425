import Foundation

/// The sources the owner marked high-risk. Their first request needs explicit approval, which
/// remains reusable for `HighRiskGrantDuration`. Updates are serialized by Broker.
///
/// The persisted key keeps its original name: marks made when this was called "important"
/// (#431) are read as they are, with no migration.
struct HighRiskSourceStore: @unchecked Sendable {
    private static let key = "sources.importantIDs"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = AppDefaults.standard) {
        self.defaults = defaults
    }

    var ids: Set<UUID> {
        Set((defaults.stringArray(forKey: Self.key) ?? []).compactMap(UUID.init(uuidString:)))
    }

    func save(_ ids: Set<UUID>) {
        defaults.set(ids.map(\.uuidString).sorted(), forKey: Self.key)
    }
}
