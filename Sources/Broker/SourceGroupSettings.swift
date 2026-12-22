import Foundation

enum SourceGroupRisk: String, Codable, Sendable {
    case ordinary
    case highRisk
}

struct SourceGroup: Codable, Equatable, Identifiable, Sendable {
    var id: UUID
    var label: String
    var risk: SourceGroupRisk
    var sourceIDs: Set<UUID>

    init(id: UUID = UUID(), label: String, risk: SourceGroupRisk, sourceIDs: Set<UUID> = []) {
        self.id = id
        self.label = label
        self.risk = risk
        self.sourceIDs = sourceIDs
    }
}

enum SourceGroupConfiguration {
    static let defaultMemberLimit = 10
    static let maximumMemberLimit = 100

    static func validate(_ groups: [SourceGroup]) -> Bool {
        var ids = Set<UUID>()
        var labels = Set<String>()
        var riskBySource: [UUID: SourceGroupRisk] = [:]
        for group in groups {
            let label = group.label.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !label.isEmpty,
                  ids.insert(group.id).inserted,
                  labels.insert(label.lowercased()).inserted
            else { return false }
            for sourceID in group.sourceIDs {
                if let existingRisk = riskBySource[sourceID], existingRisk != group.risk { return false }
                riskBySource[sourceID] = group.risk
            }
        }
        return true
    }

    static func validate(_ groups: [SourceGroup], memberLimit: Int, highRiskSourceIDs: Set<UUID>) -> Bool {
        guard (1...maximumMemberLimit).contains(memberLimit),
              groups.allSatisfy({ $0.sourceIDs.count <= memberLimit }),
              validate(groups)
        else { return false }
        return groups.allSatisfy { group in
            group.sourceIDs.allSatisfy { highRiskSourceIDs.contains($0) == (group.risk == .highRisk) }
        }
    }

    static func normalizedMemberLimit(_ value: Int) -> Int {
        min(maximumMemberLimit, max(1, value))
    }
}

struct SourceGroupSettingsStore: @unchecked Sendable {
    private static let key = "sourceGroups.configuration"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = AppDefaults.standard) { self.defaults = defaults }

    var groups: [SourceGroup] {
        guard let data = defaults.data(forKey: Self.key),
              let groups = try? JSONDecoder().decode([SourceGroup].self, from: data),
              SourceGroupConfiguration.validate(groups)
        else { return [] }
        return groups
    }

    var eligibleGroups: [SourceGroup] {
        groups.filter {
            SourceGroupConfiguration.validate(
                [$0], memberLimit: memberLimit,
                highRiskSourceIDs: HighRiskSourceStore(defaults: defaults).ids
            )
        }
    }

    var enabled: Bool {
        get { defaults.object(forKey: "sourceGroups.enabled") as? Bool ?? false }
        nonmutating set { defaults.set(newValue, forKey: "sourceGroups.enabled") }
    }

    var memberLimit: Int {
        get {
            let stored = defaults.object(forKey: "sourceGroups.memberLimit") as? Int
            return SourceGroupConfiguration.normalizedMemberLimit(stored ?? SourceGroupConfiguration.defaultMemberLimit)
        }
        nonmutating set {
            let normalized = SourceGroupConfiguration.normalizedMemberLimit(newValue)
            guard normalized >= minimumMemberLimit else { return }
            defaults.set(normalized, forKey: "sourceGroups.memberLimit")
        }
    }

    /// The limit cannot drop below the largest saved group.
    var minimumMemberLimit: Int {
        SourceGroupConfiguration.normalizedMemberLimit(groups.map(\.sourceIDs.count).max() ?? 0)
    }

    @discardableResult
    func save(_ groups: [SourceGroup]) -> Bool {
        guard SourceGroupConfiguration.validate(groups),
              groups.allSatisfy({ $0.sourceIDs.count <= memberLimit }),
              let data = try? JSONEncoder().encode(groups)
        else { return false }
        defaults.set(data, forKey: Self.key)
        return true
    }
}
