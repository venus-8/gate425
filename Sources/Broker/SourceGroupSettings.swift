import Foundation

enum SourceGroupRisk: String, Codable, Sendable {
    case ordinary
    case highRisk
}

enum SettingsLabelSelection: Equatable, Sendable {
    case existing(UUID)
    case draft(String)
}

enum SourceGroupMutationError: LocalizedError, Equatable {
    case emptyName
    case nameTaken
    case missingLabel
    case memberLimitExceeded(Int)
    case riskMismatch
    case invalidConfiguration
    case labelChanged

    var errorDescription: String? {
        switch self {
        case .emptyName: String(localized: "Enter a label name.")
        case .nameTaken: String(localized: "A label with that name already exists.")
        case .missingLabel: String(localized: "This label no longer exists.")
        case .memberLimitExceeded(let limit):
            String(localized: "A label can have at most \(String(limit)) sources.")
        case .riskMismatch: String(localized: "Sources must have the same risk level as their labels.")
        case .invalidConfiguration: String(localized: "The label configuration could not be saved.")
        case .labelChanged: String(localized: "This label changed. Reopen it and try again.")
        }
    }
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
    enum EligibilityIssue: Equatable {
        case invalidConfiguration
        case memberLimitExceeded(Int)
        case sourceRiskChanged
    }

    static func eligibilityIssues(
        for group: SourceGroup, memberLimit: Int, highRiskSourceIDs: Set<UUID>
    ) -> [EligibilityIssue] {
        var issues: [EligibilityIssue] = []
        if !validate([group]) || !(1...maximumMemberLimit).contains(memberLimit) {
            issues.append(.invalidConfiguration)
        }
        if group.sourceIDs.count > memberLimit {
            issues.append(.memberLimitExceeded(memberLimit))
        }
        if !membersMatchRisk(of: group, highRiskSourceIDs: highRiskSourceIDs) {
            issues.append(.sourceRiskChanged)
        }
        return issues
    }

    static let defaultMemberLimit = 10
    static let maximumMemberLimit = 100

    static func labelKey(_ name: String) -> String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func validate(_ groups: [SourceGroup]) -> Bool {
        var ids = Set<UUID>()
        var labels = Set<String>()
        var riskBySource: [UUID: SourceGroupRisk] = [:]
        for group in groups {
            let label = labelKey(group.label)
            guard !label.isEmpty,
                  ids.insert(group.id).inserted,
                  labels.insert(label).inserted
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
        return groups.allSatisfy { membersMatchRisk(of: $0, highRiskSourceIDs: highRiskSourceIDs) }
    }

    private static func membersMatchRisk(of group: SourceGroup, highRiskSourceIDs: Set<UUID>) -> Bool {
        group.sourceIDs.allSatisfy { highRiskSourceIDs.contains($0) == (group.risk == .highRisk) }
    }

    static func normalizedMemberLimit(_ value: Int) -> Int {
        min(maximumMemberLimit, max(1, value))
    }
}

struct SourceGroupSettingsStore: @unchecked Sendable {
    private static let key = "sourceGroups.configuration"
    private static let mutationLock = NSLock()
    private let defaults: UserDefaults

    init(defaults: UserDefaults = AppDefaults.standard) { self.defaults = defaults }

    var groups: [SourceGroup] {
        (try? loadGroups()) ?? []
    }

    var eligibleGroups: [SourceGroup] {
        let limit = memberLimit
        let highRiskIDs = HighRiskSourceStore(defaults: defaults).ids
        return groups.filter {
            SourceGroupConfiguration.eligibilityIssues(for: $0, memberLimit: limit, highRiskSourceIDs: highRiskIDs).isEmpty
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
            Self.mutationLock.withLock {
                let normalized = SourceGroupConfiguration.normalizedMemberLimit(newValue)
                guard normalized >= minimumMemberLimit else { return }
                defaults.set(normalized, forKey: "sourceGroups.memberLimit")
            }
        }
    }

    /// The limit cannot drop below the largest saved group.
    var minimumMemberLimit: Int {
        SourceGroupConfiguration.normalizedMemberLimit(groups.map(\.sourceIDs.count).max() ?? 0)
    }

    @discardableResult
    func save(_ groups: [SourceGroup]) -> Bool {
        Self.mutationLock.withLock {
            do {
                try writeGroups(groups)
                return true
            } catch {
                return false
            }
        }
    }

    @discardableResult
    func create(name: String, risk: SourceGroupRisk, memberIDs: Set<UUID> = []) throws -> UUID {
        try mutate { groups in
            let label = try validatedName(name, in: groups)
            try validateRisk(memberIDs, risk: risk)
            let group = SourceGroup(label: label, risk: risk, sourceIDs: memberIDs)
            groups.append(group)
            return group.id
        }
    }

    func update(id: UUID, name: String, risk: SourceGroupRisk, memberIDs: Set<UUID>, expected: SourceGroup? = nil) throws {
        try mutate { groups in
            guard let index = groups.firstIndex(where: { $0.id == id }) else {
                throw SourceGroupMutationError.missingLabel
            }
            let previous = groups[index]
            if let expected, previous != expected { throw SourceGroupMutationError.labelChanged }
            let label = try validatedName(name, in: groups, excluding: id)
            let retained = previous.risk == risk ? previous.sourceIDs : []
            try validateRisk(memberIDs.subtracting(retained), risk: risk)
            groups[index] = SourceGroup(id: id, label: label, risk: risk, sourceIDs: memberIDs)
        }
    }

    func remove(id: UUID) throws {
        try mutate { groups in
            guard let index = groups.firstIndex(where: { $0.id == id }) else {
                throw SourceGroupMutationError.missingLabel
            }
            groups.remove(at: index)
        }
    }

    /// Replaces only the named membership, retaining any other labels on the source.
    @discardableResult
    func assign(
        _ selection: SettingsLabelSelection?,
        to sourceID: UUID,
        risk: SourceGroupRisk,
        replacing previousLabelID: UUID? = nil
    ) throws -> UUID? {
        try mutate { groups in
            if let previousLabelID, let index = groups.firstIndex(where: { $0.id == previousLabelID }) {
                groups[index].sourceIDs.remove(sourceID)
            }
            switch selection {
            case .existing(let id):
                guard let index = groups.firstIndex(where: { $0.id == id }) else {
                    throw SourceGroupMutationError.missingLabel
                }
                guard groups[index].risk == risk else { throw SourceGroupMutationError.riskMismatch }
                groups[index].sourceIDs.insert(sourceID)
                return id
            case .draft(let name):
                let label = try validatedName(name, in: groups)
                let group = SourceGroup(label: label, risk: risk, sourceIDs: [sourceID])
                groups.append(group)
                return group.id
            case nil:
                return nil
            }
        }
    }

    func labels(of sourceID: UUID) -> [SourceGroup] {
        groups.filter { $0.sourceIDs.contains(sourceID) }
    }

    func dropSource(_ sourceID: UUID) throws {
        try mutate { groups in
            for index in groups.indices {
                groups[index].sourceIDs.remove(sourceID)
            }
        }
    }

    private func loadGroups() throws -> [SourceGroup] {
        guard let stored = defaults.object(forKey: Self.key) else { return [] }
        guard let data = stored as? Data,
              let groups = try? JSONDecoder().decode([SourceGroup].self, from: data),
              SourceGroupConfiguration.validate(groups)
        else { throw SourceGroupMutationError.invalidConfiguration }
        return groups
    }

    private func mutate<Result>(_ edit: (inout [SourceGroup]) throws -> Result) throws -> Result {
        try Self.mutationLock.withLock {
            let previous = try loadGroups()
            var groups = previous
            let result = try edit(&groups)
            if groups != previous {
                try writeGroups(groups)
            }
            return result
        }
    }

    private func writeGroups(_ groups: [SourceGroup]) throws {
        let limit = memberLimit
        guard groups.allSatisfy({ $0.sourceIDs.count <= limit }) else {
            throw SourceGroupMutationError.memberLimitExceeded(limit)
        }
        // Targeted edits check names and IDs before writing; overlapping labels still share one risk.
        guard SourceGroupConfiguration.validate(groups) else {
            throw SourceGroupMutationError.riskMismatch
        }
        guard let data = try? JSONEncoder().encode(groups) else {
            throw SourceGroupMutationError.invalidConfiguration
        }
        defaults.set(data, forKey: Self.key)
    }

    private func validatedName(_ name: String, in groups: [SourceGroup], excluding id: UUID? = nil) throws -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = SourceGroupConfiguration.labelKey(trimmed)
        guard !key.isEmpty else { throw SourceGroupMutationError.emptyName }
        guard !groups.contains(where: { $0.id != id && SourceGroupConfiguration.labelKey($0.label) == key }) else {
            throw SourceGroupMutationError.nameTaken
        }
        return trimmed
    }

    private func validateRisk(_ members: Set<UUID>, risk: SourceGroupRisk) throws {
        let highRiskIDs = HighRiskSourceStore(defaults: defaults).ids
        guard members.allSatisfy({ highRiskIDs.contains($0) == (risk == .highRisk) }) else {
            throw SourceGroupMutationError.riskMismatch
        }
    }
}
