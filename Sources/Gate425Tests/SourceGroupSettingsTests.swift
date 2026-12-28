import Foundation
import Testing
@testable import Gate425

@Suite struct SourceGroupSettingsTests {
    @Test func labelEligibilityNamesEachReasonTheStoreRejects() throws {
        let suite = "SourceGroupSettingsTests.eligibility.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let source = UUID()
        let group = SourceGroup(label: "team", risk: .ordinary, sourceIDs: [source, UUID()])
        #expect(store.save([group]))
        #expect(store.eligibleGroups == [group])
        defaults.set(1, forKey: "sourceGroups.memberLimit")
        HighRiskSourceStore(defaults: defaults).save([source])
        #expect(store.eligibleGroups.isEmpty)
        #expect(SourceGroupConfiguration.eligibilityIssues(
            for: group, memberLimit: store.memberLimit, highRiskSourceIDs: [source]
        ) == [.memberLimitExceeded(1), .sourceRiskChanged])
    }

    @Test func memberLimitPersistsOnlyWhenAnInRangeDraftIsCommitted() throws {
        let suite = "SourceGroupSettingsTests.limitEdit.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let members = Set((0..<3).map { _ in UUID() })
        #expect(store.save([SourceGroup(label: "three", risk: .ordinary, sourceIDs: members)]))
        var edit = LabelMemberLimitEdit(store: store)
        for input in ["1", "15", "150"] { edit.updateText(input) }
        #expect(store.memberLimit == 10)
        edit.commit()
        #expect(edit.text == "10")
        #expect(edit.rejectedRange == 3...100)
        edit.commit()
        #expect(edit.rejectedRange == 3...100)
        edit.updateText("text")
        edit.commit()
        #expect(edit.text == "10")
        #expect(edit.rejectedRange == 3...100)
        edit.updateText("2")
        edit.commit()
        #expect(edit.text == "10")
        #expect(edit.rejectedRange == 3...100)
        edit.updateText("11")
        #expect(edit.rejectedRange == nil)
        #expect(store.memberLimit == 10)
        edit.commit()
        #expect(edit.text == "11")
        #expect(store.memberLimit == 11)
    }

    @Test(arguments: [false, true])
    func restoresTheLabelAfterRevertingRiskUnlessItWasClearedOrChanged(explicitlyStored: Bool) {
        let ordinary = SettingsLabelOption(id: UUID(), name: "Team", risk: .ordinary, sourceCount: 1)
        let highRisk = SettingsLabelOption(id: UUID(), name: "Release", risk: .highRisk, sourceCount: 1)
        let options = [ordinary, highRisk]
        let original: SettingsLabelSelection = explicitlyStored ? .existing(ordinary.id) : .draft("Team draft")
        var change = SettingsLabelRiskChange()

        let hidden = change.selectionAfterChange(from: .ordinary, to: .highRisk, selection: original, options: options)
        #expect(hidden == nil)
        #expect(change.suspended == original)
        #expect(change.selectionAfterChange(from: .highRisk, to: .ordinary, selection: hidden, options: options) == original)
        #expect(change.suspended == nil)

        _ = change.selectionAfterChange(from: .ordinary, to: .highRisk, selection: original, options: options)
        change.clearSuspended()
        #expect(change.selectionAfterChange(from: .highRisk, to: .ordinary, selection: nil, options: options) == nil)

        _ = change.selectionAfterChange(from: .ordinary, to: .highRisk, selection: original, options: options)
        change.clearSuspended()
        let replacement = SettingsLabelSelection.existing(highRisk.id)
        #expect(change.selectionAfterChange(from: .highRisk, to: .ordinary, selection: replacement, options: options) == nil)
        #expect(change.selectionAfterChange(from: .ordinary, to: .highRisk, selection: nil, options: options) == replacement)
    }

    @Test func validatesDistinctLabelsSizeAndRiskConsistency() {
        let source = UUID()
        let ordinary = SourceGroup(label: "team", risk: .ordinary, sourceIDs: [source])
        #expect(SourceGroupConfiguration.validate([ordinary]))
        #expect(!SourceGroupConfiguration.validate([
            ordinary, SourceGroup(label: "TEAM", risk: .ordinary)
        ]))
        #expect(!SourceGroupConfiguration.validate([
            ordinary, SourceGroup(label: "urgent", risk: .highRisk, sourceIDs: [source])
        ]))
        #expect(!SourceGroupConfiguration.validate([
            SourceGroup(label: "large", risk: .ordinary, sourceIDs: Set((0..<11).map { _ in UUID() }))
        ], memberLimit: 10, highRiskSourceIDs: []))
        #expect(!SourceGroupConfiguration.validate([ordinary], memberLimit: 10, highRiskSourceIDs: [source]))
        #expect(SourceGroupConfiguration.validate([
            SourceGroup(label: "sensitive", risk: .highRisk, sourceIDs: [source])
        ], memberLimit: 10, highRiskSourceIDs: [source]))
    }

    enum PersistenceScenario: CaseIterable {
        case legacySettings
        case targetedCrud
        case overlappingMemberships
        case rejectedAssignments
        case concurrentEdits
        case draftRiskChange
        case staleDraft
    }

    @Test(arguments: PersistenceScenario.allCases)
    func persistsGroupsAndClampsSettings(_ scenario: PersistenceScenario) async throws {
        switch scenario {
        case .legacySettings: try persistsLegacySettings()
        case .targetedCrud: try createsWhileDisabledAndUpdatesAndRemovesOnlyTheTargetLabel()
        case .overlappingMemberships: try replacingClearingAndDroppingPreserveUnrelatedMemberships()
        case .rejectedAssignments: try rejectsFullMismatchedAndDuplicateLabelsWithoutRemovingTheOldMembership()
        case .concurrentEdits: try await concurrentTargetedEditsRetainBothWriters()
        case .draftRiskChange: riskChangeExplicitlyDeselectsIncompatibleAndUnavailableMembers()
        case .staleDraft: try staleMembersRemainIneligibleAndConcurrentChangesAreNotOverwritten()
        }
    }

    private func persistsLegacySettings() throws {
        let suite = "SourceGroupSettingsTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        #expect(store.memberLimit == 10)
        store.enabled = true
        store.memberLimit = 200
        let group = SourceGroup(label: "ops", risk: .ordinary, sourceIDs: [UUID()])
        #expect(store.save([group]))
        #expect(store.groups == [group])
        #expect(store.enabled)
        #expect(store.memberLimit == 100)
        let members = Set((0..<3).map { _ in UUID() })
        #expect(store.save([SourceGroup(label: "three", risk: .ordinary, sourceIDs: members)]))
        store.memberLimit = 2
        #expect(store.memberLimit == 100)
    }

    @Test func memberLimitFloorIsTheLargestSavedGroup() throws {
        let suite = "SourceGroupSettingsTests.floor.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        #expect(store.minimumMemberLimit == 1)
        let members = Set((0..<3).map { _ in UUID() })
        #expect(store.save([SourceGroup(label: "three", risk: .ordinary, sourceIDs: members)]))
        #expect(store.minimumMemberLimit == 3)
        store.memberLimit = 2
        #expect(store.memberLimit == 10)
        store.memberLimit = 3
        #expect(store.memberLimit == 3)
    }

    @Test func explicitApprovalPlanRejectsDuplicatesRiskChangesAndMixedRisk() throws {
        let trigger = UUID()
        let first = UUID()
        let second = UUID()
        let ordinary = AuthorizationBatchMember(
            subject: .kv(sourceID: first), sourceID: first, label: "runtime", highRisk: false
        )
        let highRisk = AuthorizationBatchMember(
            subject: .r2(profileID: second), sourceID: second, label: "production", highRisk: true
        )
        #expect(throws: AuthorizationBatchPlanError.mixedRisk) {
            try AuthorizationBatchPlan.make(
                members: [ordinary, highRisk], triggerSourceID: trigger,
                currentHighRiskSourceIDs: [second], memberLimit: 10
            )
        }
        #expect(throws: AuthorizationBatchPlanError.duplicateMember) {
            try AuthorizationBatchPlan.make(
                members: [ordinary, ordinary], triggerSourceID: trigger,
                currentHighRiskSourceIDs: [], memberLimit: 10
            )
        }
        #expect(throws: AuthorizationBatchPlanError.riskChanged) {
            try AuthorizationBatchPlan.make(
                members: [ordinary], triggerSourceID: trigger,
                currentHighRiskSourceIDs: [first], memberLimit: 10
            )
        }
        let plan = try AuthorizationBatchPlan.make(
            members: [ordinary], triggerSourceID: trigger,
            currentHighRiskSourceIDs: [], memberLimit: 10
        )
        #expect(plan.members == [ordinary])
    }

    @Test func batchStagingDiscardsEverythingWhenAnyTargetFails() {
        var discarded: [Int] = []
        #expect(throws: AuthorizationBatchStagingError.mismatch) {
            try AuthorizationBatchStager.stage(
                [1, 2, 3],
                load: { $0 },
                matches: { target, credential in target != 2 && target == credential },
                discard: { discarded.append($0) }
            )
        }
        #expect(discarded == [2, 1])
    }

    @Test func riskChangedGroupRemainsEditableButIsNotEligible() throws {
        let suite = "SourceGroupSettingsTests.risk-change.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let sourceID = UUID()
        let store = SourceGroupSettingsStore(defaults: defaults)
        let group = SourceGroup(label: "ops", risk: .ordinary, sourceIDs: [sourceID])
        #expect(store.save([group]))
        HighRiskSourceStore(defaults: defaults).save([sourceID])
        #expect(store.groups == [group])
        #expect(store.eligibleGroups.isEmpty)
    }

    private func createsWhileDisabledAndUpdatesAndRemovesOnlyTheTargetLabel() throws {
        let suite = "SourceGroupSettingsTests.mutations.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let otherWriter = SourceGroupSettingsStore(defaults: defaults)
        let source = UUID()
        HighRiskSourceStore(defaults: defaults).save([source])

        let first = try store.create(name: "  Ops  ", risk: .ordinary)
        #expect(!store.enabled)
        #expect(store.groups == [SourceGroup(id: first, label: "Ops", risk: .ordinary)])
        let second = try otherWriter.create(name: "runtime", risk: .ordinary)
        #expect(throws: SourceGroupMutationError.riskMismatch) {
            try store.update(id: first, name: "Ops", risk: .ordinary, memberIDs: [source])
        }
        try store.update(id: first, name: "OPS", risk: .highRisk, memberIDs: [source])
        #expect(store.labels(of: source) == [
            SourceGroup(id: first, label: "OPS", risk: .highRisk, sourceIDs: [source])
        ])
        try store.remove(id: first)
        #expect(store.groups.map(\.id) == [second])
        #expect(throws: SourceGroupMutationError.missingLabel) { try store.remove(id: first) }
    }

    private func replacingClearingAndDroppingPreserveUnrelatedMemberships() throws {
        let suite = "SourceGroupSettingsTests.memberships.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let source = UUID()
        let otherSource = UUID()
        let first = try store.create(name: "first", risk: .ordinary, memberIDs: [source])
        let second = try store.create(name: "second", risk: .ordinary, memberIDs: [source, otherSource])
        let assigned = try store.assign(.draft(" third "), to: source, risk: .ordinary, replacing: first)
        let third = try #require(assigned)
        #expect(store.labels(of: source).map(\.id) == [second, third])
        #expect(try store.assign(.existing(third), to: source, risk: .ordinary, replacing: third) == third)
        try store.assign(nil, to: source, risk: .ordinary)
        #expect(store.labels(of: source).map(\.id) == [second, third])
        try store.assign(nil, to: source, risk: .ordinary, replacing: third)
        #expect(store.labels(of: source).map(\.id) == [second])
        try store.assign(.existing(first), to: source, risk: .ordinary)
        try store.dropSource(source)
        try store.dropSource(source)
        #expect(store.labels(of: source).isEmpty)
        #expect(store.labels(of: otherSource).map(\.id) == [second])
        #expect(store.groups.map(\.id) == [first, second, third])
        #expect(store.groups.last?.label == "third")
    }

    private func rejectsFullMismatchedAndDuplicateLabelsWithoutRemovingTheOldMembership() throws {
        let suite = "SourceGroupSettingsTests.rejected.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        store.memberLimit = 1
        let source = UUID()
        let previous = try store.create(name: "previous", risk: .ordinary, memberIDs: [source])
        let full = try store.create(name: "Production", risk: .ordinary, memberIDs: [UUID()])
        let highRisk = try store.create(name: "sensitive", risk: .highRisk)
        let original = store.groups

        #expect(throws: SourceGroupMutationError.memberLimitExceeded(1)) {
            try store.assign(.existing(full), to: source, risk: .ordinary, replacing: previous)
        }
        #expect(throws: SourceGroupMutationError.riskMismatch) {
            try store.assign(.existing(highRisk), to: source, risk: .ordinary, replacing: previous)
        }
        #expect(throws: SourceGroupMutationError.riskMismatch) {
            try store.assign(.existing(highRisk), to: source, risk: .highRisk)
        }
        #expect(throws: SourceGroupMutationError.nameTaken) {
            try store.assign(.draft("  PRODUCTION "), to: source, risk: .ordinary, replacing: previous)
        }
        #expect(throws: SourceGroupMutationError.nameTaken) {
            try store.create(name: "production", risk: .highRisk)
        }
        #expect(throws: SourceGroupMutationError.nameTaken) {
            try store.update(id: previous, name: "pRoduction", risk: .ordinary, memberIDs: [source])
        }
        #expect(throws: SourceGroupMutationError.emptyName) {
            try store.create(name: " \n ", risk: .ordinary)
        }
        #expect(store.groups == original)
    }

    private func concurrentTargetedEditsRetainBothWriters() async throws {
        let suite = "SourceGroupSettingsTests.concurrent.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let otherWriter = SourceGroupSettingsStore(defaults: defaults)
        async let first = store.create(name: "first", risk: .ordinary)
        async let second = otherWriter.create(name: "second", risk: .highRisk)
        let expected = try await [first, second]
        #expect(Set(store.groups.map(\.id)) == Set(expected))
    }

    private func riskChangeExplicitlyDeselectsIncompatibleAndUnavailableMembers() {
        let ordinary = UUID(), high = UUID(), missing = UUID(), github = UUID()
        let rows = [
            SettingsSourceDescriptor(id: ordinary, kind: .kv, displayName: "ordinary"),
            SettingsSourceDescriptor(id: high, kind: .aws, displayName: "high"),
            SettingsSourceDescriptor(id: github, kind: .github, displayName: "github")
        ]
        let group = SourceGroup(label: "label", risk: .ordinary, sourceIDs: [ordinary, high, missing, github])
        var draft = LabelDraft(group: group, rows: rows, highRiskIDs: [high])
        #expect(draft.members == group.sourceIDs)
        #expect(!draft.matchesRisk(high))
        draft.changeRisk(.highRisk)
        #expect(draft.members == [high])
        #expect(draft.deselectedCount == 3)
        draft.changeRisk(.ordinary)
        #expect(draft.members == [ordinary])
        #expect(draft.deselectedCount == 1)
        draft.members.remove(ordinary)
        draft.changeRisk(.highRisk)
        #expect(draft.members == [high])
        #expect(draft.deselectedCount == 0)
        draft.changeRisk(.ordinary)
        #expect(draft.members.isEmpty)
        #expect(draft.deselectedCount == 1)
    }

    private func staleMembersRemainIneligibleAndConcurrentChangesAreNotOverwritten() throws {
        let suite = "LabelDraftTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = SourceGroupSettingsStore(defaults: defaults)
        let source = UUID(), other = UUID()
        let id = try store.create(name: "first", risk: .ordinary, memberIDs: [source])
        let overlap = try store.create(name: "other", risk: .ordinary, memberIDs: [source])
        let original = try #require(store.groups.first { $0.id == id })
        HighRiskSourceStore(defaults: defaults).save([source])
        try store.update(id: id, name: "renamed", risk: .ordinary, memberIDs: [source], expected: original)
        #expect(store.eligibleGroups.isEmpty)
        #expect(store.labels(of: source).count == 2)
        #expect(throws: SourceGroupMutationError.labelChanged) {
            try store.update(id: id, name: "stale", risk: .ordinary, memberIDs: [], expected: original)
        }
        let current = try #require(store.groups.first { $0.id == id })
        #expect(throws: SourceGroupMutationError.riskMismatch) {
            try store.update(id: id, name: "renamed", risk: .highRisk, memberIDs: [other], expected: current)
        }
        try store.update(id: id, name: "renamed", risk: .ordinary, memberIDs: [], expected: current)
        #expect(store.labels(of: source).map(\.id) == [overlap])
    }
}
