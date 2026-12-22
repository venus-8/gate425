import Foundation
import Testing
@testable import Gate425

@Suite struct SourceGroupSettingsTests {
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

    @Test func persistsGroupsAndClampsSettings() throws {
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
}
