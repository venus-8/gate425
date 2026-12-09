import Foundation
import Testing
@testable import Gate425

/// Approval wait numbers, kept verbatim. No AppSettings yet.
struct ApprovalWaitTests {
    @Test func freeUserGets180Seconds() {
        #expect(ApprovalWait.defaultSeconds == 180)
        #expect(ApprovalWait.effectiveSeconds(stored: 600, gateUnlocked: false) == 180)
        #expect(ApprovalWait.effectiveSeconds(stored: 60, gateUnlocked: false) == 180)
        #expect(ApprovalWait.effectiveSeconds(stored: 1, gateUnlocked: false) == 180)
        #expect(
            ApprovalWait.PickerDecision(stored: 600, gateUnlocked: false).displayedSeconds == 180
        )
    }

    @Test func subscriberChoiceIsUsed() {
        for choice in ApprovalWait.choiceSeconds {
            #expect(ApprovalWait.effectiveSeconds(stored: choice, gateUnlocked: true) == choice)
        }
        #expect(ApprovalWait.effectiveSeconds(stored: 1, gateUnlocked: true) == 180)
        #expect(ApprovalWait.maximumSeconds == 600)
        #expect(ApprovalWait.choiceSeconds == [60, 180, 300, 600])
    }

    @Test func freeUsersPickDoesNotChangeTheValue() {
        var stored: TimeInterval = 600
        let decision = ApprovalWait.PickerDecision(stored: stored, gateUnlocked: false)
        #expect(decision.displayedSeconds == 180)
        if let next = decision.storedAfterPick(60) { stored = next }
        if let next = decision.storedAfterPick(600) { stored = next }
        #expect(decision.storedAfterPick(60) == nil)
        #expect(stored == 600)
        #expect(ApprovalWait.effectiveSeconds(stored: stored, gateUnlocked: false) == 180)

        var paid = ApprovalWait.defaultSeconds
        let open = ApprovalWait.PickerDecision(stored: paid, gateUnlocked: true)
        paid = open.storedAfterPick(600) ?? paid
        #expect(paid == 600)
        #expect(ApprovalWait.effectiveSeconds(stored: paid, gateUnlocked: true) == 600)
    }

    @Test func clientOperationBudgetOutlastsTheLongestApproval() {
        #expect(AgentClientTimeout.connect == .seconds(10))
        #expect(AgentClientTimeout.operation == .seconds(
            ApprovalWait.maximumSeconds + ApprovalWait.clientSlackSeconds
        ))
        #expect(AgentClientTimeout.operation > .seconds(ApprovalWait.maximumSeconds))
        #expect(AgentClientTimeout.connect < AgentClientTimeout.operation)
    }
}
