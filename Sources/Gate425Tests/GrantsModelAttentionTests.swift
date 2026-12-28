import Foundation
import Testing
@testable import Gate425

/// `GrantsModel.onAttentionNeeded` and verifying-id pruning.
@MainActor
struct GrantsModelAttentionTests {
    @Test func attentionFiresOncePerNewIdNotOnRepeatOrRemoval() {
        let model = Self.makeModel()
        var attentionCount = 0
        model.onAttentionNeeded = { attentionCount += 1 }

        let idA = UUID()
        let idB = UUID()
        let first = Self.snapshot(revision: 1, pending: [Self.pending(id: idA, startedAt: Date(timeIntervalSince1970: 1))])
        model.apply(first)
        #expect(attentionCount == 1)

        // Same pending set, newer revision: no new id → no attention.
        model.apply(Self.snapshot(revision: 2, pending: first.pendingAuthorizations))
        #expect(attentionCount == 1)

        // Second id appears → one more fire.
        model.apply(Self.snapshot(
            revision: 3,
            pending: [
                Self.pending(id: idA, startedAt: Date(timeIntervalSince1970: 1)),
                Self.pending(id: idB, startedAt: Date(timeIntervalSince1970: 2)),
            ]
        ))
        #expect(attentionCount == 2)

        // Removal alone does not fire.
        model.apply(Self.snapshot(revision: 4, pending: [Self.pending(id: idB, startedAt: Date(timeIntervalSince1970: 2))]))
        #expect(attentionCount == 2)

        model.apply(Self.snapshot(revision: 5, pending: []))
        #expect(attentionCount == 2)
    }

    @Test func allowMarksVerifyingAndApplyPrunesGateAndVerifying() {
        let gate = ApprovalStartGate()
        let model = Self.makeModel(gate: gate)
        let id = UUID()
        model.apply(Self.snapshot(revision: 1, pending: [Self.pending(id: id, startedAt: Date())]))
        model.allow(requestID: id)
        #expect(model.verifyingRequestIDs.contains(id))
        #expect(gate.hasEntry(for: id))

        model.apply(Self.snapshot(revision: 2, pending: []))
        #expect(model.verifyingRequestIDs.isEmpty)
        #expect(gate.hasEntry(for: id) == false)
    }

    private static func makeModel(gate: ApprovalStartGate = ApprovalStartGate()) -> GrantsModel {
        let clock = FakeClock()
        let minters = FakeMinterFactory(clock: clock)
        let broker = Broker(
            policy: BrokerTests.policy,
            authorizer: FakeAuthorizer(.hang),
            keySource: FakeKeySource(),
            makeMinter: { _ in minters.make() },
            audit: FakeAuditSink(),
            clock: clock,
            ttlRange: { .standard },
            approvalTimeout: 30
        )
        return GrantsModel(broker: broker, approvalGate: gate)
    }

    private static func snapshot(revision: UInt64, pending: [PendingAuthorizationSummary]) -> BrokerSnapshot {
        BrokerSnapshot(revision: revision, grants: [], pendingAuthorizations: pending, recentRequests: [])
    }

    private static func pending(id: UUID, startedAt: Date) -> PendingAuthorizationSummary {
        PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: id,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "/opt/claude",
                agentPID: 1,
                owner: "acme",
                repositories: ["*"],
                permissions: ["contents": "read"],
                ttlHours: 4,
                unverifiedReason: nil
            ),
            startedAt: startedAt,
            deadline: startedAt.addingTimeInterval(180),
            waiters: 1
        )
    }
}
