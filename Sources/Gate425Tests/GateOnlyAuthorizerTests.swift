#if DEBUG
import Foundation
import Testing
@testable import Gate425

/// The UI-test stub authorizer: the panel's Allow/Deny drive the Broker with no `LAContext`
/// evaluation, so the approval panel can be exercised on a machine with no Touch ID.
struct GateOnlyAuthorizerTests {
    private static func request() -> AuthorizationRequest {
        AuthorizationRequest(
            id: UUID(),
            clientProduct: "claude",
            clientName: "Claude Code",
            processChain: "/x/claude",
            agentPID: 1,
            owner: "ui-high-risk-kv",
            repositories: [],
            permissions: [:],
            ttlHours: 1,
            unverifiedReason: nil,
            highRiskSource: true
        )
    }

    @Test func allowOnTheGateVerifies() async {
        let gate = ApprovalStartGate()
        let request = Self.request()
        let outcome = Task { await GateOnlyAuthorizer(gate: gate).authorize(request) }
        try? await Task.sleep(for: .milliseconds(20))
        gate.allow(request.id)
        let result = await outcome.value
        #expect(result.isVerified)
        result.discardUnlock()
    }

    @Test func denyCancelsTheWaitAndDenies() async {
        let gate = ApprovalStartGate()
        let request = Self.request()
        let outcome = Task { await GateOnlyAuthorizer(gate: gate).authorize(request) }
        try? await Task.sleep(for: .milliseconds(20))
        outcome.cancel()
        let result = await outcome.value
        guard case .denied = result else {
            Issue.record("expected denied, got \(result)")
            return
        }
    }

    @Test func theStubIsOffWithoutItsLaunchFlag() {
        #expect(UITestStub.isActive == false)
        #expect(UITestStub.authorizer(gate: ApprovalStartGate()) == nil)
    }
}
#endif
