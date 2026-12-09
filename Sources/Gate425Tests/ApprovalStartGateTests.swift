import Foundation
import Testing
@testable import Gate425

/// `ApprovalStartGate`: Allow before/after wait, wrong id, cancel, cleanup.
struct ApprovalStartGateTests {
    @Test func allowThenWaitReturnsTrue() async {
        let gate = ApprovalStartGate()
        let id = UUID()
        gate.allow(id)
        #expect(await gate.waitForAllow(id) == true)
        #expect(gate.hasEntry(for: id) == false)
    }

    @Test func waitThenAllowReturnsTrue() async {
        let gate = ApprovalStartGate()
        let id = UUID()
        let waiter = Task { await gate.waitForAllow(id) }
        // Let the waiter register before Allow.
        try? await Task.sleep(for: .milliseconds(20))
        gate.allow(id)
        #expect(await waiter.value == true)
        #expect(gate.hasEntry(for: id) == false)
    }

    @Test func allowForAnotherIdDoesNotRelease() async {
        let gate = ApprovalStartGate()
        let waiting = UUID()
        let other = UUID()
        let waiter = Task { await gate.waitForAllow(waiting) }
        try? await Task.sleep(for: .milliseconds(20))
        gate.allow(other)
        try? await Task.sleep(for: .milliseconds(40))
        #expect(waiter.isCancelled == false)
        // Still waiting: cancel to finish cleanly.
        waiter.cancel()
        #expect(await waiter.value == false)
        // The orphan Allow for `other` remains until drop.
        #expect(gate.hasEntry(for: other))
        gate.drop(other)
        #expect(gate.hasEntry(for: other) == false)
    }

    @Test func cancellingTheWaitingTaskReturnsFalsePromptly() async {
        let gate = ApprovalStartGate()
        let id = UUID()
        let waiter = Task { await gate.waitForAllow(id) }
        try? await Task.sleep(for: .milliseconds(20))
        let started = ContinuousClock.now
        waiter.cancel()
        #expect(await waiter.value == false)
        let elapsed = ContinuousClock.now - started
        #expect(elapsed < .milliseconds(500))
        #expect(gate.hasEntry(for: id) == false)
    }

    @Test func dropCleansOrphanAllowAndWakesWaiter() async {
        let gate = ApprovalStartGate()
        let orphan = UUID()
        gate.allow(orphan)
        #expect(gate.hasEntry(for: orphan))
        gate.drop(orphan)
        #expect(gate.hasEntry(for: orphan) == false)

        let waiting = UUID()
        let waiter = Task { await gate.waitForAllow(waiting) }
        try? await Task.sleep(for: .milliseconds(20))
        gate.drop(waiting)
        #expect(await waiter.value == false)
        #expect(gate.hasEntry(for: waiting) == false)
    }
}
