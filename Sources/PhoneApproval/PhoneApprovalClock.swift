import Foundation

/// A scheduled action that can be withdrawn before it fires.
@MainActor
protocol PhoneApprovalScheduledAction: AnyObject {
    func cancel()
}

/// Injectable clock for delivery / Face ID / attach / idle timers (sibling: `AgentAccessClock`).
@MainActor
protocol PhoneApprovalClock: AnyObject {
    var now: Date { get }
    /// Monotonic time that keeps counting while the Mac sleeps and ignores wall-clock changes.
    var monotonicNow: ContinuousClock.Instant { get }
    /// Runs `action` on the main actor at (or soon after) `date`, unless cancelled first.
    func schedule(at date: Date, _ action: @escaping @MainActor () -> Void) -> any PhoneApprovalScheduledAction
}

/// Wall-clock time and `Task.sleep`.
@MainActor
final class SystemPhoneApprovalClock: PhoneApprovalClock {
    init() {}

    var now: Date { Date() }

    var monotonicNow: ContinuousClock.Instant { ContinuousClock.now }

    func schedule(at date: Date, _ action: @escaping @MainActor () -> Void) -> any PhoneApprovalScheduledAction {
        let handle = TaskScheduledAction()
        let delay = max(0, date.timeIntervalSinceNow)
        handle.task = Task { @MainActor in
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled else { return }
            action()
        }
        return handle
    }
}

@MainActor
private final class TaskScheduledAction: PhoneApprovalScheduledAction {
    var task: Task<Void, Never>?

    func cancel() {
        task?.cancel()
        task = nil
    }
}

extension ContinuousClock.Instant {
    /// Seconds from `self` to `later` (negative when `later` is earlier).
    func seconds(until later: ContinuousClock.Instant) -> TimeInterval {
        let components = (later - self).components
        return TimeInterval(components.seconds) + TimeInterval(components.attoseconds) * 1e-18
    }
}
