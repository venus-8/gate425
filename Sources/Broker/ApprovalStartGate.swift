import Foundation

/// Waits for the owner's Allow click before `LocalBiometryAuthorizer` starts `evaluatePolicy`
/// Shared by the UI (`GrantsModel.allow`) and that authorizer.
///
/// Security: the button only STARTS the biometric check. A grant still exists only after
/// `evaluatePolicy` succeeds (or the phone verifies). Nothing in the UI resolves an authorization
/// as verified.
final class ApprovalStartGate: @unchecked Sendable {
    private let lock = NSLock()
    /// Ids for which Allow was clicked before a waiter registered.
    private var allowed: Set<UUID> = []
    private var waiters: [UUID: CheckedContinuation<Bool, Never>] = [:]

    /// Returns `true` once `allow(id)` was called (before or after the wait started). Returns
    /// `false` when the waiting task is cancelled (Deny or the broker deadline). The entry for
    /// `id` is removed when this returns.
    func waitForAllow(_ id: UUID) async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let resume: (() -> Void)? = lock.withLock {
                    if Task.isCancelled {
                        return { continuation.resume(returning: false) }
                    }
                    if allowed.remove(id) != nil {
                        return { continuation.resume(returning: true) }
                    }
                    waiters[id] = continuation
                    return nil
                }
                resume?()
            }
        } onCancel: {
            let continuation = lock.withLock { waiters.removeValue(forKey: id) }
            continuation?.resume(returning: false)
        }
    }

    /// Records Allow for `id`. Wakes a waiting `waitForAllow` if one is registered.
    func allow(_ id: UUID) {
        let continuation: CheckedContinuation<Bool, Never>? = lock.withLock {
            if let waiting = waiters.removeValue(forKey: id) {
                return waiting
            }
            allowed.insert(id)
            return nil
        }
        continuation?.resume(returning: true)
    }

    /// Drops a pre-allow or a waiter for `id`. Called when the broker finishes that request so an
    /// Allow nobody waited on cannot leak forever.
    func drop(_ id: UUID) {
        let continuation: CheckedContinuation<Bool, Never>? = lock.withLock {
            allowed.remove(id)
            return waiters.removeValue(forKey: id)
        }
        continuation?.resume(returning: false)
    }

    /// Test aid: whether any entry remains for `id`.
    func hasEntry(for id: UUID) -> Bool {
        lock.withLock { allowed.contains(id) || waiters[id] != nil }
    }
}
