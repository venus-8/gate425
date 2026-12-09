import Foundation

/// How long a new agent approval waits for a person.
///
/// The free default is 180 s for everyone. A subscriber may pick 1, 3, 5 or 10 minutes; a locked
/// gate ignores whatever is stored. The client operation budget is the longest choice plus 30 s,
/// so the client is still reading when that choice answers.
enum ApprovalWait {
    /// What a free user gets, and what the picker shows while the gate is locked.
    static let defaultSeconds: TimeInterval = 180
    /// Settings › Agents › Approval wait, shortest first.
    static let choiceSeconds: [TimeInterval] = [60, 180, 300, 600]
    /// Added to `maximumSeconds` for `AgentClientTimeout.operation` and the Codex snippet.
    static let clientSlackSeconds: TimeInterval = 30

    /// The longest `choiceSeconds`. The client budget is this plus `clientSlackSeconds`.
    static var maximumSeconds: TimeInterval { choiceSeconds.max() ?? defaultSeconds }

    /// The wait a new approval uses. A locked gate returns the default whatever is stored.
    /// A stored value that is not one of `choiceSeconds` also returns the default: the client
    /// budget only covers the choices.
    static func effectiveSeconds(stored: TimeInterval, gateUnlocked: Bool) -> TimeInterval {
        guard gateUnlocked, choiceSeconds.contains(stored) else { return defaultSeconds }
        return stored
    }

    /// What the Settings picker shows, and whether a pick is stored.
    ///
    /// Locked: the picker shows 3 minutes. A pick is refused (the caller opens Settings ›
    /// Subscription) and the stored value stays, the same shape as PIN validity.
    struct PickerDecision: Equatable {
        var stored: TimeInterval
        var gateUnlocked: Bool

        var displayedSeconds: TimeInterval {
            gateUnlocked
                ? ApprovalWait.effectiveSeconds(stored: stored, gateUnlocked: true)
                : ApprovalWait.defaultSeconds
        }

        /// The value to store, or nil when the pick must not change anything.
        func storedAfterPick(_ pick: TimeInterval) -> TimeInterval? {
            guard gateUnlocked, ApprovalWait.choiceSeconds.contains(pick) else { return nil }
            return pick
        }
    }
}
