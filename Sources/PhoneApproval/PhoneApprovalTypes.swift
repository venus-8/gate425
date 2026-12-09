import Foundation

/// What gate425 asks the phone to approve (mapped onto the wire request's
/// `databaseName` / `requester` / `reason` / `ttlMinutes`).
struct PhoneApprovalRequestContext: Sendable {
    let title: String
    let requester: String
    /// Untrusted display text; may be empty.
    let reason: String
    let ttlMinutes: Int
    /// Optional: the Mac UI shows the same binding code the phone does.
    var onConfirmationCode: (@MainActor @Sendable (String?) -> Void)? = nil
}

/// How a phone grant request ended for gate425 callers.
enum PhoneVerdict: Equatable, Sendable {
    case approved
    case denied
    case unavailable
    case timeout
}
