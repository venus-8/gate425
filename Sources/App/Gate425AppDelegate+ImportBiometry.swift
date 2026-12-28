import Foundation
import LocalAuthentication

extension Gate425AppDelegate {
    /// The one confirmation sheet of a Settings action: a fresh `LAContext` evaluated with
    /// `factor`'s policy (biometrics only, or the password). `nil` when refused or unavailable.
    /// Callers pass the localized reason shown on the prompt.
    static func confirm(reason: String, factor: VaultAtRestMode) async -> VaultAuthorization? {
        let context = factor.makeContext()
        guard context.canEvaluatePolicy(factor.policy, error: nil) else { return nil }
        let authorization = VaultAuthorization(context: context, factor: factor)
        let approved = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            authorization.context.evaluatePolicy(
                factor.policy,
                localizedReason: reason
            ) { success, _ in
                continuation.resume(returning: success)
            }
        }
        guard approved else {
            authorization.invalidate()
            return nil
        }
        return authorization
    }

    static func confirmImportWithTouchID(reason: String) async -> VaultAuthorization? {
        await confirm(reason: reason, factor: .biometric)
    }
}
