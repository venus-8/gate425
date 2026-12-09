import Foundation
import LocalAuthentication

extension Gate425AppDelegate {
    /// Fresh biometrics-only context for a Settings import (Infisical or Kubernetes).
    /// `nil` when refused or unavailable. Callers pass the localized reason shown on the prompt.
    /// The evaluated context is confirmation only: the keychain write uses its own ACL.
    static func confirmImportWithTouchID(reason: String) async -> VaultAuthorization? {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return nil
        }
        let authorization = VaultAuthorization(context: context)
        let approved = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            authorization.context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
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
}
