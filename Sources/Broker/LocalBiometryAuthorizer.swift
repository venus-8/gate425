import Foundation
import LocalAuthentication

/// Touch ID on this Mac (deployment 2). A fresh `LAContext` per request, evaluated with
/// `.deviceOwnerAuthenticationWithBiometrics`: no login-password fallback (owner, 2026-11-27),
/// and the fallback button is hidden. The evaluated context is what the vault's biometric
/// keychain ACL accepts, so it is returned as the unlock.
///
/// Order: create context → `canEvaluatePolicy` (fail → `.unavailable` at once so a Mac
/// with no authorizer still answers `no_authorizer` fast) → wait for Allow on `gate` → evaluate.
/// The sheet is drawn by the system; its text is `AuthorizationRequest.summary`, which carries no
/// agent-written text.
struct LocalBiometryAuthorizer: Authorizer {
    let gate: ApprovalStartGate

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        guard !Task.isCancelled else { return .denied }
        // A fresh context per request, deliberately: a reused one can hand back a cached success,
        // and every grant must be a new decision by the owner.
        let context = LAContext()
        context.localizedFallbackTitle = ""
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return .unavailable
        }
        let allowed = await gate.waitForAllow(request.id)
        guard allowed, !Task.isCancelled else {
            context.invalidate()
            return .denied
        }
        let authorization = VaultAuthorization(context: context)
        let reason = request.summary
        // The completion-handler form: `LAContext` is not `Sendable`; only a Bool and an Int
        // cross from the reply queue.
        let (success, errorCode) = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<(Bool, Int?), Never>) in
                authorization.context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: reason
                ) { success, error in
                    continuation.resume(returning: (success, (error as? LAError)?.code.rawValue))
                }
            }
        } onCancel: {
            // Dismisses a sheet that is still up; the evaluation then fails with `appCancel`.
            authorization.invalidate()
        }
        guard success, !authorization.isInvalidated, !Task.isCancelled else {
            authorization.invalidate()
            return Self.unavailableCodes.contains(errorCode ?? 0) ? .unavailable : .denied
        }
        return .verified(.biometric(authorization))
    }

    /// Biometry became unusable between `canEvaluatePolicy` and the evaluation.
    private static let unavailableCodes: Set<Int> = [
        LAError.Code.biometryNotAvailable.rawValue,
        LAError.Code.biometryNotEnrolled.rawValue,
        LAError.Code.biometryLockout.rawValue,
    ]
}
