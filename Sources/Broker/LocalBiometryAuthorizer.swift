import Foundation
import LocalAuthentication

/// Confirmation on this Mac (deployment 2). A fresh `LAContext` per request, evaluated with the
/// policy of the request's `factor`: biometrics only, with the fallback button hidden (no
/// login-password fallback, owner, 2026-11-27), or `.deviceOwnerAuthentication` for a `password`
/// source on a Mac without biometry (owner, 2026-12-22). The evaluated context is what the
/// vault's keychain ACL accepts, so it is returned as the unlock.
///
/// Order: create context → `canEvaluatePolicy` (fail → `.unavailable` at once so a Mac
/// with no authorizer still answers `no_authorizer` fast) → wait for Allow on `gate` → evaluate.
/// The sheet is drawn by the system; its text is `AuthorizationRequest.summary`, which carries no
/// agent-written text.
struct LocalBiometryAuthorizer: Authorizer {
    let gate: ApprovalStartGate

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        guard !Task.isCancelled else { return .denied }
        guard let factor = request.factor else { return .unavailable }
        // A fresh context per request, deliberately: a reused one can hand back a cached success,
        // and every grant must be a new decision by the owner.
        let context = factor.makeContext()
        guard context.canEvaluatePolicy(factor.policy, error: nil) else {
            return .unavailable
        }
        let allowed = await gate.waitForAllow(request.id)
        guard allowed, !Task.isCancelled else {
            context.invalidate()
            return .denied
        }
        let authorization = VaultAuthorization(context: context, factor: factor)
        let reason = request.summary
        // The completion-handler form: `LAContext` is not `Sendable`; only a Bool and an Int
        // cross from the reply queue.
        let (success, errorCode) = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<(Bool, Int?), Never>) in
                authorization.context.evaluatePolicy(
                    factor.policy,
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
        return .verified(authorization)
    }

    /// Biometry (or the password) became unusable between `canEvaluatePolicy` and the evaluation.
    private static let unavailableCodes: Set<Int> = [
        LAError.Code.biometryNotAvailable.rawValue,
        LAError.Code.biometryNotEnrolled.rawValue,
        LAError.Code.biometryLockout.rawValue,
        LAError.Code.passcodeNotSet.rawValue,
    ]
}
