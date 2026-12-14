import Foundation
import Testing
@testable import Gate425

@MainActor
struct KubernetesImportProbeStateTests {
    @Test func lateVerificationSuccessCannotEnableImportForRejectedTarget() {
        var probe = KubernetesImportProbeState()
        let old = probe.beginVerification(context: "cluster", namespace: "first", serviceAccount: "runner")
        let oldSuccess = { probe.finishVerification(old, result: .success(())) }
        let current = probe.beginVerification(context: "cluster", namespace: "second", serviceAccount: "runner")
        let failure = KubernetesProviderError.upstream(status: 403, message: "forbidden")
        probe.finishVerification(current, result: .failure(failure))

        oldSuccess()
        #expect(probe.verifiedLine == nil)
        #expect(probe.errorMessage == KubernetesSettingsFormatting.errorSentence(failure))
        #expect(!KubernetesRootImport.canSubmit(
            identity: .rootAdmin(display: "fixture"),
            namespace: current.namespace,
            serviceAccount: current.serviceAccount,
            verifySucceeded: probe.verifySucceeded
        ))
    }

    @Test func lateVerificationFailureCannotEraseNewerSuccess() {
        var probe = KubernetesImportProbeState()
        let old = probe.beginVerification(context: "cluster", namespace: "agents", serviceAccount: "first")
        let oldFailure = { probe.finishVerification(old, result: .failure(URLError(.timedOut))) }
        let current = probe.beginVerification(context: "cluster", namespace: "agents", serviceAccount: "second")
        probe.finishVerification(current, result: .success(()))

        oldFailure()
        #expect(probe.verifiedLine == KubernetesSettingsFormatting.verifiedTokenRequestLine(
            namespace: "agents", serviceAccount: "second"
        ))
        #expect(probe.errorMessage == nil)
    }

    @Test func invalidatedVerificationCannotBeRestoredByOldSuccess() {
        var probe = KubernetesImportProbeState()
        let old = probe.beginVerification(context: "cluster", namespace: "agents", serviceAccount: "runner")
        probe.invalidateVerification()
        probe.finishVerification(old, result: .success(()))

        #expect(!probe.verifySucceeded)
        #expect(probe.verifiedLine == nil)
    }

    @Test func createInOldContextCannotKeepNewContextLoadingOrFinishItsCreate() {
        var probe = KubernetesImportProbeState()
        let first = probe.beginCreation()
        let finishFirst = { probe.finishCreation(first) }
        #expect(probe.isLoading)

        // The second context has finished listing, so its Create action should be available.
        _ = probe.beginDiscovery()
        #expect(!probe.isLoading)
        let second = probe.beginCreation()

        finishFirst()
        #expect(probe.isLoading)
        probe.finishCreation(second)
        #expect(!probe.isLoading)
    }
}
