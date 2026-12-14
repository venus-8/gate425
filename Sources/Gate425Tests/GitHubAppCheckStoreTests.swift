import Foundation
import Testing
@testable import Gate425

@MainActor
struct GitHubAppCheckStoreTests {
    private let appID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000001")!
    private let fingerprint = "9f4a…c21e"

    private func sampleApp(fingerprint: String?) -> GitHubAppRecord {
        GitHubAppRecord(
            id: appID,
            appID: "948210",
            alias: "acme-ci-broker",
            atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.keychainAccount(for: appID, mode: .biometric),
            keyFingerprintSHA256: fingerprint,
            keyBits: 2048,
            keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }

    private func sampleReport(signingKey: GitHubAppSigningKey? = nil) -> GitHubAppCheckReport {
        GitHubAppCheckReport(
            steps: [.ok(.unlock), .ok(.jwt), .ok(.getApp), .ok(.installations), .ok(.mint), .ok(.revoke)],
            appName: "acme-ci-broker",
            owners: ["acme-org"],
            signingKey: signingKey
        )
    }

    @Test func keepsReportAcrossNewViewRead() {
        let store = GitHubAppCheckStore()
        let app = sampleApp(fingerprint: fingerprint)
        let report = sampleReport(signingKey: GitHubAppSigningKey(app: app, fingerprint: fingerprint))
        let checkedAt = Date(timeIntervalSince1970: 1_701_000_000)
        store.record(report, matching: [app], checkedAt: checkedAt)

        // A new view would hold the same store from the app delegate.
        let again = store.entry(matching: sampleApp(fingerprint: fingerprint))
        #expect(again?.report == report)
        #expect(again?.checkedAt == checkedAt)
        #expect(again?.report.signingKey?.fingerprint == fingerprint)
    }

    @Test func hidesAfterFingerprintChange() {
        let store = GitHubAppCheckStore()
        let app = sampleApp(fingerprint: fingerprint)
        let report = sampleReport(signingKey: GitHubAppSigningKey(app: app, fingerprint: fingerprint))
        store.record(report, matching: [app])

        #expect(store.entry(matching: sampleApp(fingerprint: fingerprint)) != nil)
        #expect(store.entry(matching: sampleApp(fingerprint: "rotated-fp")) == nil)
        #expect(store.entry(for: appID) != nil)
    }

    @Test func dropsOnRemove() {
        let store = GitHubAppCheckStore()
        let app = sampleApp(fingerprint: fingerprint)
        let report = sampleReport(signingKey: GitHubAppSigningKey(app: app, fingerprint: fingerprint))
        store.record(report, matching: [app])
        store.remove(id: appID)
        #expect(store.entry(for: appID) == nil)
        #expect(store.entry(matching: sampleApp(fingerprint: fingerprint)) == nil)
    }

    @Test func skipsStoreWithoutASignatureAndPreservesFailureFeedback() {
        let store = GitHubAppCheckStore()
        let report = GitHubAppCheckReport(
            steps: [.failed(.unlock, message: "Touch ID was refused")], appName: nil, owners: nil
        )
        #expect(store.record(report, matching: [sampleApp(fingerprint: fingerprint)]) == report)
        #expect(store.entry(for: appID) == nil)
    }

    @Test func lateOldReportCannotReplaceCurrentKeyReport() {
        let store = GitHubAppCheckStore()
        let original = sampleApp(fingerprint: fingerprint)
        let replacement = sampleApp(fingerprint: "rotated-fp")
        let current = sampleReport(signingKey: GitHubAppSigningKey(app: replacement, fingerprint: "rotated-fp"))
        store.record(current, matching: [replacement])

        let stale = sampleReport(signingKey: GitHubAppSigningKey(app: original, fingerprint: fingerprint))
        #expect(store.record(stale, matching: [replacement]) == nil)
        #expect(store.entry(matching: replacement)?.report == current)
    }

    @Test func rejectsReportAfterAppIDChangesEvenWithTheSameKey() {
        let store = GitHubAppCheckStore()
        let original = sampleApp(fingerprint: fingerprint)
        let report = sampleReport(signingKey: GitHubAppSigningKey(app: original, fingerprint: fingerprint))
        var changed = original
        changed.appID = "448210"
        #expect(store.record(report, matching: [changed]) == nil)
        #expect(store.entry(for: original.id) == nil)
    }

    @Test func reportCarriesNoTokenValues() {
        let report = sampleReport()
        // GitHubAppCheckReport fields are steps / appName / owners only; no token string.
        #expect(report.appName == "acme-ci-broker")
        #expect(report.owners == ["acme-org"])
        for step in report.steps {
            #expect(step.message == nil || step.message?.contains("ghs_") == false)
            #expect(step.message?.contains("token") != true)
        }
    }
}
