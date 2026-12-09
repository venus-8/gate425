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

    private func sampleReport() -> GitHubAppCheckReport {
        GitHubAppCheckReport(
            steps: [.ok(.unlock), .ok(.jwt), .ok(.getApp), .ok(.installations), .ok(.mint), .ok(.revoke)],
            appName: "acme-ci-broker",
            owners: ["acme-org"]
        )
    }

    @Test func keepsReportAcrossNewViewRead() {
        let store = GitHubAppCheckStore()
        let report = sampleReport()
        let checkedAt = Date(timeIntervalSince1970: 1_701_000_000)
        store.store(id: appID, report: report, fingerprint: fingerprint, checkedAt: checkedAt)

        // A new view would hold the same store from the app delegate.
        let again = store.entry(matching: sampleApp(fingerprint: fingerprint))
        #expect(again?.report == report)
        #expect(again?.checkedAt == checkedAt)
        #expect(again?.keyFingerprintSHA256 == fingerprint)
    }

    @Test func hidesAfterFingerprintChange() {
        let store = GitHubAppCheckStore()
        store.store(id: appID, report: sampleReport(), fingerprint: fingerprint)

        #expect(store.entry(matching: sampleApp(fingerprint: fingerprint)) != nil)
        #expect(store.entry(matching: sampleApp(fingerprint: "rotated-fp")) == nil)
        #expect(store.entry(for: appID) != nil)
    }

    @Test func dropsOnRemove() {
        let store = GitHubAppCheckStore()
        store.store(id: appID, report: sampleReport(), fingerprint: fingerprint)
        store.remove(id: appID)
        #expect(store.entry(for: appID) == nil)
        #expect(store.entry(matching: sampleApp(fingerprint: fingerprint)) == nil)
    }

    @Test func skipsStoreWithoutFingerprint() {
        let store = GitHubAppCheckStore()
        store.store(id: appID, report: sampleReport(), fingerprint: "  ")
        #expect(store.entry(for: appID) == nil)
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
