import Foundation
import Testing
@testable import Gate425

struct BroadGrantTests {
    private let normal: [String: PolicyPermissionLevel] = [
        "contents": .write,
        "pull_requests": .write,
        "issues": .write,
        "metadata": .read,
    ]

    @Test func normalNarrowRequestHasNoReasons() {
        let reasons = BroadGrant.reasons(
            repositories: ["infra-tf", "api"],
            permissions: ["contents": .write, "pull_requests": .write],
            normal: normal
        )
        #expect(reasons.isEmpty)
    }

    @Test func fullNormalSetOnNamedReposIsNotElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: normal,
            normal: normal
        )
        #expect(reasons.isEmpty)
    }

    @Test func ownerWideRepositoriesAloneHaveNoReasons() {
        let reasons = BroadGrant.reasons(
            repositories: ["*"],
            permissions: ["contents": .write],
            normal: normal
        )
        #expect(reasons.isEmpty)
    }

    @Test func ownerWideIsListedBesideAnElevatedPermission() {
        let reasons = BroadGrant.reasons(
            repositories: ["*"],
            permissions: ["workflows": .write],
            normal: normal
        )
        #expect(reasons == [.allRepositories, .elevatedPermission(name: "workflows", level: "write")])
        #expect(BroadGrant.severity(of: reasons) == .severe)
    }

    @Test func ownerWideOfAHighRiskSourceIsAReason() {
        let reasons = BroadGrant.reasons(
            repositories: ["*"],
            permissions: normal,
            normal: normal,
            highRiskSource: true
        )
        #expect(reasons == [.allRepositories])
    }

    @Test func adminPermissionIsElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: ["contents": .admin],
            normal: normal
        )
        #expect(reasons == [.adminPermission("contents")])
    }

    @Test func workflowsWriteIsElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: ["workflows": .write],
            normal: normal
        )
        #expect(reasons == [.elevatedPermission(name: "workflows", level: "write")])
    }

    @Test func administrationWriteIsElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: ["administration": .write],
            normal: normal
        )
        #expect(reasons == [.elevatedPermission(name: "administration", level: "write")])
    }

    @Test func levelAboveNormalIsElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: ["metadata": .write],
            normal: normal
        )
        #expect(reasons == [.elevatedPermission(name: "metadata", level: "write")])
    }

    @Test func workflowsAdminUsesAdminReasonNotElevated() {
        let reasons = BroadGrant.reasons(
            repositories: ["api"],
            permissions: ["workflows": .admin],
            normal: normal
        )
        #expect(reasons == [.adminPermission("workflows")])
    }

    @Test func ownerWideFullNormalHasNoReasons() {
        let reasons = BroadGrant.reasons(
            repositories: ["*"],
            permissions: normal,
            normal: normal
        )
        #expect(reasons.isEmpty)
    }

    /// Frozen CLI with no `--permission` and no repository: the normal set, a normal login.
    @Test func emptyRequestViaEvaluatorIsNormalOnOwnerWide() {
        let policy = PolicyLoader.load(data: Data("""
        {
          "version": 2,
          "grant": { "default_ttl_hours": 4, "max_ttl_hours": 24, "elevation_ttl_hours": 1, "max_r2_ttl_minutes": 720 },
          "normal": {
            "contents": "write",
            "issues": "write",
            "metadata": "read",
            "pull_requests": "write"
          }
        }
        """.utf8))
        let decision = PolicyEvaluator.evaluate(
            policy: policy,
            owner: "acme",
            requestedRepositories: nil,
            requestedPermissions: nil,
            requestedTTLHours: nil
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.tier == .normal)
        #expect(allowance.repositories == ["*"])
        #expect(allowance.ttlHours == 4)
    }

    @Test func reasonLinesMatchStitchCopy() {
        #expect(
            BroadGrant.reasonLine(.allRepositories, owner: "globex-org")
                == "All repositories of globex-org"
        )
        #expect(
            BroadGrant.reasonLine(.elevatedPermission(name: "workflows", level: "write"), owner: "x")
                == "workflows: write (above the normal tier)"
        )
        #expect(
            BroadGrant.reasonLine(.adminPermission("contents"), owner: "x") == "contents: admin"
        )
    }

    @Test func confirmationAllowDisabledUntilChecked() {
        var state = BroadGrantConfirmationState(severity: .severe)
        #expect(!state.canAllow)
        state.setUnderstood(true)
        #expect(state.canAllow)
        state.setUnderstood(false)
        #expect(!state.canAllow)
    }

    @Test func mildConfirmationAllowsWithoutToggle() {
        var state = BroadGrantConfirmationState(severity: .mild)
        #expect(state.canAllow)
        state.setUnderstood(false)
        #expect(state.canAllow)
    }

    @Test func severityActionsReadOnNamedRepoIsMild() {
        let reasons = BroadGrant.reasons(
            repositories: ["gate425"],
            permissions: ["actions": .read],
            normal: normal
        )
        #expect(reasons == [.elevatedPermission(name: "actions", level: "read")])
        #expect(BroadGrant.severity(of: reasons) == .mild)
    }

    @Test func severityAdministrationWriteOnNamedRepoIsSevere() {
        let reasons = BroadGrant.reasons(
            repositories: ["backlog-v1"],
            permissions: ["administration": .write, "contents": .write, "pull_requests": .write],
            normal: normal
        )
        #expect(reasons == [.elevatedPermission(name: "administration", level: "write")])
        #expect(BroadGrant.severity(of: reasons) == .severe)
    }

    @Test func severityAdministrationReadIsMild() {
        let reasons: [BroadReason] = [.elevatedPermission(name: "administration", level: "read")]
        #expect(BroadGrant.severity(of: reasons) == .mild)
    }

    @Test func severityAdminIsSevere() {
        let reasons: [BroadReason] = [.adminPermission("contents")]
        #expect(BroadGrant.severity(of: reasons) == .severe)
    }

    @Test func severityOwnerWideIsSevere() {
        let reasons: [BroadReason] = [.allRepositories]
        #expect(BroadGrant.severity(of: reasons) == .severe)
    }

    @Test func severityAboveTierPlusOwnerWideIsSevere() {
        let reasons: [BroadReason] = [
            .allRepositories,
            .elevatedPermission(name: "actions", level: "read"),
        ]
        #expect(BroadGrant.severity(of: reasons) == .severe)
    }

    @Test func emphasisedKeysCoverAdminAndElevated() {
        let keys = BroadGrant.emphasisedPermissionKeys(reasons: [
            .adminPermission("issues"),
            .elevatedPermission(name: "workflows", level: "write"),
            .allRepositories,
        ])
        #expect(keys == Set(["workflows", "issues"]))
    }
}
