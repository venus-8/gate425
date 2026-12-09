import Foundation
import Testing
@testable import Gate425

/// Evaluator and loader against an in-test fixture policy (not the bundled `policy.json`).
struct PolicyTests {
    // MARK: - Fixture

    private static let fixtureJSON = """
        {
          "version": 2,
          "grant": { "default_ttl_hours": 4, "max_ttl_hours": 24, "elevation_ttl_hours": 1, "max_r2_ttl_minutes": 720 },
          "normal": {
            "contents": "write",
            "pull_requests": "write",
            "issues": "write",
            "metadata": "read"
          }
        }
        """.data(using: .utf8)!

    private static var fixture: PolicyDocument {
        let doc = PolicyLoader.load(data: Self.fixtureJSON)
        precondition(!doc.normal.isEmpty, "fixture must decode")
        return doc
    }

    // MARK: - Loader

    @Test func malformedJSONDeniesAll() {
        let doc = PolicyLoader.load(data: Data(#"{"version":"nope"}"#.utf8))
        #expect(doc.normal.isEmpty)
        #expect(doc.grant.maxTTLHours == 0)
        let decision = PolicyEvaluator.evaluate(
            policy: doc,
            owner: "acme",
            repo: "gate425",
            requestedPermissions: nil,
            requestedTTLHours: nil
        )
        #expect(decision == PolicyDecision.deny(.ttlUnavailable))
    }

    @Test func emptyDataDeniesAll() {
        let doc = PolicyLoader.load(data: Data())
        #expect(doc == PolicyDocument.denyAll)
    }

    // MARK: - Effective scope and tier

    @Test func namedRepoWithNormalPermissionsIsNormal() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "gate425",
            requestedPermissions: ["contents": .write],
            requestedTTLHours: nil
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.repositories == ["gate425"])
        #expect(allowance.permissions["contents"] == .write)
        #expect(allowance.ttlHours == 4)
        #expect(allowance.tier == .normal)
    }

    @Test func anyOwnerIsAllowed() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "someoneelse",
            repo: "gate425",
            requestedPermissions: ["contents": .read],
            requestedTTLHours: nil
        )
        guard case .allow = decision else {
            Issue.record("policy no longer matches owners, got \(decision)")
            return
        }
    }

    @Test func absentPermissionsUseNormalSet() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: nil,
            requestedTTLHours: nil
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.permissions.keys.sorted() == ["contents", "issues", "metadata", "pull_requests"])
        #expect(allowance.tier == .normal)
    }

    @Test func ownerWideIsElevated() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: nil,
            requestedPermissions: ["contents": .write],
            requestedTTLHours: 8
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.repositories == ["*"])
        #expect(allowance.ttlHours == 1)
        guard case .elevated(let reasons) = allowance.tier else {
            Issue.record("expected elevated, got \(allowance.tier)")
            return
        }
        #expect(reasons == [.allRepositories])
    }

    @Test func permissionAboveNormalIsElevated() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: ["metadata": .admin],
            requestedTTLHours: nil
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.ttlHours == 1)
        guard case .elevated(let reasons) = allowance.tier else {
            Issue.record("expected elevated, got \(allowance.tier)")
            return
        }
        #expect(reasons == [.adminPermission("metadata")])
    }

    @Test func permissionOutsideNormalIsElevated() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: ["workflows": .write],
            requestedTTLHours: 12
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.permissions["workflows"] == .write)
        #expect(allowance.ttlHours == 1)
        guard case .elevated(let reasons) = allowance.tier else {
            Issue.record("expected elevated, got \(allowance.tier)")
            return
        }
        #expect(reasons == [.elevatedPermission(name: "workflows", level: "write")])
    }

    @Test func multipleReposPassThrough() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            requestedRepositories: ["gate425", "tools"],
            requestedPermissions: ["contents": .read],
            requestedTTLHours: nil
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.repositories == ["gate425", "tools"])
        #expect(allowance.tier == .normal)
    }

    // MARK: - TTL

    @Test func loginTTLDefaultsAndClampsToCeiling() {
        let defaulted = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: ["contents": .read],
            requestedTTLHours: nil
        )
        guard case .allow(let d) = defaulted else {
            Issue.record("expected allow, got \(defaulted)")
            return
        }
        #expect(d.ttlHours == 4)

        let clamped = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: ["contents": .read],
            requestedTTLHours: 100
        )
        guard case .allow(let c) = clamped else {
            Issue.record("expected allow, got \(clamped)")
            return
        }
        #expect(c.ttlHours == 24)

        let asked = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            repo: "x",
            requestedPermissions: ["contents": .read],
            requestedTTLHours: 8
        )
        guard case .allow(let a) = asked else {
            Issue.record("expected allow, got \(asked)")
            return
        }
        #expect(a.ttlHours == 8)
    }

    @Test func elevationIgnoresRequestedTTL() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "globex",
            repo: nil,
            requestedPermissions: ["contents": .write],
            requestedTTLHours: 24
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.ttlHours == 1)
    }

    @Test func permissionLevelOrdering() {
        #expect(PolicyPermissionLevel.read < PolicyPermissionLevel.write)
        #expect(PolicyPermissionLevel.write < PolicyPermissionLevel.admin)
        #expect(PolicyPermissionLevel.intersection(.admin, .write) == PolicyPermissionLevel.write)
        #expect(PolicyPermissionLevel.intersection(.read, .admin) == PolicyPermissionLevel.read)
    }
}
