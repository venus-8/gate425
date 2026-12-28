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

    @Test func overflowingLegacyDurationFailsClosed() {
        let data = Data(#"{"version":2,"grant":{"default_ttl_hours":9223372036854775807,"max_ttl_hours":24,"elevation_ttl_hours":1,"max_r2_ttl_minutes":720},"normal":{"contents":"write"}}"#.utf8)
        #expect(PolicyLoader.load(data: data) == .denyAll)
    }

    // MARK: - Effective scope and tier

    @Test func namedRepoWithNormalPermissionsIsNormal() {
        #expect(Self.fixture.grant.defaultTTLSeconds == 14_400, "legacy hour policy decodes to seconds")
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

    @Test func secondsPolicyPreservesArbitraryNormalAndElevationDurations() throws {
        let document = try JSONDecoder().decode(PolicyDocument.self, from: Data(#"{"version":2,"grant":{"default_ttl_seconds":1003,"max_ttl_seconds":8123,"elevation_ttl_seconds":997,"max_r2_ttl_seconds":1007},"normal":{"contents":"read"}}"#.utf8))
        #expect(document.grant.defaultTTLSeconds == 1_003)
        #expect(document.grant.maxTTLSeconds == 8_123)
        #expect(document.grant.elevationTTLSeconds == 997)
        #expect(document.grant.maxR2TTLSeconds == 1_007)

        let normal = PolicyEvaluator.evaluate(
            policy: document, owner: "acme", repo: "gate425",
            requestedPermissions: ["contents": .read], requestedTTLSeconds: 1_001
        )
        guard case .allow(let normalAllowance) = normal else {
            Issue.record("expected normal allow, got \(normal)")
            return
        }
        #expect(normalAllowance.ttlSeconds == 1_001)

        let elevated = PolicyEvaluator.evaluate(
            policy: document, owner: "acme", repo: nil,
            requestedPermissions: ["contents": .admin], requestedTTLSeconds: 8_000
        )
        guard case .allow(let elevatedAllowance) = elevated else {
            Issue.record("expected elevated allow, got \(elevated)")
            return
        }
        #expect(elevatedAllowance.ttlSeconds == 997)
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

    @Test func ownerWideWithinNormalIsANormalLogin() {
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
        #expect(allowance.ttlHours == 8)
        #expect(allowance.tier == .normal)
    }

    @Test func ownerWideOfAHighRiskSourceStaysElevated() {
        let decision = PolicyEvaluator.evaluate(
            policy: Self.fixture,
            owner: "acme",
            requestedRepositories: nil,
            requestedPermissions: ["contents": .write],
            requestedTTLSeconds: 8 * 3_600,
            highRiskSource: true
        )
        guard case .allow(let allowance) = decision else {
            Issue.record("expected allow, got \(decision)")
            return
        }
        #expect(allowance.ttlHours == 1)
        #expect(allowance.tier == .elevated(reasons: [.allRepositories]))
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
            requestedPermissions: ["workflows": .write],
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
