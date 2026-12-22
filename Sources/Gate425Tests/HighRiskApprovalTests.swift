import Foundation
import Testing
@testable import Gate425

struct HighRiskApprovalTests {
    @Test func markingAppEndsLoginAndUsesNormalLoginApproval() async throws {
        let suite = "Gate425Tests.highrisk-approval.github.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        let apps = BrokerTests.sampleApps()
        let h = BrokerHarness(listApps: { apps }, highRiskSources: store)

        let ordinary = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(!h.authorizer.requests[0].highRiskSource)
        #expect(ordinary.grantExpiresAt == h.clock.start.addingTimeInterval(4 * 3600))

        let updated = await h.broker.setSourceHighRisk(apps[0].id, highRisk: true)
        #expect(updated == [apps[0].id])
        #expect(store.ids == updated)
        #expect(await h.broker.snapshot().grants.isEmpty)

        let protected = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests[1].broadReasons == [.highRiskSource])
        #expect(h.authorizer.requests[1].highRiskSource)
        #expect(protected.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(await h.broker.status(for: BrokerTests.claude).count == 1)

        h.clock.advance(seconds: 10)
        let repeated = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(h.authorizer.callCount == 2)
        #expect(repeated.grantExpiresAt == h.clock.start.addingTimeInterval(3600))

        _ = try await h.token(BrokerTests.claudePeer, repo: "another-project", app: "work").get()
        #expect(h.authorizer.callCount == 2)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "personal").get()
        #expect(!h.authorizer.requests[2].highRiskSource)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "personal").get()
        #expect(h.authorizer.callCount == 3)
    }

    @Test func highRiskInfisicalRequestShowsNoticeAndReusesApproval() async throws {
        let suite = "Gate425Tests.highrisk-approval.infisical.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        let identity = BrokerTests.identityRecord(UUID())
        store.save([identity.id])
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        let first = try await h.infisical().get()
        #expect(h.authorizer.requests[0].highRiskSource)
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(3600))

        h.clock.advance(seconds: 15)
        let repeated = try await h.infisical().get()
        #expect(repeated.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests[0].highRiskSource)

        let cleared = await h.broker.setSourceHighRisk(identity.id, highRisk: false)
        #expect(cleared.isEmpty)
        _ = try await h.infisical().get()
        _ = try await h.infisical().get()
        #expect(!h.authorizer.requests[1].highRiskSource)
        #expect(h.authorizer.callCount == 2)
    }

    @Test func highRiskAWSProfileTakesTheHighRiskDurationWhenItsWindowIsLonger() async throws {
        let suite = "Gate425Tests.highrisk-approval.aws.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        let profile = R2BrokerTests.profileRecord(UUID())
        store.save([profile.id])
        let h = BrokerHarness(profiles: { [profile] }, r2Minutes: { 120 }, highRiskSources: store)

        let reply = try await h.awsCredential().get()
        #expect(h.authorizer.requests[0].highRiskSource)
        #expect(h.authorizer.requests[0].ttlSeconds == 3_600)
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
    }

    @Test func markingKubernetesEndsItsGrantAndRequiresFreshApproval() async throws {
        let suite = "Gate425Tests.highrisk-approval.kube.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let cluster = BrokerTests.clusterRecord(UUID())
        let h = BrokerHarness(
            clusters: { [cluster] }, highRiskSources: .init(defaults: defaults)
        )
        _ = try await h.kubernetes().get()
        #expect(h.authorizer.requests.map(\.highRiskSource) == [false])

        _ = await h.broker.setSourceHighRisk(cluster.id, highRisk: true)
        #expect(await h.broker.snapshot().grants.isEmpty)
        let kube = try await h.kubernetes().get()
        #expect(h.authorizer.requests.map(\.highRiskSource) == [false, true])
        #expect(kube.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
    }

}
