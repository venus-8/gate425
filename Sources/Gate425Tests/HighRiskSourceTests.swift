import Foundation
import Testing
@testable import Gate425

/// High-risk sources require explicit approval and then reuse the grant for the high-risk
/// duration (#512; the durations themselves are pinned in `HighRiskDurationTests`).
struct HighRiskSourceTests {
    private static func store(_ ids: Set<UUID>, _ tag: String) throws -> (HighRiskSourceStore, Cleanup) {
        let suite = "Gate425Tests.highrisk.\(tag).\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        let store = HighRiskSourceStore(defaults: defaults)
        store.save(ids)
        return (store, Cleanup(suite: suite))
    }

    struct Cleanup {
        let suite: String
        func callAsFunction() { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }
    }

    @Test func githubReusesApprovalUntilGrantExpiry() async throws {
        let apps = BrokerTests.sampleApps()
        let (store, cleanup) = try Self.store([apps[0].id], "github")
        defer { cleanup() }
        let h = BrokerHarness(listApps: { apps }, highRiskSources: store)

        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        h.clock.advance(seconds: 5)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
    }

    @Test func githubAutomaticSelectionReusesApprovalForMarkedCandidate() async throws {
        let apps = BrokerTests.sampleApps()
        let (store, cleanup) = try Self.store([apps[1].id], "github-auto")
        defer { cleanup() }
        let h = BrokerHarness(listApps: { apps }, highRiskSources: store)

        _ = try await h.token(BrokerTests.claudePeer, repo: "project").get()
        _ = try await h.token(BrokerTests.claudePeer, repo: "project").get()
        #expect(h.authorizer.callCount == 1)
    }

    @Test func repositoriesReusesAnApprovedHighRiskGrantWithoutPrompting() async throws {
        let apps = BrokerTests.sampleApps()
        let (store, cleanup) = try Self.store([apps[0].id], "github-repos")
        defer { cleanup() }
        let h = BrokerHarness(listApps: { apps }, highRiskSources: store)

        let unapproved = await h.broker.repositories(
            ValidatedRepositoriesArguments(owner: "acme", app: "work"),
            reason: nil,
            peer: BrokerTests.claudePeer
        )
        guard case .failure(let failure) = unapproved else {
            Issue.record("repositories served a high-risk source without a live grant")
            return
        }
        #expect(failure.code == .notFound)
        #expect(h.authorizer.callCount == 0)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        let listed = await h.broker.repositories(
            ValidatedRepositoriesArguments(owner: "acme", app: "work"),
            reason: nil,
            peer: BrokerTests.claudePeer
        )
        guard case .success(let repositories) = listed else {
            Issue.record("repositories did not use the already approved high-risk grant")
            return
        }
        #expect(!repositories.repositories.isEmpty)
        #expect(h.authorizer.callCount == 1)
    }

    @Test func infisicalReusesApprovalEvenRelayed() async throws {
        let identity = BrokerTests.identityRecord(UUID())
        let (store, cleanup) = try Self.store([identity.id], "infisical")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        _ = try await h.infisical().get()
        _ = try await h.infisical().get()
        _ = try await h.infisical(host: "mac-relay-1", relayName: "Laptop").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
        #expect(h.authorizer.requests.first?.relayHost == nil)
    }

    @Test func kubernetesReusesApproval() async throws {
        let cluster = BrokerTests.clusterRecord(UUID())
        let (store, cleanup) = try Self.store([cluster.id], "kubernetes")
        defer { cleanup() }
        let h = BrokerHarness(clusters: { [cluster] }, highRiskSources: store)

        _ = try await h.kubernetes().get()
        _ = try await h.kubernetes().get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
    }

    @Test func awsReusesApproval() async throws {
        let profile = R2BrokerTests.profileRecord(UUID())
        let (store, cleanup) = try Self.store([profile.id], "aws")
        defer { cleanup() }
        let h = BrokerHarness(profiles: { [profile] }, highRiskSources: store)

        _ = try await h.awsCredential().get()
        _ = try await h.awsCredential().get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
    }

    @Test func concurrentRequestsShareOneCoveringApproval() async throws {
        let identity = BrokerTests.identityRecord(UUID())
        let (store, cleanup) = try Self.store([identity.id], "concurrent")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        async let first = h.infisical(reason: "first")
        async let second = h.infisical(reason: "second")
        _ = try await first.get()
        _ = try await second.get()
        #expect(h.authorizer.callCount == 1)
    }

    @Test func otherSourcesKeepReusingTheirGrant() async throws {
        let marked = BrokerTests.identityRecord(UUID(), alias: "marked")
        let ordinary = BrokerTests.identityRecord(UUID(), alias: "ordinary")
        let (store, cleanup) = try Self.store([marked.id], "others")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [marked, ordinary] }, highRiskSources: store)

        _ = try await h.infisical(identity: "ordinary").get()
        _ = try await h.infisical(identity: "ordinary").get()
        #expect(h.authorizer.callCount == 1)
        #expect(!h.authorizer.requests[0].highRiskSource)
        _ = try await h.infisical(identity: "marked").get()
        _ = try await h.infisical(identity: "marked").get()
        #expect(h.authorizer.callCount == 2)
    }

    @Test func marksStoredUnderTheOriginalKeyAreHonoured() async throws {
        let suite = "Gate425Tests.highrisk.legacy.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let identity = BrokerTests.identityRecord(UUID())
        defaults.set([identity.id.uuidString], forKey: "sources.importantIDs")
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: .init(defaults: defaults))

        _ = try await h.infisical().get()
        _ = try await h.infisical().get()
        #expect(h.authorizer.callCount == 1)
        #expect(await h.broker.highRiskSourceIDs() == [identity.id])
    }

    @Test func theFlagRoundTripsThroughAddAndEdit() async throws {
        let identity = BrokerTests.identityRecord(UUID())
        let (store, cleanup) = try Self.store([], "roundtrip")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        // Add: the sheet marks the new record after a successful import.
        #expect(await h.broker.setSourceHighRisk(identity.id, highRisk: true) == [identity.id])
        #expect(store.ids == [identity.id])
        _ = try await h.infisical().get()
        _ = try await h.infisical().get()
        #expect(h.authorizer.callCount == 1)

        // Edit: unticking the box clears the mark and the source goes back to reusing a grant.
        #expect(await h.broker.setSourceHighRisk(identity.id, highRisk: false).isEmpty)
        #expect(store.ids.isEmpty)
        _ = try await h.infisical().get()
        _ = try await h.infisical().get()
        #expect(h.authorizer.callCount == 2)
        #expect(await h.broker.highRiskSourceIDs().isEmpty)
    }

    @Test func theCautionNamesTheSourceOnEveryPath() async throws {
        let apps = BrokerTests.sampleApps()
        let identity = BrokerTests.identityRecord(UUID(), alias: "prod-ci")
        let (store, cleanup) = try Self.store([apps[0].id, identity.id], "names")
        defer { cleanup() }
        let h = BrokerHarness(listApps: { apps }, identities: { [identity] }, highRiskSources: store)

        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        _ = try await h.infisical().get()
        #expect(h.authorizer.requests[0].highRiskSourceName == "work")
        #expect(h.authorizer.requests[1].highRiskSourceName == identity.displayName)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
    }

    @Test func anApprovedHighRiskGrantRemainsVisibleUntilExpiry() async throws {
        let identity = BrokerTests.identityRecord(UUID())
        let (store, cleanup) = try Self.store([identity.id], "reusable")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        _ = try await h.infisical().get()
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.ttlSeconds == HighRiskGrantDuration.defaultSeconds)
        _ = try await h.infisical().get()
        #expect(h.authorizer.callCount == 1)
    }

    @Test func anOrdinarySourceKeepsItsGrantAfterTheRequest() async throws {
        let identity = BrokerTests.identityRecord(UUID())
        let (store, cleanup) = try Self.store([], "ordinary")
        defer { cleanup() }
        let h = BrokerHarness(identities: { [identity] }, highRiskSources: store)

        _ = try await h.infisical().get()
        #expect(await h.broker.snapshot().grants.count == 1)
    }

}

private extension Result {
    var isFailure: Bool {
        if case .failure = self { return true }
        return false
    }
}
