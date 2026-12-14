import Foundation
import Testing
@testable import Gate425

struct ImportantSourceTests {
    @Test func markingAppEndsLoginAndUsesASeparateScopedApproval() async throws {
        let suite = "Gate425Tests.important.github.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ImportantSourceStore(defaults: defaults)
        let apps = BrokerTests.sampleApps()
        let h = BrokerHarness(listApps: { apps }, importantSources: store)

        let ordinary = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(!h.authorizer.requests[0].importantSource)
        #expect(ordinary.grantExpiresAt == h.clock.start.addingTimeInterval(4 * 3600))

        let updated = await h.broker.setSourceImportance(apps[0].id, important: true)
        #expect(updated == [apps[0].id])
        #expect(store.ids == updated)
        #expect(await h.broker.snapshot().grants.isEmpty)

        let protected = try await h.token(
            BrokerTests.claudePeer, repo: "project", ttlHours: 9, app: "work"
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests[1].broadReasons == [.importantSource])
        #expect(h.authorizer.requests[1].importantSource)
        #expect(protected.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(await h.broker.status(for: BrokerTests.claude).count == 1)

        h.clock.advance(seconds: 10)
        let repeated = try await h.token(
            BrokerTests.claudePeer, repo: "project", ttlHours: 9, app: "work"
        ).get()
        #expect(repeated.grantExpiresAt == protected.grantExpiresAt)
        #expect(h.authorizer.callCount == 2)

        _ = try await h.token(BrokerTests.claudePeer, repo: "another-project", app: "work").get()
        #expect(h.authorizer.callCount == 3)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "personal").get()
        #expect(!h.authorizer.requests[3].importantSource)
    }

    @Test func importantInfisicalGrantShowsNoticeAndDoesNotExtend() async throws {
        let suite = "Gate425Tests.important.infisical.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ImportantSourceStore(defaults: defaults)
        let identity = BrokerTests.identityRecord(UUID())
        store.save([identity.id])
        let h = BrokerHarness(identities: { [identity] }, importantSources: store)

        let first = try await h.infisical(ttlHours: 9).get()
        #expect(h.authorizer.requests[0].importantSource)
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(3600))

        h.clock.advance(seconds: 15)
        let repeated = try await h.infisical(ttlHours: 9).get()
        #expect(repeated.grantExpiresAt == first.grantExpiresAt)
        #expect(h.authorizer.callCount == 1)

        let cleared = await h.broker.setSourceImportance(identity.id, important: false)
        #expect(cleared.isEmpty)
        _ = try await h.infisical().get()
        #expect(!h.authorizer.requests[1].importantSource)
    }

    @Test func importantAWSProfileCapsTheMinutesWindow() async throws {
        let suite = "Gate425Tests.important.aws.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = ImportantSourceStore(defaults: defaults)
        let profile = R2BrokerTests.profileRecord(UUID())
        store.save([profile.id])
        let h = BrokerHarness(profiles: { [profile] }, r2Minutes: { 120 }, importantSources: store)

        let reply = try await h.awsCredential().get()
        #expect(h.authorizer.requests[0].importantSource)
        #expect(h.authorizer.requests[0].ttlMinutes == 60)
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
    }

}
