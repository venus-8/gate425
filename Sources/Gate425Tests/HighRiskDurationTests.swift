import Foundation
import Testing
@testable import Gate425

/// A high-risk grant runs on its own duration (#512), and marking a source never lengthens it.
@Suite struct HighRiskDurationTests {
    /// The ordinary minimum sits far above every high-risk duration used here.
    private static let ordinary = GrantTTLRange(minSeconds: 14_400, maxSeconds: 28_800)

    static func defaults(_ tag: String) throws -> (UserDefaults, String) {
        let suite = "Gate425Tests.highrisk-duration.\(tag).\(UUID())"
        return (try #require(UserDefaults(suiteName: suite)), suite)
    }

    static func marked(_ ids: Set<UUID>, _ defaults: UserDefaults) -> HighRiskSourceStore {
        let store = HighRiskSourceStore(defaults: defaults)
        store.save(ids)
        return store
    }

    /// A range that leaves a caller room to ask below the high-risk durations used here.
    private static let wide = GrantTTLRange(minSeconds: 660, maxSeconds: 28_800)

    private static func github(
        setting: Int, ordinary range: GrantTTLRange = ordinary, _ defaults: UserDefaults
    ) -> BrokerHarness {
        let apps = BrokerTests.sampleApps()
        return BrokerHarness(
            ttlRange: range, listApps: { apps },
            highRiskSources: marked([apps[0].id], defaults), highRiskSeconds: { setting }
        )
    }

    @Test func theSettingStaysBetweenItsMinimumAndThePolicyCeiling() throws {
        let (defaults, suite) = try Self.defaults("setting")
        defer { defaults.removePersistentDomain(forName: suite) }
        func load() -> Int { HighRiskGrantDuration.loadSeconds(from: defaults, policyCeilingSeconds: 86_400) }

        #expect(load() == 3_600)
        // 720 s leaves a Kubernetes token a minute to be minted after its grant starts.
        for (saved, expected) in [(0, 3_600), (10, 720), (660, 720), (719, 720), (7_200, 7_200), (1_000_000, 86_400)] {
            HighRiskGrantDuration.saveSeconds(saved, to: defaults, policyCeilingSeconds: 86_400)
            #expect(load() == expected)
        }
        #expect(HighRiskGrantDuration.storedSeconds(0, policyCeilingSeconds: 1_800) == 1_800)
    }

    @Test func githubUsesItsOwnDurationAndAsksAgainAfterIt() async throws {
        let (defaults, suite) = try Self.defaults("github")
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = Self.github(setting: 1_800, defaults)

        let first = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(1_800))
        #expect(h.authorizer.requests[0].ttlSeconds == 1_800)

        h.clock.advance(seconds: 1_799)
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(h.authorizer.callCount == 1)

        h.clock.advance(seconds: 2)
        let again = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(h.authorizer.callCount == 2)
        #expect(again.grantExpiresAt == h.clock.start.addingTimeInterval(1_801 + 1_800))
    }

    /// The ask is clamped by the ordinary range exactly as for an unmarked source, then capped.
    @Test(arguments: [(600, 1_200), (1_500, 1_500), (86_400, 1_800)])
    func aCallersTTLIsClampedAsForAnUnmarkedSource(requested: Int, served: Int) async throws {
        let (defaults, suite) = try Self.defaults("ask")
        defer { defaults.removePersistentDomain(forName: suite) }
        let range = GrantTTLRange(minSeconds: 1_200, maxSeconds: 28_800)
        let h = Self.github(setting: 1_800, ordinary: range, defaults)

        let reply = try await h.token(
            BrokerTests.claudePeer, repo: "project", ttlSeconds: requested, app: "work"
        ).get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(TimeInterval(served)))
    }

    @Test func aLiveHighRiskGitHubGrantIsNeverExtended() async throws {
        let (defaults, suite) = try Self.defaults("extend")
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = Self.github(setting: 1_800, ordinary: Self.wide, defaults)

        _ = try await h.token(BrokerTests.claudePeer, repo: "project", ttlSeconds: 700, app: "work").get()
        h.clock.advance(seconds: 10)
        let later = try await h.token(
            BrokerTests.claudePeer, repo: "project", ttlSeconds: 1_800, app: "work"
        ).get()
        #expect(later.grantExpiresAt == h.clock.start.addingTimeInterval(700))
        #expect(h.authorizer.callCount == 1)
    }

    /// A wider approval lands after the first grant's end, so issuing drains that grant; the
    /// mark arrives during the drain.
    @Test func aSourceMarkedWhileAnExpiredGrantDrainsGetsNoUnmarkedGrant() async throws {
        let (defaults, suite) = try Self.defaults("drain")
        defer { defaults.removePersistentDomain(forName: suite) }
        let apps = BrokerTests.sampleApps()
        let workID = apps[0].id
        let store = Self.marked([], defaults)
        let h = BrokerHarness(listApps: { apps }, highRiskSources: store)
        let admin = ["administration": "write"]
        _ = try await h.token(BrokerTests.claudePeer, repo: "project", permissions: admin, app: "work").get()

        let clock = h.clock
        h.authorizer.onFirstAuthorize = { clock.advance(seconds: 3_601) }
        h.minters.setOnDrain { store.save([workID]) }
        let second = await h.token(BrokerTests.claudePeer, repo: "tools", permissions: admin, app: "work")

        #expect(h.authorizer.callCount == 2)
        if case .failure(let failure) = second {
            #expect(failure.code == .denied)
        } else {
            Issue.record("a token was served for a source marked while its grant was being issued")
        }
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.keys.loaded == false)
    }

    /// Elevation has its own fixed duration (1 h here): the shorter of the two wins.
    @Test(arguments: [(900, 900), (86_400, 3_600)])
    func aHighRiskElevationTakesTheShorterDuration(setting: Int, served: Int) async throws {
        let (defaults, suite) = try Self.defaults("elevation")
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = Self.github(setting: setting, defaults)

        let reply = try await h.token(BrokerTests.claudePeer, app: "work").get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(TimeInterval(served)))
    }

    /// Naming no repository is a normal login (#577), but not for a high-risk App.
    @Test func aHighRiskOwnerWideRequestStaysElevated() async throws {
        let (defaults, suite) = try Self.defaults("ownerwide")
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = Self.github(setting: 1_800, defaults)

        _ = try await h.token(BrokerTests.claudePeer, app: "work").get()
        let request = try #require(h.authorizer.requests.first)
        #expect(request.broadReasons == [.highRiskSource, .allRepositories])
        #expect(await h.broker.snapshot().recentRequests.first?.tier == .elevation)
    }

    @Test func infisicalUsesItsOwnDurationAndIsNeverExtended() async throws {
        let (defaults, suite) = try Self.defaults("infisical")
        defer { defaults.removePersistentDomain(forName: suite) }
        let identity = BrokerTests.identityRecord(UUID())
        let h = BrokerHarness(
            ttlRange: Self.wide, identities: { [identity] },
            highRiskSources: Self.marked([identity.id], defaults), highRiskSeconds: { 1_800 }
        )

        let first = try await h.infisical(ttlSeconds: 700).get()
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(700))
        let later = try await h.infisical(ttlSeconds: 86_400).get()
        #expect(later.grantExpiresAt == h.clock.start.addingTimeInterval(700))
        #expect(h.authorizer.callCount == 1)

        h.clock.advance(seconds: 701)
        let again = try await h.infisical().get()
        #expect(h.authorizer.callCount == 2)
        #expect(again.grantExpiresAt == h.clock.start.addingTimeInterval(701 + 1_800))
    }

    @Test func kubernetesAndAWSUseTheHighRiskDuration() async throws {
        let (defaults, suite) = try Self.defaults("providers")
        defer { defaults.removePersistentDomain(forName: suite) }
        let cluster = BrokerTests.clusterRecord(UUID())
        let profile = R2BrokerTests.profileRecord(UUID())
        let h = BrokerHarness(
            ttlRange: Self.ordinary, clusters: { [cluster] }, profiles: { [profile] },
            r2Seconds: { 7_200 }, highRiskSources: Self.marked([cluster.id, profile.id], defaults),
            highRiskSeconds: { 1_800 }
        )
        let end = h.clock.start.addingTimeInterval(1_800)

        #expect(try await h.kubernetes(ttlHours: 8).get().grantExpiresAt == end)
        #expect(try await h.awsCredential().get().grantExpiresAt == end)
    }

    @Test(arguments: [(900, 900), (7_200, 1_800)])
    func aHighRiskAWSGrantTakesTheShorterOfTheWindowAndTheDuration(window: Int, served: Int) async throws {
        let (defaults, suite) = try Self.defaults("aws-window")
        defer { defaults.removePersistentDomain(forName: suite) }
        let profile = R2BrokerTests.profileRecord(UUID())
        let h = BrokerHarness(
            profiles: { [profile] }, r2Seconds: { window },
            highRiskSources: Self.marked([profile.id], defaults), highRiskSeconds: { 1_800 }
        )

        let reply = try await h.awsCredential().get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(TimeInterval(served)))
    }

    /// Ordinary maximum 1200 s, high-risk setting 3600 s: the marked source gets 1200 s too.
    @Test func markingNeverLengthensAGrantPastTheOrdinaryOne() async throws {
        let (defaults, suite) = try Self.defaults("never-longer")
        defer { defaults.removePersistentDomain(forName: suite) }
        let apps = BrokerTests.sampleApps()
        let identity = BrokerTests.identityRecord(UUID())
        let h = BrokerHarness(
            ttlRange: GrantTTLRange(minSeconds: 600, maxSeconds: 1_200),
            listApps: { apps }, identities: { [identity] },
            highRiskSources: Self.marked([apps[0].id, identity.id], defaults), highRiskSeconds: { 3_600 }
        )
        let end = h.clock.start.addingTimeInterval(1_200)

        let github = try await h.token(BrokerTests.claudePeer, repo: "project", app: "work").get()
        #expect(github.grantExpiresAt == end)
        #expect(try await h.infisical(ttlSeconds: 3_000).get().grantExpiresAt == end)
    }

    @Test func anOrdinarySourceKeepsTheOrdinaryRange() async throws {
        let (defaults, suite) = try Self.defaults("ordinary")
        defer { defaults.removePersistentDomain(forName: suite) }
        let identity = BrokerTests.identityRecord(UUID())
        let h = BrokerHarness(
            ttlRange: Self.ordinary, identities: { [identity] },
            highRiskSources: Self.marked([], defaults), highRiskSeconds: { 1_800 }
        )

        let reply = try await h.infisical().get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(14_400))
    }

    /// The policy ceiling is already in seconds; Settings must not scale it again.
    @Test func settingsCapTheOrdinaryMaximumAtThePolicyCeiling() {
        let range = GrantTTLRange.editedInSettings(
            minSeconds: 3_600, maxSeconds: 1_000_000, policyCeilingSeconds: 86_400
        )
        #expect(range == GrantTTLRange(minSeconds: 3_600, maxSeconds: 86_400))
        let high = GrantTTLRange.editedInSettings(
            minSeconds: 200_000, maxSeconds: 300_000, policyCeilingSeconds: 86_400
        )
        #expect(high == GrantTTLRange(minSeconds: 86_400, maxSeconds: 86_400))
    }
}
