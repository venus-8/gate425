import Foundation
import Security
import Synchronization
import Testing
@testable import Gate425

@Suite(.serialized)
struct KubernetesClientTests {
    @Test func tokenRequestShapeParsesExpirationTimestamp() async throws {
        let harness = makeHarness()
        KubernetesStubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "POST")
            #expect(
                request.url?.absoluteString
                    == "https://k8s.example:6443/api/v1/namespaces/agents/serviceaccounts/gate/token"
            )
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer master-bearer-token")
            #expect(request.value(forHTTPHeaderField: "User-Agent") == "gate425")
            let body = Self.jsonObject(from: request) ?? [:]
            #expect(body["apiVersion"] as? String == "authentication.k8s.io/v1")
            #expect(body["kind"] as? String == "TokenRequest")
            let spec = body["spec"] as? [String: Any] ?? [:]
            #expect(spec["expirationSeconds"] as? Int == 3600)
            #expect(spec["audiences"] == nil)
            #expect(spec["boundObjectRef"] == nil)
            let raw = String(decoding: Self.requestBody(request) ?? Data(), as: UTF8.self)
            #expect(!raw.contains("audiences"))
            #expect(!raw.contains("boundObjectRef"))
            return .json(200, #"{"status":{"token":"sa-token","expirationTimestamp":"2026-12-03T12:00:00.123456789Z"}}"#)
        }
        let token = try await harness.client.createToken(try KubernetesFixtures.bearer(), expirationSeconds: 3600)
        #expect(token.token == "sa-token")
        #expect(token.issuedAt == harness.clock.instant)
        let expected = try #require(KubernetesTimestamp.parse("2026-12-03T12:00:00.123456789Z"))
        #expect(token.expiresAt == expected)
        #expect(!String(describing: token).contains("sa-token"))
        #expect(KubernetesStubURLProtocol.seenPaths() == ["/api/v1/namespaces/agents/serviceaccounts/gate/token"])
        #expect(harness.installer.installed.isEmpty)
    }

    @Test func timestampAcceptsOffsetAndRejectsJunk() {
        let zulu = KubernetesTimestamp.parse("2026-12-03T12:00:00Z")
        let offset = KubernetesTimestamp.parse("2026-12-03T15:00:00+03:00")
        #expect(zulu == offset)
        #expect(KubernetesTimestamp.parse("2026-12-03T12:00:00.1Z") != nil)
        #expect(KubernetesTimestamp.parse("not-a-time") == nil)
        #expect(KubernetesTimestamp.parse("2026-12-03T12:00:00.1234567890Z") == nil)
    }

    @Test func helperURLIgnoresEnvironmentOverride() {
        let bundled = URL(fileURLWithPath: "/App/Contents/MacOS/gate425-k8s")
        let env = ["GATE425_K8S_HELPER": "/tmp/evil-helper"]
        #expect(KubernetesGoTransport.resolveHelperURL(environment: env, bundled: bundled) == bundled)
        #expect(KubernetesGoTransport.resolveHelperURL(environment: env, bundled: nil) == nil)
        #expect(KubernetesGoTransport.resolveHelperURL(environment: [:], bundled: bundled) == bundled)
    }

    @Test func redirectIsRefused() async throws {
        let harness = makeHarness()
        KubernetesStubURLProtocol.setHandler { request in
            if request.url?.host == "evil.example" {
                return .json(200, #"{"status":{"token":"stolen","expirationTimestamp":"2026-12-03T12:00:00Z"}}"#)
            }
            return .redirect(307, location: "https://evil.example/steal")
        }
        await #expect(throws: KubernetesProviderError.redirectRefused(status: 307)) {
            _ = try await harness.client.createToken(try KubernetesFixtures.bearer(), expirationSeconds: 3600)
        }
        let urls = KubernetesStubURLProtocol.allRequests().compactMap(\.url?.absoluteString)
        #expect(urls == ["https://k8s.example:6443/api/v1/namespaces/agents/serviceaccounts/gate/token"])
        #expect(KubernetesProviderError.redirectRefused(status: 307).code == .upstreamError)
    }

    @Test func clientCertificateInstallsIdentityAndSendsNoBearer() async throws {
        let harness = makeHarness()
        harness.installer.stubPreparedLabels = true
        KubernetesStubURLProtocol.setHandler { request in
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
            return .json(200, #"{"status":{"token":"sa","expirationTimestamp":"2026-12-03T13:00:00Z"}}"#)
        }
        _ = try await harness.client.createToken(try KubernetesFixtures.certificate(), expirationSeconds: 600)
        #expect(harness.installer.installed.count == 1)
        #expect(harness.installer.installed[0] == KubernetesIdentityPool.label(for: harness.recordID))
    }

    @Test func importTargetVerifierRequestsFloorLifetimeAndEndsAccess() async throws {
        let harness = makeHarness()
        KubernetesStubURLProtocol.setHandler { request in
            let body = Self.jsonObject(from: request) ?? [:]
            let spec = body["spec"] as? [String: Any] ?? [:]
            #expect(spec["expirationSeconds"] as? Int == KubernetesImportTargetVerifier.expirationSeconds)
            #expect(KubernetesImportTargetVerifier.expirationSeconds == 600)
            return .json(200, #"{"status":{"token":"import-probe","expirationTimestamp":"2026-12-03T12:10:00Z"}}"#)
        }
        // Bearer path: no SecIdentity. Prove TokenRequest shape and that verify ends the client
        // (a later createToken sees grantEnded). Certificate + recording installer is 's
        // hermetic gap (identity() returns nil → clientIdentity(-25300)).
        try await KubernetesImportTargetVerifier.verify(try KubernetesFixtures.bearer()) { _ in
            harness.client
        }
        #expect(KubernetesStubURLProtocol.seenPaths() == ["/api/v1/namespaces/agents/serviceaccounts/gate/token"])
        #expect(harness.installer.installed.isEmpty)
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await harness.client.createToken(try KubernetesFixtures.bearer(), expirationSeconds: 600)
        }
    }

    @Test func importTargetVerifierRejectsTokenExpiringNow() async throws {
        let harness = makeHarness()
        let stamp = KubernetesTimestamp.string(harness.clock.instant)
        KubernetesStubURLProtocol.setHandler { _ in
            .json(200, #"{"status":{"token":"expired-fixture","expirationTimestamp":"\#(stamp)"}}"#)
        }

        await #expect(throws: KubernetesProviderError.upstream(
            status: 200,
            message: "token expirationTimestamp is already expired"
        )) {
            try await KubernetesImportTargetVerifier.verify(try KubernetesFixtures.bearer()) { _ in
                harness.client
            }
        }
    }

    @Test func importTargetVerifierSurfacesNotFound() async throws {
        let harness = makeHarness()
        KubernetesStubURLProtocol.setHandler { _ in
            .json(404, #"{"message":"serviceaccounts \"missing\" not found"}"#)
        }
        await #expect(throws: KubernetesProviderError.upstream(
            status: 404,
            message: "serviceaccounts \"missing\" not found"
        )) {
            try await KubernetesImportTargetVerifier.verify(try KubernetesFixtures.bearer()) { _ in
                harness.client
            }
        }
        #expect(harness.installer.installed.isEmpty)
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await harness.client.createToken(try KubernetesFixtures.bearer(), expirationSeconds: 600)
        }
    }

    @Test func minterReusesWhileRemainingExceedsSkew() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let calls = KubernetesCounter()
        // Lifetime 1200 s. Reuse skew is min(15 min, lifetime/4) = min(900, 300) = 300.
        // 900, 300 and 1200 are different numbers, so a swapped min/max or a single operand fails.
        KubernetesStubURLProtocol.setHandler { _ in
            let n = calls.increment()
            let expiry = KubernetesTimestamp.string(clock.instant.addingTimeInterval(1200))
            return .json(200, #"{"status":{"token":"tok-\#(n)","expirationTimestamp":"\#(expiry)"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(10_000)
        )
        let first = try await minter.token()
        #expect(first.token == "tok-1")
        clock.instant = start.addingTimeInterval(1200 - 301)
        let second = try await minter.token()
        #expect(second.token == "tok-1")
        #expect(calls.value == 1)
        clock.instant = start.addingTimeInterval(1200 - 300)
        let third = try await minter.token()
        #expect(third.token == "tok-2")
        #expect(calls.value == 2)
    }

    @Test func minterSingleFlightSharesOneRequest() async throws {
        let harness = makeHarness()
        let calls = KubernetesCounter()
        let release = KubernetesGate()
        KubernetesStubURLProtocol.setHandler { request in
            let body = Self.jsonObject(from: request) ?? [:]
            let spec = body["spec"] as? [String: Any] ?? [:]
            // Grant has 10000 s left and the request is the 3600 default, so the body is
            // 3600 - 60. Sending the requested 3600 fails this.
            #expect(spec["expirationSeconds"] as? Int == 3540)
            _ = calls.increment()
            release.wait()
            return .json(200, #"{"status":{"token":"shared","expirationTimestamp":"2026-12-03T13:00:00Z"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: harness.clock,
            grantEndsAt: harness.clock.instant.addingTimeInterval(10_000)
        )
        async let a = minter.token()
        try await Task.sleep(for: .milliseconds(50))
        async let b = minter.token(expirationSeconds: 1200)
        try await Task.sleep(for: .milliseconds(20))
        release.open()
        let tokens = try await [a, b]
        #expect(Set(tokens.map(\.token)) == ["shared"])
        #expect(calls.value == 1)
    }

    @Test func requestedLifetimeUnderFloorDoesNotCallAPI() async throws {
        let harness = makeHarness()
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: harness.clock,
            grantEndsAt: harness.clock.instant.addingTimeInterval(10_000)
        )
        await #expect(throws: KubernetesProviderError.badRequest("expiration_seconds must be at least 600")) {
            _ = try await minter.token(expirationSeconds: 599)
        }
        #expect(KubernetesStubURLProtocol.seenPaths().isEmpty)
        #expect(KubernetesProviderError.badRequest("expiration_seconds must be at least 600").code == .badRequest)
    }

    @Test func clampedLifetimeUnderFloorDoesNotCallAPIAndServesCacheInsideGrant() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let calls = KubernetesCounter()
        KubernetesStubURLProtocol.setHandler { _ in
            _ = calls.increment()
            return .json(200, #"{"status":{"token":"cached","expirationTimestamp":"\#(KubernetesTimestamp.string(start.addingTimeInterval(3600)))"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(3600)
        )
        clock.instant = start.addingTimeInterval(3600 - 599.9)
        await #expect(throws: KubernetesProviderError.badRequest("token lifetime is under 600 seconds; a new login is required")) {
            _ = try await minter.token()
        }
        #expect(calls.value == 0)

        clock.instant = start
        let minted = try await minter.token()
        #expect(minted.token == "cached")
        clock.instant = start.addingTimeInterval(3100)
        let served = try await minter.token()
        #expect(served.token == "cached")
        #expect(calls.value == 1)
        await #expect(throws: KubernetesProviderError.badRequest("expiration_seconds must be at least 600")) {
            _ = try await minter.token(expirationSeconds: 100)
        }
        #expect(calls.value == 1)
    }

    /// The first mint runs after its grant starts: the shortest high-risk grant (#512) must
    /// still give a token a minute later, not ask for a new login.
    @Test func theShortestHighRiskGrantStillMintsAMinuteAfterItStarts() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        KubernetesStubURLProtocol.setHandler { request in
            let spec = Self.jsonObject(from: request)?["spec"] as? [String: Any] ?? [:]
            let seconds = spec["expirationSeconds"] as? Int ?? 0
            let expiry = KubernetesTimestamp.string(clock.instant.addingTimeInterval(TimeInterval(seconds)))
            return .json(200, #"{"status":{"token":"short","expirationTimestamp":"\#(expiry)"}}"#)
        }
        let end = start.addingTimeInterval(TimeInterval(HighRiskGrantDuration.minSeconds))
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: end
        )
        clock.instant = start.addingTimeInterval(60)

        let minted = try await minter.token()
        #expect(minted.token == "short")
        #expect(minted.expiresAt <= end)
    }

    /// #373: the broker extends a live grant (`ttl_hours`) and passes its current end on every call.
    /// The minter was built with the original 1 h end; past it, the cached token has expired and
    /// the old end leaves under 600 s, so a mint that ignored the extension was refused forever.
    @Test func minterFollowsBrokerGrantEndAfterExtension() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let calls = KubernetesCounter()
        KubernetesStubURLProtocol.setHandler { request in
            let n = calls.increment()
            let body = Self.jsonObject(from: request) ?? [:]
            let spec = body["spec"] as? [String: Any] ?? [:]
            let seconds = spec["expirationSeconds"] as? Int ?? 0
            let expiry = KubernetesTimestamp.string(clock.instant.addingTimeInterval(TimeInterval(seconds)))
            return .json(200, #"{"status":{"token":"tok-\#(n)","expirationTimestamp":"\#(expiry)"}}"#)
        }
        let originalEnd = start.addingTimeInterval(3600)
        let extendedEnd = start.addingTimeInterval(4 * 3600)
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: originalEnd
        )
        let first = try await minter.token(expirationSeconds: nil, grantEndsAt: originalEnd)
        #expect(first.token == "tok-1")
        // The first token expires at start+3540. At start+3560 it is gone and 40 s remain to the
        // original end: the old end alone refuses with "under 600 seconds".
        clock.instant = start.addingTimeInterval(3560)
        let second = try await minter.token(expirationSeconds: nil, grantEndsAt: extendedEnd)
        #expect(second.token == "tok-2")
        #expect(calls.value == 2)
        #expect(second.expiresAt > originalEnd)

        // A smaller end passed later never shrinks the minter's end: the extended window stays.
        clock.instant = start.addingTimeInterval(3560 + 3540 - 100)
        let third = try await minter.token(expirationSeconds: nil, grantEndsAt: originalEnd)
        #expect(third.token == "tok-3")
        #expect(third.expiresAt > originalEnd)
        #expect(calls.value == 3)
    }

    /// Answers each TokenRequest with the asked-for lifetime from the clock's instant.
    private func stubHonoringLifetime(_ clock: KubernetesTestClock) {
        KubernetesStubURLProtocol.setHandler { request in
            let spec = Self.jsonObject(from: request)?["spec"] as? [String: Any] ?? [:]
            let seconds = spec["expirationSeconds"] as? Int ?? 0
            let expiry = KubernetesTimestamp.string(clock.instant.addingTimeInterval(TimeInterval(seconds)))
            return .json(200, #"{"status":{"token":"tok-\#(seconds)","expirationTimestamp":"\#(expiry)"}}"#)
        }
    }

    /// #405: 600...659 is a documented lifetime. The clock-skew margin does not push it under
    /// the floor while the grant has room for a 600 s token.
    @Test(arguments: [600, 659, 660])
    func lifetimeAtTheFloorIsAcceptedOnAFreshGrant(requested: Int) async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        stubHonoringLifetime(clock)
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(7_200)
        )
        let minted = try await minter.token(expirationSeconds: requested)
        #expect(minted.token == "tok-600")

        // 659 s of grant leave no room for the floor plus the margin: only a new login helps.
        let short = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(659)
        )
        await #expect(throws: KubernetesProviderError.badRequest("token lifetime is under 600 seconds; a new login is required")) {
            _ = try await short.token(expirationSeconds: requested)
        }
    }

    /// #341: a cached token that no longer covers the asked-for lifetime is not an answer.
    @Test func explicitLifetimeLongerThanTheCacheMintsAgain() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        stubHonoringLifetime(clock)
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(7 * 3600)
        )
        let first = try await minter.token(expirationSeconds: 3600)
        // 1140 s left: above the reuse skew, far below the hour asked for.
        clock.instant = start.addingTimeInterval(2400)
        let second = try await minter.token(expirationSeconds: 3600)
        #expect(second.expiresAt == clock.instant.addingTimeInterval(3540))
        #expect(second.expiresAt > first.expiresAt)

        // The cache covers a shorter request, and a request that names no lifetime.
        clock.instant = start.addingTimeInterval(4800)
        #expect(try await minter.token(expirationSeconds: 600) == second)
        #expect(try await minter.token() == second)
        #expect(KubernetesStubURLProtocol.seenPaths().count == 2)
    }

    /// #341: when the grant end is what shortened the cached token, a new mint gains nothing.
    @Test func grantLimitedTokenIsReusedForALongerRequest() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        stubHonoringLifetime(clock)
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(1800)
        )
        let first = try await minter.token(expirationSeconds: 3600)
        clock.instant = start.addingTimeInterval(600.5)
        #expect(try await minter.token(expirationSeconds: 3600) == first)
        #expect(KubernetesStubURLProtocol.seenPaths().count == 1)
    }

    /// #341: a mint already in flight for a shorter lifetime does not answer a longer request.
    @Test func longerRequestDoesNotJoinAShorterMint() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let release = KubernetesGate()
        KubernetesStubURLProtocol.setHandler { request in
            let spec = Self.jsonObject(from: request)?["spec"] as? [String: Any] ?? [:]
            let seconds = spec["expirationSeconds"] as? Int ?? 0
            release.wait()
            let expiry = KubernetesTimestamp.string(start.addingTimeInterval(TimeInterval(seconds)))
            return .json(200, #"{"status":{"token":"tok-\#(seconds)","expirationTimestamp":"\#(expiry)"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(7 * 3600)
        )
        async let short = minter.token(expirationSeconds: 1200)
        try await Task.sleep(for: .milliseconds(50))
        async let long = minter.token(expirationSeconds: 3600)
        try await Task.sleep(for: .milliseconds(50))
        release.open()
        let tokens = try await [short, long]
        #expect(tokens.map(\.token) == ["tok-1140", "tok-3540"])
    }

    @Test func expiredFirstMintIsRejectedAndNextMintCanBeCached() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let calls = KubernetesCounter()
        KubernetesStubURLProtocol.setHandler { _ in
            if calls.increment() == 1 {
                let expired = KubernetesTimestamp.string(start.addingTimeInterval(-1))
                return .json(200, #"{"status":{"token":"expired-fixture","expirationTimestamp":"\#(expired)"}}"#)
            }
            let valid = KubernetesTimestamp.string(start.addingTimeInterval(1_800))
            return .json(200, #"{"status":{"token":"valid-fixture","expirationTimestamp":"\#(valid)"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(3_600)
        )

        await #expect(throws: KubernetesProviderError.upstream(
            status: 200,
            message: "token expirationTimestamp is already expired"
        )) {
            _ = try await minter.token()
        }
        let valid = try await minter.token()
        #expect(valid.token == "valid-fixture")
        #expect(try await minter.token() == valid)
        #expect(calls.value == 2)
    }

    @Test func minterRejectsExpiryAtReceiptEvenIfClientAcceptedEarlier() async throws {
        let expiry = Date(timeIntervalSince1970: 1_800_000_000)
        let harness = makeHarness(clock: KubernetesTestClock(expiry.addingTimeInterval(-1)))
        KubernetesStubURLProtocol.setHandler { _ in
            let stamp = KubernetesTimestamp.string(expiry)
            return .json(200, #"{"status":{"token":"expired-fixture","expirationTimestamp":"\#(stamp)"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: KubernetesTestClock(expiry),
            grantEndsAt: expiry.addingTimeInterval(3_600)
        )

        await #expect(throws: KubernetesProviderError.upstream(
            status: 200,
            message: "token expirationTimestamp is already expired"
        )) {
            _ = try await minter.token()
        }
    }

    @Test func expiryAfterGrantEndIsNeitherCachedNorReturned() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        let calls = KubernetesCounter()
        KubernetesStubURLProtocol.setHandler { _ in
            _ = calls.increment()
            return .json(200, #"{"status":{"token":"too-long-MUST","expirationTimestamp":"\#(KubernetesTimestamp.string(start.addingTimeInterval(9_000)))"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(3_600)
        )
        do {
            _ = try await minter.token()
            Issue.record("over-grant token was returned")
        } catch let error as KubernetesProviderError {
            guard case .upstream(let status, let message) = error else {
                Issue.record("unexpected \(error)")
                return
            }
            #expect(status == 200)
            #expect(message == "token expirationTimestamp is after the grant end")
            #expect(!message.contains("too-long-MUST"))
            #expect(error.code == .upstreamError)
        }
        _ = try? await minter.token()
        #expect(calls.value == 2)
    }

    @Test func endGrantDropsCacheWipesSecretAndRemovesIdentity() async throws {
        let harness = makeHarness()
        harness.installer.stubPreparedLabels = true
        KubernetesStubURLProtocol.setHandler { _ in
            .json(200, #"{"status":{"token":"sa","expirationTimestamp":"2026-12-03T13:00:00Z"}}"#)
        }
        let credential = try KubernetesFixtures.certificate()
        let minter = KubernetesTokenMinter(
            credential: credential,
            client: harness.client,
            clock: harness.clock,
            grantEndsAt: harness.clock.instant.addingTimeInterval(10_000)
        )
        _ = try await minter.token()
        #expect(harness.installer.installed.count == 1)
        await minter.endGrant()
        #expect(harness.installer.removed == harness.installer.installed)
        guard case .clientCertificate(_, let key) = credential.master else {
            Issue.record("expected a client key")
            return
        }
        #expect(key.isZeroed)
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await minter.token()
        }
        #expect(KubernetesStubURLProtocol.seenPaths().count == 1)
        #expect(KubernetesProviderError.grantEnded.code == .denied)
    }

    @Test func lateMintAfterEndGrantIsNotReturned() async throws {
        let harness = makeHarness()
        let release = KubernetesGate()
        KubernetesStubURLProtocol.setHandler { _ in
            release.wait()
            return .json(200, #"{"status":{"token":"late-MUST","expirationTimestamp":"2026-12-03T13:00:00Z"}}"#)
        }
        let credential = try KubernetesFixtures.bearer(token: "master-wipe-me")
        let minter = KubernetesTokenMinter(
            credential: credential,
            client: harness.client,
            clock: harness.clock,
            grantEndsAt: harness.clock.instant.addingTimeInterval(10_000)
        )
        let mint = Task { try await minter.token() }
        try await Task.sleep(for: .milliseconds(50))
        await minter.endGrant()
        release.open()
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await mint.value
        }
        guard case .bearer(let token) = credential.master else {
            Issue.record("expected a bearer")
            return
        }
        #expect(token.isZeroed)
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await minter.token()
        }
        #expect(KubernetesStubURLProtocol.seenPaths().count == 1)
    }

    @Test func endGrantDuringInstallRemovesTheIdentity() async throws {
        let harness = makeHarness()
        let entered = KubernetesGate()
        let release = KubernetesGate()
        harness.installer.blockInstall = {
            entered.open()
            release.wait()
        }
        KubernetesStubURLProtocol.setHandler { _ in
            .json(200, #"{"status":{"token":"nope","expirationTimestamp":"2026-12-03T13:00:00Z"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.certificate(),
            client: harness.client,
            clock: harness.clock,
            grantEndsAt: harness.clock.instant.addingTimeInterval(10_000)
        )
        let mint = Task { try await minter.token() }
        entered.wait()
        await minter.endGrant()
        release.open()
        await #expect(throws: KubernetesProviderError.grantEnded) {
            _ = try await mint.value
        }
        #expect(harness.installer.removed == harness.installer.installed)
        #expect(KubernetesStubURLProtocol.seenPaths().isEmpty)
    }

    @Test func clampedGrantSendsSecondsLeftMinusSkewNotTheRequest() async throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = KubernetesTestClock(start)
        let harness = makeHarness(clock: clock)
        KubernetesStubURLProtocol.setHandler { request in
            let body = Self.jsonObject(from: request) ?? [:]
            let spec = body["spec"] as? [String: Any] ?? [:]
            // 2000 s left, request defaults to 3600. min(3600, 2000) - 60 = 1940.
            // `requested` (3600) or the clamp without the margin (2000) fails.
            #expect(spec["expirationSeconds"] as? Int == 1940)
            return .json(200, #"{"status":{"token":"short","expirationTimestamp":"\#(KubernetesTimestamp.string(start.addingTimeInterval(1940)))"}}"#)
        }
        let minter = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: harness.client,
            clock: clock,
            grantEndsAt: start.addingTimeInterval(2000)
        )
        let token = try await minter.token()
        #expect(token.token == "short")
    }

    @Test func apiMessageIsCapped() async throws {
        let harness = makeHarness()
        let long = String(repeating: "m", count: 400)
        KubernetesStubURLProtocol.setHandler { _ in
            .json(500, #"{"message":"\#(long)"}"#)
        }
        do {
            _ = try await harness.client.createToken(try KubernetesFixtures.bearer(), expirationSeconds: 600)
            Issue.record("upstream error was not thrown")
        } catch let error as KubernetesProviderError {
            guard case .upstream(let status, let message) = error else {
                Issue.record("unexpected \(error)")
                return
            }
            #expect(status == 500)
            #expect(message.count == 300)
            #expect(message == String(repeating: "m", count: 300))
        }
    }

    @Test func duplicateAddReusesAndLastReleaseRemoves() throws {
        let installer = KubernetesRecordingInstaller()
        let pool = KubernetesIdentityPool(installer: installer)
        let recordID = UUID()
        let label = KubernetesIdentityPool.label(for: recordID)
        let key = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM))
        defer { key.wipe() }
        try installer.install(label: label, certificateDER: Data([0x30]), key: key)
        try pool.retain(label: label, certificateDER: Data([0x30]), key: key)
        #expect(installer.installed == [label])
        #expect(installer.removed.isEmpty)
        #expect(installer.labels() == [label])
        try pool.retain(label: label, certificateDER: Data([0x30]), key: key)
        pool.release(label: label)
        #expect(installer.removed.isEmpty)
        #expect(installer.labels() == [label])
        pool.release(label: label)
        #expect(installer.removed == [label])
        #expect(installer.labels().isEmpty)
    }

    /// Stand-in installers return no SecIdentity; prepare must not continue to URLSession.
    @Test func tlsPrepareThrowsWhenClientIdentityMissingAfterRetain() throws {
        let installer = KubernetesRecordingInstaller()
        let pool = KubernetesIdentityPool(installer: installer)
        let recordID = UUID()
        let label = KubernetesIdentityPool.label(for: recordID)
        let tls = KubernetesTLSContext(pool: pool, recordID: recordID)
        let key = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM))
        defer { key.wipe() }
        let material = ClientCertificateMaterial(certificateDER: Data([0x30]), key: key)
        let ca = try #require(try certificatePEM(KubernetesFixtures.caPEM))
        #expect(throws: KubernetesProviderError.clientIdentity(errSecItemNotFound)) {
            try tls.prepare(anchors: [ca], material: material)
        }
        #expect(installer.installed == [label])
        #expect(installer.removed == [label])
        #expect(installer.labels().isEmpty)
    }

    @Test func minterInitSweepsOrphansAndKeepsALiveGrant() throws {
        let installer = KubernetesRecordingInstaller()
        let pool = KubernetesIdentityPool(installer: installer)
        let ownedID = UUID()
        let orphan = KubernetesIdentityPool.label(for: UUID())
        let owned = KubernetesIdentityPool.label(for: ownedID)
        let key = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM))
        defer { key.wipe() }
        try installer.install(label: orphan, certificateDER: Data([0x30]), key: key)
        try pool.retain(label: owned, certificateDER: Data([0x30]), key: key)
        let clock = KubernetesTestClock(Date(timeIntervalSince1970: 1_800_000_000))
        let client = KubernetesAPIClient.make(clock: clock, recordID: ownedID, pool: pool)
        _ = KubernetesTokenMinter(
            credential: try KubernetesFixtures.bearer(),
            client: client,
            clock: clock,
            grantEndsAt: clock.instant.addingTimeInterval(10_000)
        )
        #expect(installer.labels() == [owned])
        #expect(!installer.labels().contains(orphan))
    }

    @Test func serverTrustChallengeUsesTheKubeconfigCAAndCancelsASystemRoot() throws {
        let ca = try #require(try certificatePEM(KubernetesFixtures.caPEM))
        let other = try #require(try certificatePEM(KubernetesFixtures.otherPEM))
        let leaf = try #require(try certificatePEM(KubernetesFixtures.leafPEM))
        let pool = KubernetesIdentityPool(installer: KubernetesRecordingInstaller())
        let tls = KubernetesTLSContext(pool: pool, recordID: UUID())
        try tls.prepare(anchors: [ca], material: nil)
        let delegate = KubernetesURLSessionDelegate(tls: tls)
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        let trusted = challenge(method: NSURLAuthenticationMethodServerTrust, trust: try trust(leaf))
        let trustedDisposition = disposition(delegate, session: session, challenge: trusted)
        #expect(trustedDisposition.0 == .useCredential)
        #expect(trustedDisposition.1 != nil)

        // Leaf of CA #2, anchor is CA #1. `performDefaultHandling` is neither of these
        // dispositions, so swapping the branch fails the test.
        try tls.prepare(anchors: [other], material: nil)
        let foreign = challenge(method: NSURLAuthenticationMethodServerTrust, trust: try trust(leaf))
        let foreignDisposition = disposition(delegate, session: session, challenge: foreign)
        #expect(foreignDisposition.0 == .cancelAuthenticationChallenge)
        #expect(foreignDisposition.1 == nil)

        // A system root is trusted by the OS and not by the kubeconfig CA. Dropping
        // `SecTrustSetAnchorCertificatesOnly` lets that root succeed, so this expects cancel.
        // If the system anchors cannot be read, the two-fixture case above is what
        // the delegate is proven with, and this part records that the public root was unavailable.
        if let root = systemRootCertificate() {
            let rooted = challenge(method: NSURLAuthenticationMethodServerTrust, trust: try trust(root))
            let rootedDisposition = disposition(delegate, session: session, challenge: rooted)
            #expect(rootedDisposition.0 == .cancelAuthenticationChallenge)
        }
    }

    private struct Harness {
        let client: KubernetesAPIClient
        let clock: KubernetesTestClock
        let installer: KubernetesRecordingInstaller
        let recordID: UUID
        let pool: KubernetesIdentityPool
    }

    private func makeHarness(
        clock: KubernetesTestClock = KubernetesTestClock(Date(timeIntervalSince1970: 1_796_299_200))
    ) -> Harness {
        KubernetesStubURLProtocol.reset()
        let installer = KubernetesRecordingInstaller()
        let recordID = UUID()
        let pool = KubernetesIdentityPool(installer: installer)
        let client = KubernetesAPIClient.make(
            clock: clock,
            recordID: recordID,
            pool: pool,
            protocolClasses: [KubernetesStubURLProtocol.self]
        )
        return Harness(client: client, clock: clock, installer: installer, recordID: recordID, pool: pool)
    }

    private static func jsonObject(from request: URLRequest) -> [String: Any]? {
        guard let data = requestBody(request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func requestBody(_ request: URLRequest) -> Data? {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 1024
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let read = stream.read(buffer, maxLength: bufferSize)
            if read > 0 {
                data.append(buffer, count: read)
            } else {
                break
            }
        }
        return data
    }
}

private func certificatePEM(_ pem: String) throws -> SecCertificate? {
    let der = try KubernetesCertificatePEM.ders(in: Data(pem.utf8), allowMany: false).first
    guard let der else { return nil }
    return SecCertificateCreateWithData(nil, der as CFData)
}

private func trust(_ certificate: SecCertificate) throws -> SecTrust {
    var trust: SecTrust?
    let status = SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust)
    let created = try #require(status == errSecSuccess ? trust : nil)
    return created
}

private func challenge(method: String, trust: SecTrust) -> URLAuthenticationChallenge {
    let space = FixedProtectionSpace(method: method, trust: trust)
    return URLAuthenticationChallenge(
        protectionSpace: space,
        proposedCredential: nil,
        previousFailureCount: 0,
        failureResponse: nil,
        error: nil,
        sender: StubChallengeSender()
    )
}

private func disposition(
    _ delegate: KubernetesURLSessionDelegate,
    session: URLSession,
    challenge: URLAuthenticationChallenge
) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
    var result: (URLSession.AuthChallengeDisposition, URLCredential?)?
    delegate.urlSession(session, didReceive: challenge) { disposition, credential in
        result = (disposition, credential)
    }
    return result ?? (.cancelAuthenticationChallenge, nil)
}

/// One of the system's anchor certificates. Nil when they cannot be read (the two-fixture CA
/// case still runs). Offline: no network.
private func systemRootCertificate() -> SecCertificate? {
    var anchors: CFArray?
    guard SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess else { return nil }
    return (anchors as? [SecCertificate])?.first
}

private final class FixedProtectionSpace: URLProtectionSpace, @unchecked Sendable {
    private let method: String
    private let serverTrustOverride: SecTrust?

    init(method: String, trust: SecTrust?) {
        self.method = method
        self.serverTrustOverride = trust
        // Fixture leaf subject is CN=gate425-test-leaf and has no SAN.
        super.init(host: "gate425-test-leaf", port: 6443, protocol: "https", realm: nil, authenticationMethod: method)
    }

    required init?(coder: NSCoder) {
        return nil
    }

    override var authenticationMethod: String { method }

    override var serverTrust: SecTrust? { serverTrustOverride }
}

private final class StubChallengeSender: NSObject, URLAuthenticationChallengeSender, @unchecked Sendable {
    func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
    func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
    func cancel(_ challenge: URLAuthenticationChallenge) {}
}

private extension KubernetesTimestamp {
    static func string(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }
}

private final class KubernetesTestClock: GitHubClock, @unchecked Sendable {
    var instant: Date
    init(_ instant: Date) { self.instant = instant }
    func now() -> Date { instant }
}

private final class KubernetesCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    var value: Int { lock.withLock { n } }
    func increment() -> Int { lock.withLock { n += 1; return n } }
}

private final class KubernetesGate: @unchecked Sendable {
    private let condition = NSCondition()
    private var openFlag = false

    func wait() {
        condition.lock()
        while !openFlag { condition.wait() }
        condition.unlock()
    }

    func open() {
        condition.lock()
        openFlag = true
        condition.broadcast()
        condition.unlock()
    }
}

final class KubernetesRecordingInstaller: KubernetesClientIdentityInstalling, @unchecked Sendable {
    private let lock = NSLock()
    private var installedLabels: [String] = []
    private var removedLabels: [String] = []
    private var present: [String] = []
    var blockInstall: (@Sendable () -> Void)?
    /// URLProtocol stand-in for a prepared client identity; not a production SecIdentity.
    var stubPreparedLabels = false

    var installed: [String] { lock.withLock { installedLabels } }
    var removed: [String] { lock.withLock { removedLabels } }

    func install(label: String, certificateDER: Data, key: KubernetesPrivateKey) throws {
        blockInstall?()
        try lock.withLock {
            if present.contains(label) {
                throw KubernetesProviderError.clientIdentity(errSecDuplicateItem)
            }
            present.append(label)
            installedLabels.append(label)
        }
    }

    func remove(label: String) throws {
        lock.withLock {
            present.removeAll { $0 == label }
            removedLabels.append(label)
        }
    }

    func identity(label: String) -> KubernetesClientIdentityHandle? { nil }

    func stubPrepared(label: String) -> Bool {
        lock.withLock { stubPreparedLabels && present.contains(label) }
    }

    func labels() -> [String] { lock.withLock { present } }
}

final class KubernetesStubURLProtocol: URLProtocol, @unchecked Sendable {
    enum Reply: Sendable {
        case json(Int, String)
        case redirect(Int, location: String)

        var status: Int {
            switch self {
            case .json(let status, _): status
            case .redirect(let status, _): status
            }
        }

        var data: Data {
            switch self {
            case .json(_, let body): Data(body.utf8)
            case .redirect: Data()
            }
        }

        var headers: [String: String] {
            switch self {
            case .json: ["Content-Type": "application/json"]
            case .redirect(_, let location): ["Location": location]
            }
        }
    }

    private struct State: Sendable {
        var handler: @Sendable (URLRequest) -> Reply
        var seen: [URLRequest]
    }

    private static let state = Mutex(State(
        handler: { _ in .json(500, #"{"message":"unset"}"#) },
        seen: []
    ))

    private var stopped = false

    static func reset() {
        state.withLock {
            $0.handler = { _ in .json(500, #"{"message":"unset"}"#) }
            $0.seen = []
        }
    }

    static func setHandler(_ next: @escaping @Sendable (URLRequest) -> Reply) {
        state.withLock {
            $0.handler = next
            $0.seen = []
        }
    }

    static func seenPaths() -> [String] {
        state.withLock { $0.seen.map { $0.url?.path ?? "" } }
    }

    static func allRequests() -> [URLRequest] {
        state.withLock { $0.seen }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func stopLoading() { stopped = true }

    override func startLoading() {
        let reply: Reply = Self.state.withLock {
            $0.seen.append(request)
            return $0.handler(request)
        }
        switch reply {
        case .redirect(let status, let location):
            guard let locationURL = URL(string: location) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                return
            }
            let redirectResponse = HTTPURLResponse(
                url: request.url!,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Location": location]
            )!
            var redirectRequest = URLRequest(url: locationURL)
            redirectRequest.httpMethod = request.httpMethod
            redirectRequest.httpBody = request.httpBody
            if let headers = request.allHTTPHeaderFields {
                for (key, value) in headers {
                    redirectRequest.setValue(value, forHTTPHeaderField: key)
                }
            }
            client?.urlProtocol(self, wasRedirectedTo: redirectRequest, redirectResponse: redirectResponse)
            guard !stopped else { return }
            client?.urlProtocol(self, didReceive: redirectResponse, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
        case .json:
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: reply.status,
                httpVersion: "HTTP/1.1",
                headerFields: reply.headers
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: reply.data)
            client?.urlProtocolDidFinishLoading(self)
        }
    }
}
