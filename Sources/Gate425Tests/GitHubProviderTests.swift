import Foundation
import Synchronization
import Testing
@testable import Gate425

/// Hermetic coverage of installation lookup, scoped token mint, and the in-memory caches.
/// Network is a `URLProtocol` stub; the clock is pinned for token lifetime boundaries.
@Suite(.serialized)
struct GitHubProviderTests {

    // MARK: - Installation lookup

    @Test func userInstallationLookupSucceeds() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "GET")
            #expect(request.url?.path == "/users/acme/installation")
            Self.expectGitHubHeaders(request, jwt: "jwt-1")
            return .json(200, #"{"id":42}"#)
        }
        let id = try await stub.client.installationID(owner: "acme", jwt: "jwt-1")
        #expect(id == 42)
        #expect(StubURLProtocol.seenPaths().count == 1)
    }

    @Test func orgFallbackAfterUser404() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            Self.expectGitHubHeaders(request, jwt: "jwt-1")
            switch request.url?.path {
            case "/users/globex/installation":
                return .json(404, #"{"message":"Not Found"}"#)
            case "/orgs/globex/installation":
                return .json(200, #"{"id":99}"#)
            default:
                Issue.record("unexpected path \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let id = try await stub.client.installationID(owner: "globex", jwt: "jwt-1")
        #expect(id == 99)
        #expect(StubURLProtocol.seenPaths() == [
            "/users/globex/installation",
            "/orgs/globex/installation",
        ])
    }

    @Test func bothInstallationLookups404IsNotInstalled() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { _ in .json(404, #"{"message":"Not Found"}"#) }
        await #expect(throws: GitHubProviderError.notInstalled(owner: "ghost")) {
            _ = try await stub.client.installationID(owner: "ghost", jwt: "jwt-1")
        }
        #expect(StubURLProtocol.seenPaths() == [
            "/users/ghost/installation",
            "/orgs/ghost/installation",
        ])
    }

    // MARK: - Access token body

    @Test func scopedBodySendsRepositoriesAndPermissions() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            Self.expectGitHubHeaders(request, jwt: "jwt-1")
            #expect(request.httpMethod == "POST")
            #expect(request.url?.path == "/app/installations/7/access_tokens")
            return .json(201, Self.tokenJSON(
                token: "ghs_scoped",
                expiresAt: "2099-01-01T00:00:00Z",
                permissions: ["contents": "write", "metadata": "read"],
                repositories: ["alpha", "beta"]
            ))
        }
        let minted = try await stub.client.createAccessToken(
            installationID: 7,
            jwt: "jwt-1",
            repositories: ["alpha", "beta"],
            permissions: ["contents": "write", "metadata": "read"]
        )
        #expect(minted.token == "ghs_scoped")
        #expect(minted.repositories == ["alpha", "beta"])
        #expect(minted.permissions == ["contents": "write", "metadata": "read"])

        let body = try #require(Self.jsonObject(from: StubURLProtocol.lastRequest()))
        #expect(body["repositories"] as? [String] == ["alpha", "beta"])
        #expect(Self.stringMap(body["permissions"]) == [
            "contents": "write",
            "metadata": "read",
        ])
    }

    @Test func ownerWideOmitsRepositories() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { _ in
            .json(201, Self.tokenJSON(
                token: "ghs_owner",
                expiresAt: "2099-01-01T00:00:00Z",
                permissions: ["metadata": "read"],
                repositories: []
            ))
        }
        let minted = try await stub.client.createAccessToken(
            installationID: 7,
            jwt: "jwt-1",
            repositories: nil,
            permissions: ["metadata": "read"]
        )
        #expect(minted.token == "ghs_owner")
        #expect(minted.repositories.isEmpty)

        let body = try #require(Self.jsonObject(from: StubURLProtocol.lastRequest()))
        #expect(body["repositories"] == nil)
        #expect(Self.stringMap(body["permissions"]) == ["metadata": "read"])
    }

    @Test func omittedPermissionsWhenNoneGiven() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { _ in
            .json(201, Self.tokenJSON(
                token: "ghs_noperm",
                expiresAt: "2099-01-01T00:00:00Z",
                permissions: [:],
                repositories: ["only"]
            ))
        }
        _ = try await stub.client.createAccessToken(
            installationID: 7,
            jwt: "jwt-1",
            repositories: ["only"],
            permissions: nil
        )
        _ = try await stub.client.createAccessToken(
            installationID: 7,
            jwt: "jwt-1",
            repositories: ["only"],
            permissions: [:]
        )
        let requests = StubURLProtocol.allRequests()
        #expect(requests.count == 2)
        for request in requests {
            let body = try #require(Self.jsonObject(from: request))
            #expect(body["permissions"] == nil)
            #expect(body["repositories"] as? [String] == ["only"])
        }
    }

    // MARK: - Non-2xx

    @Test func non2xxCarriesStatusAndGitHubMessage() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            if request.url?.path == "/users/acme/installation" {
                return .json(200, #"{"id":1}"#)
            }
            return .json(403, #"{"message":"Resource not accessible by integration"}"#)
        }
        let error = await #expect(throws: GitHubProviderError.self) {
            _ = try await stub.provider.installationToken(owner: "acme")
        }
        #expect(error == .upstream(status: 403, message: "Resource not accessible by integration"))
        #expect(error?.code == .upstreamError)
        #expect(error?.message.contains("403") == true)
        #expect(error?.message.contains("Resource not accessible by integration") == true)
    }

    // MARK: - Cache

    @Test func tokenCacheReusesAboveDefaultMinimum() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000))
        let stub = makeHarness(clock: clock)
        let mintCount = Counter()
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/acme/installation":
                return .json(200, #"{"id":5}"#)
            case "/app/installations/5/access_tokens":
                let n = mintCount.increment()
                let expires = clock.instant.addingTimeInterval(3600)
                return .json(201, Self.tokenJSON(
                    token: "ghs_cached-\(n)",
                    expiresAt: Self.iso(expires),
                    permissions: ["contents": "read"],
                    repositories: ["r"]
                ))
            default:
                Issue.record("unexpected \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let first = try await stub.provider.installationToken(
            owner: "acme",
            repositories: ["r"],
            permissions: ["contents": "read"]
        )
        #expect(first.token == "ghs_cached-1")
        #expect(mintCount.value == 1)

        clock.instant = Date(timeIntervalSince1970: 1_000_000 + 100)
        let second = try await stub.provider.installationToken(
            owner: "acme",
            repositories: ["r"],
            permissions: ["contents": "read"]
        )
        #expect(second.token == "ghs_cached-1")
        #expect(mintCount.value == 1)
    }

    @Test func tokenCacheMissesAtFortyFiveMinuteEdge() async throws {
        let start = Date(timeIntervalSince1970: 2_000_000)
        let clock = TestClock(start)
        let stub = makeHarness(clock: clock)
        let mintCount = Counter()
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/acme/installation":
                return .json(200, #"{"id":5}"#)
            case "/app/installations/5/access_tokens":
                let n = mintCount.increment()
                return .json(201, Self.tokenJSON(
                    token: "ghs_edge-\(n)",
                    expiresAt: Self.iso(clock.instant.addingTimeInterval(3600)),
                    permissions: [:],
                    repositories: []
                ))
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        _ = try await stub.provider.installationToken(owner: "acme")
        #expect(mintCount.value == 1)

        // More than 45 min remaining → reuse.
        clock.instant = start.addingTimeInterval(3600 - (45 * 60) - 1)
        _ = try await stub.provider.installationToken(owner: "acme")
        #expect(mintCount.value == 1)

        // Exactly 45 min remaining → default miss (reuse while remaining > 45 min).
        clock.instant = start.addingTimeInterval(3600 - (45 * 60))
        let refreshed = try await stub.provider.installationToken(owner: "acme")
        #expect(mintCount.value == 2)
        #expect(refreshed.token == "ghs_edge-2")
    }

    @Test func explicitMinimumOverridesDefaultAndIsInclusive() async throws {
        let start = Date(timeIntervalSince1970: 2_500_000)
        let clock = TestClock(start)
        let stub = makeHarness(clock: clock)
        let mintCount = Counter()
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/acme/installation":
                return .json(200, #"{"id":5}"#)
            case "/app/installations/5/access_tokens":
                let n = mintCount.increment()
                return .json(201, Self.tokenJSON(
                    token: "ghs_minimum-\(n)",
                    expiresAt: Self.iso(clock.instant.addingTimeInterval(3600)),
                    permissions: [:],
                    repositories: []
                ))
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let first = try await stub.provider.installationToken(owner: "acme")
        clock.instant = first.expiresAt.addingTimeInterval(-60)
        let atMinimum = try await stub.provider.installationToken(owner: "acme", minRemainingMinutes: 1)
        #expect(atMinimum.token == first.token)
        #expect(atMinimum.cached)
        #expect(mintCount.value == 1)

        let refreshed = try await stub.provider.installationToken(owner: "acme", minRemainingMinutes: 2)
        #expect(refreshed.token == "ghs_minimum-2")
        #expect(!refreshed.cached)
        #expect(mintCount.value == 2)
    }

    @Test func tooShortFreshTokenFailsWithoutRetry() async throws {
        let start = Date(timeIntervalSince1970: 2_700_000)
        let clock = TestClock(start)
        let stub = makeHarness(clock: clock)
        let mintCount = Counter()
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/acme/installation":
                return .json(200, #"{"id":5}"#)
            case "/app/installations/5/access_tokens":
                _ = mintCount.increment()
                return .json(201, Self.tokenJSON(
                    token: "ghs_too_short",
                    expiresAt: Self.iso(clock.instant.addingTimeInterval(5 * 60)),
                    permissions: [:],
                    repositories: []
                ))
            case "/installation/token":
                return .json(204, "")
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        await #expect(throws: GitHubProviderError.minimumRemainingLifetimeNotMet(minutes: 6)) {
            _ = try await stub.provider.installationToken(owner: "acme", minRemainingMinutes: 6)
        }
        #expect(mintCount.value == 1)
        #expect(StubURLProtocol.seenPaths().filter { $0 == "/app/installations/5/access_tokens" }.count == 1)
        #expect(StubURLProtocol.seenPaths().filter { $0 == "/installation/token" }.count == 1)
    }

    @Test func installationIDIsReusedPerOwner() async throws {
        let stub = makeHarness()
        let installationGETs = Counter()
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/acme/installation":
                _ = installationGETs.increment()
                return .json(200, #"{"id":11}"#)
            case "/app/installations/11/access_tokens":
                let body = Self.jsonObject(from: request) ?? [:]
                let repos = body["repositories"] as? [String] ?? []
                let name = repos.joined(separator: "-")
                return .json(201, Self.tokenJSON(
                    token: "ghs_\(name)",
                    expiresAt: "2099-01-01T00:00:00Z",
                    permissions: [:],
                    repositories: repos
                ))
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        _ = try await stub.provider.installationToken(owner: "acme", repositories: ["a"])
        _ = try await stub.provider.installationToken(owner: "acme", repositories: ["b"])
        #expect(installationGETs.value == 1)
        let paths = StubURLProtocol.seenPaths()
        #expect(paths.filter { $0 == "/users/acme/installation" }.count == 1)
        #expect(paths.filter { $0 == "/app/installations/11/access_tokens" }.count == 2)
    }

    // MARK: - Owner → App

    /// App 0 is not installed at `globex`, App 1 is: App 1 wins, its JWT mints, and the pair is
    /// remembered (a second token asks no installation again and signs with App 1 only).
    @Test func firstInstalledAppInListOrderServesTheOwner() async throws {
        let source = MultiAppJWTSource(count: 3)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { request in
            let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
            switch (request.url?.path, auth) {
            case ("/users/globex/installation", "Bearer jwt-0"), ("/orgs/globex/installation", "Bearer jwt-0"):
                return .json(404, #"{"message":"Not Found"}"#)
            case ("/users/globex/installation", "Bearer jwt-1"):
                return .json(200, #"{"id":77}"#)
            case ("/app/installations/77/access_tokens", "Bearer jwt-1"):
                let repos = Self.jsonObject(from: request)?["repositories"] as? [String] ?? []
                return .json(201, Self.tokenJSON(
                    token: "ghs_\(repos.joined())", expiresAt: "2099-01-01T00:00:00Z", permissions: [:], repositories: repos
                ))
            default:
                Issue.record("unexpected \(request.url?.path ?? "") with \(auth)")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let first = try await stub.provider.installationToken(owner: "globex", repositories: ["a"])
        let second = try await stub.provider.installationToken(owner: "globex", repositories: ["b"])

        #expect(first.token == "ghs_a")
        #expect(second.token == "ghs_b")
        #expect(source.askedApps == [source.apps[0], source.apps[1], source.apps[1], source.apps[1]])
        #expect(StubURLProtocol.seenPaths() == [
            "/users/globex/installation", "/orgs/globex/installation",
            "/users/globex/installation",
            "/app/installations/77/access_tokens",
            "/app/installations/77/access_tokens",
        ])
        #expect(await stub.cache.installation(for: "globex") == .init(app: source.apps[1], installationID: 77))
    }

    @Test func twoInstalledAppsTheFirstInTheListWins() async throws {
        let source = MultiAppJWTSource(count: 2)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/users/globex/installation":
                return request.value(forHTTPHeaderField: "Authorization") == "Bearer jwt-0"
                    ? .json(200, #"{"id":10}"#) : .json(200, #"{"id":20}"#)
            case "/app/installations/10/access_tokens":
                return .json(201, Self.tokenJSON(token: "ghs_app0", expiresAt: "2099-01-01T00:00:00Z", permissions: [:], repositories: []))
            default:
                Issue.record("unexpected \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let token = try await stub.provider.installationToken(owner: "globex")
        #expect(token.token == "ghs_app0")
        #expect(source.askedApps == [source.apps[0], source.apps[0]])
    }

    @Test func noAppInstalledIsNotInstalledAndCachesNothing() async throws {
        let source = MultiAppJWTSource(count: 2)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { _ in .json(404, #"{"message":"Not Found"}"#) }
        await #expect(throws: GitHubProviderError.notInstalled(owner: "ghost")) {
            _ = try await stub.provider.installationToken(owner: "ghost")
        }
        #expect(source.askedApps == source.apps)
        #expect(StubURLProtocol.seenPaths().count == 4)
        #expect(await stub.cache.installation(for: "ghost") == nil)
    }

    @Test func aFailureOtherThanNotInstalledStopsTheLookup() async throws {
        let source = MultiAppJWTSource(count: 2)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { _ in .json(401, #"{"message":"A JSON web token could not be decoded"}"#) }
        await #expect(throws: GitHubProviderError.upstream(status: 401, message: "A JSON web token could not be decoded")) {
            _ = try await stub.provider.installationToken(owner: "globex")
        }
        #expect(source.askedApps == [source.apps[0]])
    }

    @Test func noAppsIsNotConfigured() async throws {
        let stub = makeHarness(jwtSource: MultiAppJWTSource(count: 0))
        await #expect(throws: VaultError.notConfigured) {
            _ = try await stub.provider.installationToken(owner: "globex")
        }
        #expect(StubURLProtocol.seenPaths().isEmpty)
    }

    /// Preferred App that is not installed fails naming that App and never tries the next one.
    @Test func preferredAppNotInstalledNamesTheAppAndDoesNotFallBack() async throws {
        let source = MultiAppJWTSource(count: 2)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { request in
            let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
            switch (request.url?.path, auth) {
            case ("/users/globex/installation", "Bearer jwt-0"), ("/orgs/globex/installation", "Bearer jwt-0"):
                return .json(404, #"{"message":"Not Found"}"#)
            case ("/users/globex/installation", "Bearer jwt-1"):
                return .json(200, #"{"id":99}"#)
            default:
                Issue.record("unexpected \(request.url?.path ?? "") with \(auth)")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let error = await #expect(throws: GitHubProviderError.self) {
            _ = try await stub.provider.installationToken(
                owner: "globex",
                preferredApp: source.apps[0],
                preferredAppLabel: "work"
            )
        }
        #expect(error == .notInstalled(owner: "globex", app: "work"))
        #expect(error?.message.contains("work") == true)
        #expect(source.askedApps == [source.apps[0]])
        #expect(await stub.cache.installation(for: "globex") == nil)
    }

    @Test func preferredAppUsesOnlyThatAppEvenWhenAnotherIsFirst() async throws {
        let source = MultiAppJWTSource(count: 2)
        let stub = makeHarness(jwtSource: source)
        StubURLProtocol.setHandler { request in
            let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
            switch (request.url?.path, auth) {
            case ("/users/globex/installation", "Bearer jwt-1"):
                return .json(200, #"{"id":55}"#)
            case ("/app/installations/55/access_tokens", "Bearer jwt-1"):
                return .json(201, Self.tokenJSON(
                    token: "ghs_preferred", expiresAt: "2099-01-01T00:00:00Z", permissions: [:], repositories: []
                ))
            default:
                Issue.record("unexpected \(request.url?.path ?? "") with \(auth)")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let token = try await stub.provider.installationToken(
            owner: "globex",
            preferredApp: source.apps[1],
            preferredAppLabel: "personal"
        )
        #expect(token.token == "ghs_preferred")
        #expect(source.askedApps == [source.apps[1], source.apps[1]])
        #expect(await stub.cache.installation(for: "globex") == .init(app: source.apps[1], installationID: 55))
    }

    // MARK: - Redaction

    @Test func tokenDescriptionRedactsTheSecret() {
        let token = GitHubInstallationToken(
            token: "ghs_super_secret_value",
            expiresAt: Date(timeIntervalSince1970: 0),
            permissions: ["contents": "read"],
            repositories: ["r"]
        )
        #expect(!token.description.contains("ghs_super_secret_value"))
        #expect(!token.debugDescription.contains("ghs_super_secret_value"))
        #expect(token.description.contains("redacted"))
        #expect("\(token)".contains("redacted"))
    }

    // MARK: - installation/repositories

    @Test func listInstallationRepositoriesPaginatesTwoPages() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "GET")
            #expect(request.url?.path == "/installation/repositories")
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer ghs_list")
            let page = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?
                .queryItems?.first(where: { $0.name == "page" })?.value
            let perPage = Int(
                URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "per_page" })?.value ?? "0"
            ) ?? 0
            switch page {
            case "1":
                // Full page relative to per_page so the client continues.
                let names = (1...perPage).map { index in
                    "{\"name\":\"p1-\(index)\"}"
                }.joined(separator: ",")
                return .json(200, "{\"total_count\":\(perPage + 1),\"repositories\":[\(names)]}")
            case "2":
                return .json(200, "{\"total_count\":\(perPage + 1),\"repositories\":[{\"name\":\"last\"}]}")
            default:
                Issue.record("unexpected page \(page ?? "")")
                return .json(500, #"{"message":"bad page"}"#)
            }
        }
        let listed = try await stub.client.listInstallationRepositories(token: "ghs_list", limit: 1000)
        #expect(listed.names.count == 101)
        #expect(listed.names.first == "p1-1")
        #expect(listed.names.last == "last")
        #expect(listed.truncated == false)
        #expect(StubURLProtocol.seenPaths() == [
            "/installation/repositories",
            "/installation/repositories",
        ])
    }

    @Test func listInstallationRepositoriesTruncatesAtCap() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            let page = Int(
                URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "page" })?.value ?? "0"
            ) ?? 0
            let perPage = Int(
                URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "per_page" })?.value ?? "0"
            ) ?? 0
            // Always return a full page so the client keeps paging until the cap.
            let names = (0..<perPage).map { index in
                "{\"name\":\"r-\(page)-\(index)\"}"
            }.joined(separator: ",")
            return .json(200, "{\"total_count\":9999,\"repositories\":[\(names)]}")
        }
        let listed = try await stub.client.listInstallationRepositories(token: "ghs_cap", limit: 250)
        #expect(listed.names.count == 250)
        #expect(listed.truncated == true)
        #expect(StubURLProtocol.seenPaths().count == 3)
    }

    /// #409: the flag says repositories were left out, so a list of exactly the cap is complete.
    @Test(arguments: [(999, false), (1000, false), (1001, true)])
    func listInstallationRepositoriesFlagsOnlyOmittedNames(total: Int, truncated: Bool) async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            let query = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems
            let page = Int(query?.first(where: { $0.name == "page" })?.value ?? "0") ?? 0
            let perPage = Int(query?.first(where: { $0.name == "per_page" })?.value ?? "0") ?? 0
            let first = (page - 1) * perPage
            let names = (first..<max(first, min(total, first + perPage)))
                .map { "{\"name\":\"r-\($0)\"}" }
                .joined(separator: ",")
            return .json(200, "{\"total_count\":\(total),\"repositories\":[\(names)]}")
        }
        let listed = try await stub.client.listInstallationRepositories(token: "ghs_edge")
        #expect(listed.names.count == min(total, 1000))
        #expect(listed.truncated == truncated)
        #expect(StubURLProtocol.seenPaths().count == 10)
    }

    @Test func listAccessibleRepositoriesUsesCachedTokenWhenPresent() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_700_000_000))
        let stub = makeHarness(clock: clock)
        let accessCounter = Counter()
        StubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/users/globex/installation"):
                return .json(200, #"{"id":7}"#)
            case ("POST", "/app/installations/7/access_tokens"):
                _ = accessCounter.increment()
                return .json(
                    201,
                    Self.tokenJSON(
                        token: "ghs_cached",
                        expiresAt: Self.iso(clock.instant.addingTimeInterval(3600)),
                        permissions: ["metadata": "read"],
                        repositories: []
                    )
                )
            case ("GET", "/installation/repositories"):
                #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer ghs_cached")
                return .json(200, #"{"total_count":1,"repositories":[{"name":"only"}]}"#)
            default:
                Issue.record("unexpected \(request.httpMethod ?? "") \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        _ = try await stub.provider.installationToken(
            owner: "globex",
            repositories: nil,
            permissions: ["metadata": "read"]
        )
        #expect(accessCounter.value == 1)
        let listed = try await stub.provider.listAccessibleRepositories(
            owner: "globex",
            repositories: nil,
            permissions: ["metadata": "read"],
            preferredApp: nil,
            preferredAppLabel: nil,
            limit: 100
        )
        #expect(listed.names == ["only"])
        #expect(listed.cached == true)
        #expect(accessCounter.value == 1)
        #expect(listed.tokenFingerprint == TokenFingerprint.of("ghs_cached"))
    }

    // MARK: - End grant revoke

    /// Drain returns a live token below the reuse threshold and the later replacement;
    /// `endGrant` DELETE's both before returning.
    @Test func endGrantRevokesLowLifetimeAndReplacedTokens() async throws {
        let start = Date(timeIntervalSince1970: 3_000_000)
        let clock = TestClock(start)
        let stub = makeHarness(clock: clock)
        let mintCount = Counter()
        let revoked = RevokedBearerBag()
        StubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/users/globex/installation"):
                return .json(200, #"{"id":5}"#)
            case ("POST", "/app/installations/5/access_tokens"):
                let n = mintCount.increment()
                return .json(201, Self.tokenJSON(
                    token: "ghs_end-\(n)",
                    expiresAt: Self.iso(clock.instant.addingTimeInterval(3600)),
                    permissions: ["contents": "read"],
                    repositories: ["r"]
                ))
            case ("DELETE", "/installation/token"):
                let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
                #expect(auth.hasPrefix("Bearer "))
                revoked.append(String(auth.dropFirst("Bearer ".count)))
                return .json(204, "")
            default:
                Issue.record("unexpected \(request.httpMethod ?? "") \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let first = try await stub.provider.installationToken(
            owner: "globex",
            repositories: ["r"],
            permissions: ["contents": "read"]
        )
        #expect(first.token == "ghs_end-1")
        // The first token is still live but below the default reuse lifetime, so refresh it.
        clock.instant = first.expiresAt.addingTimeInterval(-(10 * 60))
        #expect(await stub.cache.token(for: GitHubTokenCache.TokenKey(
            installationID: 5,
            repositories: ["r"],
            permissions: ["contents": "read"]
        )) == nil)
        let second = try await stub.provider.installationToken(
            owner: "globex",
            repositories: ["r"],
            permissions: ["contents": "read"]
        )
        #expect(second.token == "ghs_end-2")
        #expect(mintCount.value == 2)

        await stub.provider.endGrant()
        #expect(Set(revoked.values) == Set(["ghs_end-1", "ghs_end-2"]))
        #expect(StubURLProtocol.seenPaths().filter { $0 == "/installation/token" }.count == 2)
        await #expect(throws: GitHubProviderError.grantEnded) {
            _ = try await stub.provider.installationToken(
                owner: "globex",
                repositories: ["r"],
                permissions: ["contents": "read"]
            )
        }
        #expect(GitHubProviderError.grantEnded.code == .denied)
        #expect(GitHubProviderError.grantEnded.message == "GitHub grant has ended")
    }

    @Test func endGrantSkipsAlreadyExpiredTokens() async throws {
        let start = Date(timeIntervalSince1970: 3_100_000)
        let clock = TestClock(start)
        let stub = makeHarness(clock: clock)
        let liveExpiry = start.addingTimeInterval(3600)
        let deadExpiry = start.addingTimeInterval(600)
        let revoked = RevokedBearerBag()
        StubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/users/globex/installation"):
                return .json(200, #"{"id":9}"#)
            case ("POST", "/app/installations/9/access_tokens"):
                let body = Self.jsonObject(from: request) ?? [:]
                let repos = body["repositories"] as? [String] ?? []
                if repos == ["dead"] {
                    return .json(201, Self.tokenJSON(
                        token: "ghs_dead",
                        expiresAt: Self.iso(deadExpiry),
                        permissions: [:],
                        repositories: ["dead"]
                    ))
                }
                return .json(201, Self.tokenJSON(
                    token: "ghs_live",
                    expiresAt: Self.iso(liveExpiry),
                    permissions: [:],
                    repositories: ["live"]
                ))
            case ("DELETE", "/installation/token"):
                let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
                revoked.append(String(auth.dropFirst("Bearer ".count)))
                return .json(204, "")
            default:
                Issue.record("unexpected \(request.httpMethod ?? "") \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        _ = try await stub.provider.installationToken(owner: "globex", repositories: ["dead"])
        _ = try await stub.provider.installationToken(owner: "globex", repositories: ["live"])
        clock.instant = deadExpiry.addingTimeInterval(1)
        await stub.provider.endGrant()
        #expect(revoked.values == ["ghs_live"])
        #expect(!revoked.values.contains("ghs_dead"))
    }

    @Test func failingRevokeDoesNotThrowFromEndGrant() async throws {
        let stub = makeHarness()
        StubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/users/globex/installation"):
                return .json(200, #"{"id":3}"#)
            case ("POST", "/app/installations/3/access_tokens"):
                return .json(201, Self.tokenJSON(
                    token: "ghs_fail_revoke",
                    expiresAt: "2099-01-01T00:00:00Z",
                    permissions: [:],
                    repositories: []
                ))
            case ("DELETE", "/installation/token"):
                return .json(500, #"{"message":"upstream down"}"#)
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        _ = try await stub.provider.installationToken(owner: "globex")
        await stub.provider.endGrant()
        await #expect(throws: GitHubProviderError.grantEnded) {
            _ = try await stub.provider.installationToken(owner: "globex")
        }
    }

    /// Store sees `ended` (drain from inside the mint stub); the minted string is revoked and
    /// never returned.
    @Test func mintAfterEndedRevokesAndThrows() async throws {
        let stub = makeHarness()
        let revoked = RevokedBearerBag()
        let cache = stub.cache
        StubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/users/globex/installation"):
                return .json(200, #"{"id":4}"#)
            case ("POST", "/app/installations/4/access_tokens"):
                let group = DispatchGroup()
                group.enter()
                Task {
                    _ = await cache.drainEndedGrant()
                    group.leave()
                }
                group.wait()
                return .json(201, Self.tokenJSON(
                    token: "ghs_race",
                    expiresAt: "2099-01-01T00:00:00Z",
                    permissions: [:],
                    repositories: []
                ))
            case ("DELETE", "/installation/token"):
                let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
                revoked.append(String(auth.dropFirst("Bearer ".count)))
                return .json(204, "")
            default:
                Issue.record("unexpected \(request.httpMethod ?? "") \(request.url?.path ?? "")")
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        await #expect(throws: GitHubProviderError.grantEnded) {
            _ = try await stub.provider.installationToken(owner: "globex")
        }
        #expect(revoked.values == ["ghs_race"])
        #expect(
            StubURLProtocol.seenPaths() == [
                "/users/globex/installation",
                "/app/installations/4/access_tokens",
                "/installation/token",
            ]
        )
    }

    // MARK: - Harness

    private struct Harness {
        let provider: GitHubProvider
        let client: GitHubAPIClient
        let cache: GitHubTokenCache
    }

    private func makeHarness(
        clock: TestClock = TestClock(Date(timeIntervalSince1970: 1_700_000_000)),
        jwtSource: any AppJWTSource = FixedJWTSource(jwt: "test-jwt")
    ) -> Harness {
        StubURLProtocol.reset()
        let session = GitHubAPIClient.makeSession(protocolClasses: [StubURLProtocol.self])
        let client = GitHubAPIClient(session: session)
        let cache = GitHubTokenCache(clock: clock)
        let provider = GitHubProvider(
            jwtSource: jwtSource,
            client: client,
            cache: cache
        )
        return Harness(provider: provider, client: client, cache: cache)
    }

    private static func expectGitHubHeaders(_ request: URLRequest, jwt: String) {
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer \(jwt)")
        #expect(request.value(forHTTPHeaderField: "Accept") == GitHubAPIClient.accept)
        #expect(request.value(forHTTPHeaderField: "X-GitHub-Api-Version") == GitHubAPIClient.apiVersion)
        #expect(request.value(forHTTPHeaderField: "User-Agent") == GitHubAPIClient.userAgent)
    }

    fileprivate static func jsonObject(from request: URLRequest?) -> [String: Any]? {
        guard let request, let data = requestBody(request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func stringMap(_ value: Any?) -> [String: String]? {
        guard let raw = value as? [String: Any] else { return nil }
        var result: [String: String] = [:]
        for (key, item) in raw {
            guard let string = item as? String else { return nil }
            result[key] = string
        }
        return result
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
            if read <= 0 { break }
            data.append(buffer, count: read)
        }
        return data
    }

    private static func tokenJSON(
        token: String,
        expiresAt: String,
        permissions: [String: String],
        repositories: [String]
    ) -> String {
        let repos = repositories.map { #"{"name":"\#($0)"}"# }.joined(separator: ",")
        let permPairs = permissions.keys.sorted().map { key in
            let value = permissions[key]!
            return #""\#(key)":"\#(value)""#
        }.joined(separator: ",")
        return #"{"token":"\#(token)","expires_at":"\#(expiresAt)","permissions":{\#(permPairs)},"repositories":[\#(repos)]}"#
    }

    private static func iso(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}

// MARK: - Test doubles

private struct FixedJWTSource: AppJWTSource {
    static let app = UUID()
    let jwt: String
    func appsInOrder() async -> [GitHubAppRecord.ID] { [Self.app] }
    func appJWT(for app: GitHubAppRecord.ID) async throws -> String { jwt }
}

/// Several Apps in list order; App `i` signs as `jwt-<i>`. Records which Apps were asked.
private final class MultiAppJWTSource: AppJWTSource, @unchecked Sendable {
    let apps: [GitHubAppRecord.ID]
    private let lock = NSLock()
    private var asked: [GitHubAppRecord.ID] = []

    init(count: Int) {
        apps = (0..<count).map { _ in UUID() }
    }

    var askedApps: [GitHubAppRecord.ID] { lock.withLock { asked } }

    func appsInOrder() async -> [GitHubAppRecord.ID] { apps }

    func appJWT(for app: GitHubAppRecord.ID) async throws -> String {
        lock.withLock { asked.append(app) }
        guard let index = apps.firstIndex(of: app) else { throw VaultError.notConfigured }
        return "jwt-\(index)"
    }
}

private final class TestClock: GitHubClock, @unchecked Sendable {
    var instant: Date
    init(_ instant: Date) { self.instant = instant }
    func now() -> Date { instant }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    var value: Int { lock.withLock { n } }
    func increment() -> Int {
        lock.withLock {
            n += 1
            return n
        }
    }
}

/// Collects Bearer tokens seen on `DELETE /installation/token` without printing them in failures
/// beyond what the suite already asserts by exact fake string.
private final class RevokedBearerBag: @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: [String] = []
    var values: [String] { lock.withLock { tokens } }
    func append(_ token: String) {
        lock.withLock { tokens.append(token) }
    }
}

/// Answers every request from a process-wide handler. Suite is `.serialized`.
private final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    enum Reply: Sendable {
        case json(Int, String)

        var status: Int {
            switch self {
            case .json(let status, _): status
            }
        }

        var data: Data {
            switch self {
            case .json(_, let body): Data(body.utf8)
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

    static func lastRequest() -> URLRequest? {
        state.withLock { $0.seen.last }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let reply: Reply = Self.state.withLock {
            $0.seen.append(request)
            return $0.handler(request)
        }
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: reply.status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: reply.data)
        client?.urlProtocolDidFinishLoading(self)
    }
}
