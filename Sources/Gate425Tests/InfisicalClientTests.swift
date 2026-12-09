import Foundation
import Synchronization
import Testing
@testable import Gate425

@Suite(.serialized)
struct InfisicalClientTests {
    // MARK: - Login / revoke shape

    @Test func loginRequestShapeAndDecode() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "POST")
            #expect(request.url?.absoluteString == "https://app.infisical.com/api/v1/auth/universal-auth/login")
            #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
            let body = Self.jsonObject(from: request) ?? [:]
            #expect(body["clientId"] as? String == "cid")
            #expect(body["clientSecret"] as? String == "csecret")
            #expect(body["organizationSlug"] as? String == "acme")
            return .json(200, #"{"accessToken":"tok-1","expiresIn":3600,"tokenType":"Bearer"}"#)
        }
        let credential = try Self.credential(slug: "acme")
        let token = try await harness.client.login(credential)
        #expect(token.token == "tok-1")
        #expect(token.issuedAt == harness.clock.instant)
        #expect(token.expiresAt == harness.clock.instant.addingTimeInterval(3600))
        #expect(InfisicalStubURLProtocol.seenPaths() == ["/api/v1/auth/universal-auth/login"])
    }

    @Test func loginOmitsNilOrganizationSlug() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            let body = Self.jsonObject(from: request) ?? [:]
            #expect(body["organizationSlug"] == nil)
            return .json(200, #"{"accessToken":"tok","expiresIn":60}"#)
        }
        _ = try await harness.client.login(try Self.credential(slug: nil))
    }

    @Test func non2xxCarriesInfisicalMessage() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { _ in
            .json(401, #"{"message":"Invalid client secret"}"#)
        }
        await #expect(throws: InfisicalProviderError.upstream(status: 401, message: "Invalid client secret")) {
            _ = try await harness.client.login(try Self.credential(slug: nil))
        }
        #expect(InfisicalProviderError.upstream(status: 401, message: "Invalid client secret").code == .upstreamError)
    }

    @Test func redirectIsRefusedAndStubSeesOneRequest() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            if request.url?.host == "evil.example" {
                return .json(200, #"{"accessToken":"stolen","expiresIn":60}"#)
            }
            return .redirect(307, location: "https://evil.example/steal")
        }
        await #expect(throws: InfisicalProviderError.redirectRefused(status: 307)) {
            _ = try await harness.client.login(try Self.credential(slug: nil))
        }
        let urls = InfisicalStubURLProtocol.allRequests().compactMap(\.url?.absoluteString)
        #expect(urls == ["https://app.infisical.com/api/v1/auth/universal-auth/login"])
        #expect(InfisicalProviderError.redirectRefused(status: 307).code == .upstreamError)
    }

    @Test func revokeRequestShape() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "POST")
            #expect(request.url?.absoluteString == "https://app.infisical.com/api/v1/auth/token/revoke")
            let body = Self.jsonObject(from: request) ?? [:]
            #expect(body["accessToken"] as? String == "tok-live")
            return .json(200, #"{"message":"ok"}"#)
        }
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let token = InfisicalAccessToken(
            token: "tok-live",
            expiresAt: harness.clock.instant.addingTimeInterval(3600),
            issuedAt: harness.clock.instant
        )
        try await harness.client.revoke(token, host: host)
        #expect(InfisicalStubURLProtocol.seenPaths() == ["/api/v1/auth/token/revoke"])
    }

    // MARK: - Secret GET

    @Test func fetchSecretReturnsSecretValueOn200() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            #expect(request.httpMethod == "GET")
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer tok-live")
            #expect(request.url?.path == "/api/v4/secrets/DATABASE_URL")
            let items = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
            let query = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
            #expect(query["projectId"] == "proj-1")
            #expect(query["environment"] == "prod")
            #expect(query["secretPath"] == "/")
            return .json(200, #"{"secret":{"secretValue":"s3cret-value","secretKey":"DATABASE_URL"}}"#)
        }
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let result = await harness.client.fetchSecret(
            secretName: "DATABASE_URL",
            projectID: "proj-1",
            environment: "prod",
            secretPath: "/",
            host: host,
            accessToken: "tok-live"
        )
        #expect(result == .value("s3cret-value"))
        #expect(InfisicalStubURLProtocol.seenPaths() == ["/api/v4/secrets/DATABASE_URL"])
    }

    @Test func fetchSecretNon2xxIsMissWithInfisicalMessage() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { _ in
            .json(404, #"{"message":"Secret not found"}"#)
        }
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let result = await harness.client.fetchSecret(
            secretName: "MISSING",
            projectID: "proj-1",
            environment: "prod",
            secretPath: "/",
            host: host,
            accessToken: "tok"
        )
        #expect(result == .miss(message: "Secret not found"))
    }

    @Test func fetchSecretEmptyValueIsMiss() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { _ in
            .json(200, #"{"secret":{"secretValue":"   "}}"#)
        }
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let result = await harness.client.fetchSecret(
            secretName: "EMPTY",
            projectID: "proj-1",
            environment: "prod",
            secretPath: "/",
            host: host,
            accessToken: "tok"
        )
        #expect(result == .miss(message: "empty"))
    }

    @Test func fetchSecretRedirectIsMissAndStubSeesOneRequest() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            if request.url?.host == "evil.example" {
                return .json(200, #"{"secret":{"secretValue":"stolen"}}"#)
            }
            return .redirect(307, location: "https://evil.example/steal")
        }
        let host = try InfisicalHost.parse("https://app.infisical.com")
        let result = await harness.client.fetchSecret(
            secretName: "X",
            projectID: "proj-1",
            environment: "prod",
            secretPath: "/",
            host: host,
            accessToken: "tok"
        )
        #expect(result == .miss(message: "307"))
        let urls = InfisicalStubURLProtocol.allRequests().compactMap(\.url)
        #expect(urls.count == 1)
        #expect(urls[0].host == "app.infisical.com")
        #expect(urls[0].path == "/api/v4/secrets/X")
    }

    // MARK: - Minter

    @Test func minterReusesWithinWindowThenRelogins() async throws {
        let start = Date(timeIntervalSince1970: 3_000_000)
        let clock = InfisicalTestClock(start)
        let harness = makeHarness(clock: clock)
        let logins = InfisicalCounter()
        InfisicalStubURLProtocol.setHandler { request in
            #expect(request.url?.path == "/api/v1/auth/universal-auth/login")
            let n = logins.increment()
            return .json(200, #"{"accessToken":"tok-\#(n)","expiresIn":3600}"#)
        }
        let minter = InfisicalTokenMinter(
            credential: try Self.credential(slug: nil),
            client: harness.client,
            clock: clock
        )
        let first = try await minter.token()
        #expect(first.token == "tok-1")
        clock.instant = start.addingTimeInterval(100)
        let second = try await minter.token()
        #expect(second.token == "tok-1")
        #expect(logins.value == 1)

        // lifetime 3600 → skew min(900, 900) = 900; past that window → re-login
        clock.instant = start.addingTimeInterval(3600 - 900 + 1)
        let third = try await minter.token()
        #expect(third.token == "tok-2")
        #expect(logins.value == 2)
    }

    @Test func minterSingleFlightSharesOneLogin() async throws {
        let harness = makeHarness()
        let logins = InfisicalCounter()
        let release = InfisicalGate()
        InfisicalStubURLProtocol.setHandler { request in
            #expect(request.url?.path == "/api/v1/auth/universal-auth/login")
            _ = logins.increment()
            release.wait()
            return .json(200, #"{"accessToken":"shared","expiresIn":3600}"#)
        }
        let minter = InfisicalTokenMinter(
            credential: try Self.credential(slug: nil),
            client: harness.client,
            clock: harness.clock
        )
        async let a = minter.token()
        async let b = minter.token()
        async let c = minter.token()
        // Let the three token() calls park on the in-flight login before releasing the stub.
        try await Task.sleep(for: .milliseconds(50))
        release.open()
        let tokens = try await [a, b, c]
        #expect(Set(tokens.map(\.token)) == ["shared"])
        #expect(logins.value == 1)
    }

    @Test func endGrantRevokesLiveTokensAndBlocksFurtherMint() async throws {
        let start = Date(timeIntervalSince1970: 4_000_000)
        let clock = InfisicalTestClock(start)
        let harness = makeHarness(clock: clock)
        let revokes = InfisicalCounter()
        InfisicalStubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/api/v1/auth/universal-auth/login":
                let body = Self.jsonObject(from: request) ?? [:]
                #expect(body["clientSecret"] as? String == "csecret")
                return .json(200, #"{"accessToken":"tok-live","expiresIn":3600}"#)
            case "/api/v1/auth/token/revoke":
                _ = revokes.increment()
                let body = Self.jsonObject(from: request) ?? [:]
                #expect(body["accessToken"] as? String == "tok-live")
                return .json(200, "{}")
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let credential = try Self.credential(slug: nil)
        let minter = InfisicalTokenMinter(credential: credential, client: harness.client, clock: clock)
        _ = try await minter.token()
        await minter.endGrant()
        #expect(revokes.value == 1)
        #expect(credential.clientSecret.isZeroed)
        await #expect(throws: InfisicalProviderError.grantEnded) {
            _ = try await minter.token()
        }
    }

    @Test func failingRevokeDoesNotThrowFromEndGrant() async throws {
        let harness = makeHarness()
        InfisicalStubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/api/v1/auth/universal-auth/login":
                return .json(200, #"{"accessToken":"tok-x","expiresIn":3600}"#)
            case "/api/v1/auth/token/revoke":
                return .json(500, #"{"message":"upstream down"}"#)
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let minter = InfisicalTokenMinter(
            credential: try Self.credential(slug: nil),
            client: harness.client,
            clock: harness.clock
        )
        _ = try await minter.token()
        await minter.endGrant()
        await #expect(throws: InfisicalProviderError.grantEnded) {
            _ = try await minter.token()
        }
    }

    /// Login blocks until `endGrant`; the mint must not be returned and must be revoked.
    @Test func endGrantDuringLoginRevokesMintAndThrows() async throws {
        let harness = makeHarness()
        let loginHold = InfisicalGate()
        let revokes = InfisicalCounter()
        InfisicalStubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/api/v1/auth/universal-auth/login":
                loginHold.wait()
                return .json(200, #"{"accessToken":"tok-race","expiresIn":3600}"#)
            case "/api/v1/auth/token/revoke":
                _ = revokes.increment()
                let body = Self.jsonObject(from: request) ?? [:]
                #expect(body["accessToken"] as? String == "tok-race")
                return .json(200, "{}")
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let minter = InfisicalTokenMinter(
            credential: try Self.credential(slug: nil),
            client: harness.client,
            clock: harness.clock
        )
        let mintTask = Task { try await minter.token() }
        try await Task.sleep(for: .milliseconds(50))
        await minter.endGrant()
        loginHold.open()
        await #expect(throws: InfisicalProviderError.grantEnded) {
            _ = try await mintTask.value
        }
        #expect(revokes.value == 1)
        #expect(
            InfisicalStubURLProtocol.seenPaths() == [
                "/api/v1/auth/universal-auth/login",
                "/api/v1/auth/token/revoke",
            ]
        )
    }

    // MARK: - Harness

    private struct Harness {
        let client: InfisicalAPIClient
        let clock: InfisicalTestClock
    }

    private func makeHarness(
        clock: InfisicalTestClock = InfisicalTestClock(Date(timeIntervalSince1970: 1_700_000_000))
    ) -> Harness {
        InfisicalStubURLProtocol.reset()
        let session = InfisicalAPIClient.makeSession(protocolClasses: [InfisicalStubURLProtocol.self])
        let client = InfisicalAPIClient(session: session, clock: clock)
        return Harness(client: client, clock: clock)
    }

    private static func credential(slug: String?) throws -> InfisicalCredential {
        try InfisicalCredential(
            host: InfisicalHost.parse("https://app.infisical.com"),
            clientId: "cid",
            clientSecret: InfisicalFixture.secret("csecret"),
            organizationSlug: slug
        )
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

private final class InfisicalTestClock: GitHubClock, @unchecked Sendable {
    var instant: Date
    init(_ instant: Date) { self.instant = instant }
    func now() -> Date { instant }
}

private final class InfisicalCounter: @unchecked Sendable {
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

/// Opens once; waiters block until then.
private final class InfisicalGate: @unchecked Sendable {
    private let condition = NSCondition()
    private var openFlag = false

    func wait() {
        condition.lock()
        while !openFlag {
            condition.wait()
        }
        condition.unlock()
    }

    func open() {
        condition.lock()
        openFlag = true
        condition.broadcast()
        condition.unlock()
    }
}

private final class InfisicalStubURLProtocol: URLProtocol, @unchecked Sendable {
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
            case .json:
                return ["Content-Type": "application/json"]
            case .redirect(_, let location):
                return ["Location": location]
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

    /// Set when the URL loading system abandons this load (e.g. redirect followed).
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

    override func stopLoading() {
        stopped = true
    }

    override func startLoading() {
        let reply: Reply = Self.state.withLock {
            $0.seen.append(request)
            return $0.handler(request)
        }
        switch reply {
        case .redirect(let status, let location):
            // Drive a real redirect through the session's task delegate. If the delegate refuses
            // (`completionHandler(nil)`), `stopLoading` is not called and we finish with the 3xx
            // as the final response. If the redirect is followed, `stopLoading` runs and a second
            // protocol instance loads the Location URL.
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
