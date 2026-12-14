import Foundation
import LocalAuthentication
import Synchronization
import Testing
@testable import Gate425

/// JWT → GET /app → installations → mint metadata:read → revoke; phone-sealed
/// short-circuit; keys dropped when no live grant. Network is a `URLProtocol` stub.
@Suite(.serialized)
@MainActor
struct GitHubAppCheckTests {
    nonisolated static let now = Date(timeIntervalSince1970: 1_800_000_000)

    // MARK: - Success and GitHub failures

    @Test func checkSucceedsAndRevokesTheTestToken() async throws {
        let rig = VaultRig(biometry: true, clock: { Self.now })
        let app = try await rig.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: "42", alias: "work", authorization: Self.touchID()
        )
        let client = Self.makeClient()
        CheckStubURLProtocol.setHandler { request in
            Self.expectGitHubHeaders(request)
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/app"):
                return .json(200, #"{"id":42,"name":"Work App","slug":"work-app"}"#)
            case ("GET", "/app/installations"):
                return .json(200, #"[{"id":99,"account":{"login":"acme"}},{"id":100,"account":{"login":"globex"}}]"#)
            case ("POST", "/app/installations/99/access_tokens"):
                let body = Self.jsonObject(from: request)
                #expect(Self.stringMap(body?["permissions"]) == ["metadata": "read"])
                #expect(body?["repositories"] == nil)
                return .json(201, #"{"token":"ghs_test_never_returned","expires_at":"2024-01-01T00:00:00Z","permissions":{"metadata":"read"},"repositories":[]}"#)
            case ("DELETE", "/installation/token"):
                #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer ghs_test_never_returned")
                return .json(204, "")
            default:
                return .json(500, #"{"message":"unexpected \(request.httpMethod ?? "") \(request.url?.path ?? "")"}"#)
            }
        }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id,
            vault: rig.vault,
            client: client,
            confirm: { Self.touchID() },
            hasLiveGrant: { false }
        ))

        #expect(report.succeeded)
        #expect(report.appName == "Work App")
        #expect(report.owners == ["acme", "globex"])
        #expect(report.summaryLine == "Work App works · installed on acme, globex · test token revoked")
        #expect(report.steps.map(\.step) == [.unlock, .jwt, .getApp, .installations, .mint, .revoke])
        #expect(report.steps.allSatisfy { $0.ok })
        #expect(CheckStubURLProtocol.seenPaths() == [
            "/app", "/app/installations", "/app/installations/99/access_tokens", "/installation/token",
        ])
        let loaded = await rig.vault.isKeyLoaded
        #expect(loaded == false, "no live grant → drop")
        #expect(!report.summaryLine.contains("ghs_"))
    }

    @Test func checkDiscardsTheReportWhenTheSigningKeyRotatesDuringGitHubResponse() async throws {
        let (rig, original, client) = try await Self.loadedApp(appID: "42")
        let (requests, received) = AsyncStream<Void>.makeStream()
        let sendResponse = DispatchSemaphore(value: 0)
        let successHandler = Self.successHandler
        CheckStubURLProtocol.setHandler { request in
            if request.url?.path == "/app" {
                received.yield(())
                received.finish()
                if sendResponse.wait(timeout: .now() + 10) == .timedOut {
                    Issue.record("Timed out waiting for the replacement key")
                    return .json(500, #"{"message":"test setup timed out"}"#)
                }
            }
            return successHandler(request)
        }

        let check = Task {
            await GitHubAppCheck.run(
                id: original.id, vault: rig.vault, client: client,
                confirm: { Self.touchID() }, hasLiveGrant: { false }
            )
        }
        for await _ in requests { break }
        let replacement: GitHubAppRecord
        do {
            defer { sendResponse.signal() }
            replacement = try await rig.vault.importKey(
                pem: GitHubAppsTests.pem(GitHubAppsTests.secondKey),
                appID: original.appID,
                alias: original.alias,
                replacing: original.id,
                authorization: Self.touchID()
            )
        }

        let report = await check.value
        #expect(replacement.keyFingerprintSHA256 != original.keyFingerprintSHA256)
        #expect(CheckStubURLProtocol.seenPaths().last == "/installation/token")
        #expect(report?.succeeded != true)
        #expect(report?.appName == nil)
        #expect(report?.owners == nil)
        #expect(report == nil)
    }

    @Test func legacyAppCanBeCheckedOnItsFirstUnlock() async throws {
        let rig = VaultRig(biometry: true, prepare: { defaults, store, _ in
            defaults.set("42", forKey: VaultConfigStore.legacyAppIDKey)
            store.seed(KeyFixture.rsa2048, account: GitHubAppRecord.legacyBiometricAccount)
        })
        let app = try #require(await rig.vault.apps().first)
        #expect(app.keyFingerprintSHA256 == nil)
        let client = Self.makeClient()
        CheckStubURLProtocol.setHandler(Self.successHandler)

        let report = try #require(await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        ))

        #expect(report.succeeded)
        let currentApps = await rig.vault.apps()
        let liveFingerprint = try #require(currentApps.first?.keyFingerprintSHA256)
        #expect(report.signingKey?.fingerprint == liveFingerprint)
        let checkStore = GitHubAppCheckStore()
        #expect(checkStore.record(report, matching: currentApps) == report)
        #expect(checkStore.entry(for: app.id)?.report == report)
    }

    @Test func checkFailsWhenGitHubAppIDDoesNotMatchTheRecord() async throws {
        let (rig, app, client) = try await Self.loadedApp(appID: "42")
        CheckStubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/app":
                return .json(200, #"{"id":999,"name":"Other","slug":"other"}"#)
            default:
                return .json(500, #"{"message":"should stop after /app"}"#)
            }
        }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        ))

        #expect(!report.succeeded)
        #expect(report.steps.last?.step == .getApp)
        #expect(report.steps.last?.ok == false)
        #expect(report.steps.last?.message == "this key belongs to App 999")
        #expect(CheckStubURLProtocol.seenPaths() == ["/app"])
    }

    @Test func checkFailsWhenNotInstalledAnywhere() async throws {
        let (rig, app, client) = try await Self.loadedApp(appID: "42")
        CheckStubURLProtocol.setHandler { request in
            switch request.url?.path {
            case "/app":
                return .json(200, #"{"id":42,"name":"Work App","slug":"work"}"#)
            case "/app/installations":
                return .json(200, "[]")
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        ))

        #expect(!report.succeeded)
        #expect(report.steps.last?.step == .installations)
        #expect(report.steps.last?.message == "not installed anywhere")
        #expect(report.appName == "Work App")
    }

    @Test func checkFailsWhenMintFails() async throws {
        let (rig, app, client) = try await Self.loadedApp(appID: "42")
        CheckStubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/app"):
                return .json(200, #"{"id":42,"name":"Work App","slug":"work"}"#)
            case ("GET", "/app/installations"):
                return .json(200, #"[{"id":7,"account":{"login":"acme"}}]"#)
            case ("POST", "/app/installations/7/access_tokens"):
                return .json(403, #"{"message":"Resource not accessible by integration"}"#)
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        ))

        #expect(!report.succeeded)
        #expect(report.steps.last?.step == .mint)
        #expect(report.steps.last?.status == 403)
        #expect(report.steps.last?.message == "Resource not accessible by integration")
        #expect(!CheckStubURLProtocol.seenPaths().contains("/installation/token"))
    }

    @Test func checkReportsRevokeFailureAndNeverReturnsTheToken() async throws {
        let (rig, app, client) = try await Self.loadedApp(appID: "42")
        CheckStubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/app"):
                return .json(200, #"{"id":42,"name":"Work App","slug":"work"}"#)
            case ("GET", "/app/installations"):
                return .json(200, #"[{"id":7,"account":{"login":"acme"}}]"#)
            case ("POST", "/app/installations/7/access_tokens"):
                return .json(201, #"{"token":"ghs_should_not_leak","expires_at":"2024-01-01T00:00:00Z","permissions":{},"repositories":[]}"#)
            case ("DELETE", "/installation/token"):
                return .json(500, #"{"message":"Server Error"}"#)
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        ))

        #expect(!report.succeeded)
        #expect(report.steps.last?.step == .revoke)
        #expect(report.steps.last?.status == 500)
        #expect(report.steps.filter(\.ok).map(\.step) == [.unlock, .jwt, .getApp, .installations, .mint])
        #expect(report.appName == "Work App")
        #expect(report.owners == ["acme"])
        #expect(!String(describing: report).contains("ghs_should_not_leak"))
        #expect(!report.summaryLine.contains("ghs_"))
    }

    // MARK: - Unlock policy

    @Test func phoneSealedAppShortCircuitsWithoutTouchIDOrGitHub() async throws {
        let rig = VaultRig(biometry: false)
        let app = try await rig.importer(phone: FakePhone()).importKey(
            pem: KeyFixture.pemSecret(), appID: "42", alias: "phone"
        )
        let confirmCalls = PhoneTestCounter()
        let client = Self.makeClient()
        CheckStubURLProtocol.setHandler { _ in .json(500, #"{"message":"no network"}"#) }

        let report = try #require(await GitHubAppCheck.run(
            id: app.id,
            vault: rig.vault,
            client: client,
            confirm: {
                confirmCalls.increment()
                return Self.touchID()
            },
            hasLiveGrant: { false }
        ))

        #expect(!report.succeeded)
        #expect(report.steps == [.failed(.unlock, message: GitHubAppCheck.phoneSealedMessage)])
        #expect(confirmCalls.value == 0)
        #expect(CheckStubURLProtocol.seenPaths().isEmpty)
    }

    @Test func keysAreDroppedWhenNoLiveGrantAndKeptWhenOneLives() async throws {
        let (rig, app, client) = try await Self.loadedApp(appID: "42")
        CheckStubURLProtocol.setHandler(Self.successHandler)

        _ = await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { false }
        )
        #expect(await rig.vault.isKeyLoaded == false)

        CheckStubURLProtocol.reset()
        CheckStubURLProtocol.setHandler(Self.successHandler)
        _ = await GitHubAppCheck.run(
            id: app.id, vault: rig.vault, client: client,
            confirm: { Self.touchID() }, hasLiveGrant: { true }
        )
        #expect(await rig.vault.isKeyLoaded == true, "a live grant keeps the keys")
    }

    // MARK: - Client calls

    @Test func clientGetAppListInstallationsAndRevoke() async throws {
        let client = Self.makeClient()
        CheckStubURLProtocol.setHandler { request in
            switch (request.httpMethod, request.url?.path) {
            case ("GET", "/app"):
                return .json(200, #"{"id":1,"name":"N","slug":"s"}"#)
            case ("GET", "/app/installations"):
                return .json(200, #"[{"id":2,"account":{"login":"o"}}]"#)
            case ("DELETE", "/installation/token"):
                #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
                return .json(204, "")
            default:
                return .json(500, #"{"message":"unexpected"}"#)
            }
        }
        let info = try await client.getApp(jwt: "jwt")
        #expect(info == GitHubAppInfo(id: 1, name: "N", slug: "s"))
        let installs = try await client.listInstallations(jwt: "jwt")
        #expect(installs == [GitHubAppInstallation(id: 2, accountLogin: "o")])
        try await client.revokeInstallationToken("tok")
    }

    // MARK: - Harness

    private static let successHandler: @Sendable (URLRequest) -> CheckStubURLProtocol.Reply = { request in
        switch (request.httpMethod, request.url?.path) {
        case ("GET", "/app"):
            return .json(200, #"{"id":42,"name":"Work App","slug":"work"}"#)
        case ("GET", "/app/installations"):
            return .json(200, #"[{"id":7,"account":{"login":"acme"}}]"#)
        case ("POST", "/app/installations/7/access_tokens"):
            return .json(201, #"{"token":"ghs_x","expires_at":"2024-01-01T00:00:00Z","permissions":{},"repositories":[]}"#)
        case ("DELETE", "/installation/token"):
            return .json(204, "")
        default:
            return .json(500, #"{"message":"unexpected"}"#)
        }
    }

    private static func loadedApp(appID: String) async throws -> (VaultRig, GitHubAppRecord, GitHubAPIClient) {
        let rig = VaultRig(biometry: true, clock: { now })
        let app = try await rig.vault.importKey(
            pem: KeyFixture.pemSecret(), appID: appID, alias: nil, authorization: touchID()
        )
        return (rig, app, makeClient())
    }

    private static func makeClient() -> GitHubAPIClient {
        CheckStubURLProtocol.reset()
        let session = GitHubAPIClient.makeSession(protocolClasses: [CheckStubURLProtocol.self])
        return GitHubAPIClient(session: session)
    }

    nonisolated private static func touchID() -> VaultAuthorization {
        VaultAuthorization(context: LAContext())
    }

    nonisolated private static func expectGitHubHeaders(_ request: URLRequest) {
        #expect(request.value(forHTTPHeaderField: "Accept") == GitHubAPIClient.accept)
        #expect(request.value(forHTTPHeaderField: "X-GitHub-Api-Version") == GitHubAPIClient.apiVersion)
        #expect(request.value(forHTTPHeaderField: "User-Agent") == GitHubAPIClient.userAgent)
        #expect(request.value(forHTTPHeaderField: "Authorization")?.hasPrefix("Bearer ") == true)
    }

    nonisolated private static func jsonObject(from request: URLRequest?) -> [String: Any]? {
        guard let request, let data = requestBody(request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    nonisolated private static func stringMap(_ value: Any?) -> [String: String]? {
        guard let raw = value as? [String: Any] else { return nil }
        var result: [String: String] = [:]
        for (key, item) in raw {
            guard let string = item as? String else { return nil }
            result[key] = string
        }
        return result
    }

    nonisolated private static func requestBody(_ request: URLRequest) -> Data? {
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
}

/// Answers every request from a process-wide handler. Suite is `.serialized`.
private final class CheckStubURLProtocol: URLProtocol, @unchecked Sendable {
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
