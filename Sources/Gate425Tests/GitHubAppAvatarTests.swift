import Foundation
import Synchronization
import Testing
@testable import Gate425

/// Optional GitHub App icon: public `avatars.githubusercontent.com/in/<App ID>`, and a file
/// beside the history store. A miss is not an error the import has to surface.
@Suite(.serialized)
struct GitHubAppAvatarTests {
    /// 1×1 PNG.
    private static let png = Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")!

    @Test func urlAcceptsDigitsOnly() {
        #expect(
            GitHubAppAvatar.url(appID: " 29110 ")?.absoluteString
                == "https://avatars.githubusercontent.com/in/29110?s=128"
        )
        #expect(GitHubAppAvatar.url(appID: "") == nil)
        #expect(GitHubAppAvatar.url(appID: "12a") == nil)
        #expect(GitHubAppAvatar.url(appID: String(repeating: "1", count: 21)) == nil)
    }

    @Test func fetchReturnsPNGAndRequestsTheAppIDPath() async {
        AvatarStubURLProtocol.setHandler { request in
            #expect(request.url?.path == "/in/29110")
            #expect(request.url?.host == GitHubAppAvatar.host)
            #expect(request.value(forHTTPHeaderField: "User-Agent") == GitHubAPIClient.userAgent)
            return .bytes(200, Self.png, "image/png")
        }
        let outcome = await GitHubAppAvatar.fetch(appID: "29110", session: makeSession())
        #expect(outcome == .image(Self.png))
    }

    @Test func fetchTreatsAMissAsMissing() async {
        AvatarStubURLProtocol.setHandler { _ in .bytes(404, Data("no".utf8), "text/plain") }
        #expect(await GitHubAppAvatar.fetch(appID: "7", session: makeSession()) == .missing)

        AvatarStubURLProtocol.setHandler { _ in .bytes(200, Data("<html></html>".utf8), "text/html") }
        #expect(await GitHubAppAvatar.fetch(appID: "7", session: makeSession()) == .missing)

        AvatarStubURLProtocol.setHandler { _ in .bytes(200, Data("not-an-image".utf8), "image/png") }
        #expect(await GitHubAppAvatar.fetch(appID: "7", session: makeSession()) == .missing)

        AvatarStubURLProtocol.setHandler { _ in .bytes(200, Self.png, "image/png") }
        #expect(await GitHubAppAvatar.fetch(appID: "7", session: makeSession(), maxBytes: 8) == .missing)
    }

    @Test func invalidAppIDDoesNotUseTheSession() async {
        AvatarStubURLProtocol.setHandler { _ in
            Issue.record("avatar fetch used the network for a bad App ID")
            return .bytes(500, Data(), "text/plain")
        }
        #expect(await GitHubAppAvatar.fetch(appID: "nope", session: makeSession()) == .missing)
    }

    @Test func storeRoundTrip() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-avatar-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = GitHubAppAvatarStore(directory: directory)
        let id = UUID()
        #expect(store.load(id) == nil)
        try store.save(Self.png, for: id)
        #expect(store.load(id) == Self.png)
        store.remove(id)
        #expect(store.load(id) == nil)
    }

    private func makeSession() -> URLSession {
        GitHubAPIClient.makeSession(protocolClasses: [AvatarStubURLProtocol.self])
    }
}

private final class AvatarStubURLProtocol: URLProtocol, @unchecked Sendable {
    struct Reply: Sendable {
        var status: Int
        var data: Data
        var contentType: String

        static func bytes(_ status: Int, _ data: Data, _ contentType: String) -> Reply {
            Reply(status: status, data: data, contentType: contentType)
        }
    }

    private struct State: Sendable {
        var handler: @Sendable (URLRequest) -> Reply
    }

    private static let state = Mutex(State(handler: { _ in .bytes(500, Data(), "text/plain") }))

    static func setHandler(_ next: @escaping @Sendable (URLRequest) -> Reply) {
        state.withLock { $0.handler = next }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let reply = Self.state.withLock { $0.handler(request) }
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: reply.status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": reply.contentType]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: reply.data)
        client?.urlProtocolDidFinishLoading(self)
    }
}
