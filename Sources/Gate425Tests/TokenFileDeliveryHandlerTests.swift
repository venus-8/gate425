import Foundation
import Testing
@testable import Gate425

/// Bookmark calls without the system: the "bookmark" is the path.
private final class FakeBookmarks: @unchecked Sendable {
    private let lock = NSLock()
    private var active = 0
    private var created = 0
    var isStale = false

    var openAccesses: Int { lock.withLock { active } }
    var createdCount: Int { lock.withLock { created } }

    var bookmarks: TokenFolderBookmarks {
        TokenFolderBookmarks(
            create: { [self] url in
                lock.withLock { created += 1 }
                return Data(url.path.utf8)
            },
            resolve: { [self] data in
                (URL(fileURLWithPath: String(decoding: data, as: UTF8.self), isDirectory: true), isStale)
            },
            startAccess: { [self] _ in
                lock.withLock { active += 1 }
                return true
            },
            stopAccess: { [self] _ in lock.withLock { active -= 1 } }
        )
    }
}

/// A temp directory, a defaults suite and a store over them.
private struct Sandbox {
    let base: URL
    let suite: String
    let defaults: UserDefaults
    let fake = FakeBookmarks()
    let folders: TokenFolderStore

    init() throws {
        base = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-folder-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        suite = "gate425-token-folder-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)!
        folders = TokenFolderStore(defaults: defaults, bookmarks: fake.bookmarks)
    }

    func folder(_ name: String) throws -> URL {
        let url = base.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    func remove() {
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: base)
    }
}

private final class FakeInner: AgentRequestHandling, @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [AgentRequest] = []
    let answer: @Sendable (AgentRequest) -> AgentResponse

    var requests: [AgentRequest] { lock.withLock { seen } }

    init(_ answer: @escaping @Sendable (AgentRequest) -> AgentResponse) {
        self.answer = answer
    }

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        lock.withLock { seen.append(request) }
        return answer(request)
    }
}

private let token = "ghs_FIXEDFAKETOKEN509ABCDEFGH"

private let minted: AgentJSON = .object([
    "token": .string(token),
    "expires_at": .string("2100-01-01T00:00:00Z"),
    "grant_expires_at": .string("2100-01-01T04:00:00Z"),
    "server": .string("https://k8s.example:6443"),
    "ca_data": .string("Y2E="),
    "context": .string("prod"),
])

private func success() -> FakeInner {
    FakeInner { .success(id: $0.id, result: minted) }
}

private func request(_ op: String = AgentOp.githubToken, delivery: String? = "file") -> AgentRequest {
    AgentRequest(id: "r1", op: op, reason: "r", delivery: delivery)
}

private func handler(_ inner: any AgentRequestHandling, _ folders: TokenFolderStore) -> TokenFileDeliveryHandler {
    TokenFileDeliveryHandler(inner: inner, folders: folders, now: { Date(timeIntervalSince1970: 1_000) })
}

private func mode(_ url: URL) throws -> Int {
    let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
    return try #require(attributes[.posixPermissions] as? NSNumber).intValue & 0o777
}

@Suite struct TokenFileDeliveryHandlerTests {
    @Test func noFolderIsRefusedBeforeTheBroker() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        for op in [AgentOp.githubToken, AgentOp.infisicalToken, AgentOp.kubernetesToken] {
            let inner = success()
            let response = await handler(inner, sandbox.folders).handle(request(op), from: BrokerTests.claudePeer)
            #expect(inner.requests.isEmpty)
            #expect(response.error?.code == AgentErrorCode.deliveryFailed.rawValue)
            #expect(response.error?.message.contains("Settings") == true)
            #expect(response.error?.message.contains("No token was minted") == true)
        }
    }

    @Test func anUnusableFolderIsRefusedBeforeTheBroker() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("chosen")
        try sandbox.folders.choose(chosen)
        try Data("x".utf8).write(to: chosen.appendingPathComponent("gate425-tokens"))
        let inner = success()
        let response = await handler(inner, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)
        #expect(inner.requests.isEmpty)
        #expect(response.error?.message.contains("not a directory") == true)
        #expect(response.error?.message.contains("No token was minted") == true)
        #expect(sandbox.fake.openAccesses == 0)
    }

    /// The subfolder and its `.gitignore` exist, so only a write shows the volume refuses files.
    @Test func aFolderThatNoLongerTakesFilesIsRefusedBeforeTheBroker() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("chosen")
        try sandbox.folders.choose(chosen)
        let root = chosen.appendingPathComponent("gate425-tokens")
        try MCPTokenFileDelivery(root: root).prepare()
        // The user-immutable flag: mode and owner stay right, creating a file fails.
        try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: root.path)
        defer { try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: root.path) }

        let inner = success()
        let response = await handler(inner, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)
        #expect(inner.requests.isEmpty)
        #expect(response.error?.message.contains("could not write a file") == true)
        #expect(response.error?.message.contains("No token was minted") == true)
    }

    @Test func aDeletedFolderIsRefusedAndNotRecreated() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("chosen")
        try sandbox.folders.choose(chosen)
        try FileManager.default.removeItem(at: chosen)
        let inner = success()
        let response = await handler(inner, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)
        #expect(inner.requests.isEmpty)
        #expect(response.error?.code == AgentErrorCode.deliveryFailed.rawValue)
        #expect(!FileManager.default.fileExists(atPath: chosen.path))
    }

    @Test func githubFilesGoIntoTheSubfolderAndTheReplyHasNoToken() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("my tokens")
        try sandbox.folders.choose(chosen)
        let inner = success()
        let response = await handler(inner, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)

        #expect(inner.requests.count == 1)
        #expect(inner.requests.first?.delivery == nil)
        let result = try #require(response.result)
        let text = String(decoding: try AgentJSONCoding.encode(result), as: UTF8.self)
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: token))
        _ = try TokenFileReply.verified(result, op: AgentOp.githubToken)

        let root = chosen.appendingPathComponent("gate425-tokens")
        #expect(try mode(root) == 0o700)
        #expect(try String(contentsOf: root.appendingPathComponent(".gitignore"), encoding: .utf8) == "*\n")
        let names = try FileManager.default.contentsOfDirectory(atPath: root.path).filter { $0 != ".gitignore" }
        #expect(Set(names.map { ($0 as NSString).pathExtension }) == ["token", "gitconfig", "curl"])
        for name in names {
            #expect(try mode(root.appendingPathComponent(name)) == 0o600)
        }
        #expect(sandbox.fake.openAccesses == 0)
    }

    @Test func infisicalAndKubernetesWriteTheirOneFile() async throws {
        for (op, ext) in [(AgentOp.infisicalToken, "token"), (AgentOp.kubernetesToken, "kubeconfig")] {
            let sandbox = try Sandbox()
            defer { sandbox.remove() }
            let chosen = try sandbox.folder("chosen")
            try sandbox.folders.choose(chosen)
            let response = await handler(success(), sandbox.folders).handle(request(op), from: BrokerTests.claudePeer)
            let result = try #require(response.result)
            _ = try TokenFileReply.verified(result, op: op)
            let names = try FileManager.default.contentsOfDirectory(
                atPath: chosen.appendingPathComponent("gate425-tokens").path
            ).filter { $0 != ".gitignore" }
            #expect(names.map { ($0 as NSString).pathExtension } == [ext])
        }
    }

    @Test func inlineAndRefusalsPassThroughUntouched() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        // Inline needs no folder.
        for delivery in [nil, "inline"] {
            let inner = success()
            let response = await handler(inner, sandbox.folders)
                .handle(request(delivery: delivery), from: BrokerTests.claudePeer)
            #expect(response.result == minted)
            #expect(inner.requests.count == 1)
        }
        try sandbox.folders.choose(try sandbox.folder("chosen"))
        let denied = FakeInner { .failure(id: $0.id, code: .denied, message: "no") }
        let response = await handler(denied, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)
        #expect(response.error?.code == AgentErrorCode.denied.rawValue)
    }

    @Test func otherOpsAndValuesAreBadRequests() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(try sandbox.folder("chosen"))
        let inner = success()
        for bad in [request(AgentOp.kvEnv), request(AgentOp.awsCredential), request(delivery: "pipe")] {
            let response = await handler(inner, sandbox.folders).handle(bad, from: BrokerTests.claudePeer)
            #expect(response.error?.code == AgentErrorCode.badRequest.rawValue)
        }
        #expect(inner.requests.isEmpty)
    }

    /// Relay mode: the gate is never asked for files, they are written on this Mac.
    @Test func relayModeWritesHereAndForwardsNoDelivery() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("chosen")
        try sandbox.folders.choose(chosen)
        let relay = success()
        let gate = success()
        let modeAware = ModeAwareRequestHandler(gateHandler: gate, relayHandler: relay, mode: { .relay })
        let response = await handler(modeAware, sandbox.folders).handle(request(), from: BrokerTests.claudePeer)
        #expect(relay.requests.first?.delivery == nil)
        #expect(gate.requests.isEmpty)
        _ = try TokenFileReply.verified(try #require(response.result), op: AgentOp.githubToken)
    }
}

@Suite struct TokenFolderStoreTests {
    @Test func nothingChosenAndAChosenFolder() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        #expect(sandbox.folders.state() == .notChosen)
        let chosen = try sandbox.folder("chosen")
        try sandbox.folders.choose(chosen)
        #expect(sandbox.folders.state() == .chosen(path: chosen.path))
        // A second store over the same defaults is the next launch.
        let next = TokenFolderStore(defaults: sandbox.defaults, bookmarks: sandbox.fake.bookmarks)
        #expect(next.state() == .chosen(path: chosen.path))
        #expect(sandbox.fake.openAccesses == 0)
    }

    @Test func aStaleBookmarkIsRewritten() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(try sandbox.folder("chosen"))
        let before = sandbox.fake.createdCount
        sandbox.fake.isStale = true
        try sandbox.folders.open().end()
        #expect(sandbox.fake.createdCount == before + 1)
    }

    @Test func aFolderInTheTrashIsUnavailable() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(try sandbox.folder(".Trash/chosen"))
        #expect(sandbox.folders.state() == .unavailable)
        #expect(throws: TokenFolderError.self) { try sandbox.folders.open() }
        #expect(sandbox.fake.openAccesses == 0)
    }

    /// Trashing the folder stops writes, not deletion: the tokens in it must still go.
    @Test func aTrashedFolderIsStillPurgedAndEmptiedOnChange() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(try sandbox.folder(".Trash/chosen"))
        let root = try sandbox.folder(".Trash/chosen/gate425-tokens")
        let past = root.appendingPathComponent("1000-abcdefabcdef.token")
        let future = root.appendingPathComponent("9999999999-abcdefabcdef.token")
        try Data("x".utf8).write(to: past)
        try Data("x".utf8).write(to: future)

        sandbox.folders.purgeExpired(now: Date(timeIntervalSince1970: 2_000))
        #expect(!FileManager.default.fileExists(atPath: past.path))
        #expect(FileManager.default.fileExists(atPath: future.path))

        try sandbox.folders.choose(try sandbox.folder("new"))
        #expect(!FileManager.default.fileExists(atPath: future.path))
        #expect(sandbox.fake.openAccesses == 0)
    }

    @Test func changingTheFolderRemovesOnlyOurFilesFromTheOldOne() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let old = try sandbox.folder("old")
        try sandbox.folders.choose(old)
        let root = try sandbox.folder("old/gate425-tokens")
        let ours = root.appendingPathComponent("9999999999-abcdefabcdef.token")
        let theirs = root.appendingPathComponent("notes.txt")
        try Data("x".utf8).write(to: ours)
        try Data("x".utf8).write(to: theirs)

        // Choosing the same folder again keeps the live files.
        try sandbox.folders.choose(old)
        #expect(FileManager.default.fileExists(atPath: ours.path))

        try sandbox.folders.choose(try sandbox.folder("new"))
        #expect(!FileManager.default.fileExists(atPath: ours.path))
        #expect(FileManager.default.fileExists(atPath: theirs.path))
    }

    @Test func thePurgeLoopPurgesAtStart() async throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(try sandbox.folder("chosen"))
        let root = try sandbox.folder("chosen/gate425-tokens")
        let past = root.appendingPathComponent("1000-abcdefabcdef.token")
        let future = root.appendingPathComponent("9999999999-abcdefabcdef.token")
        try Data("x".utf8).write(to: past)
        try Data("x".utf8).write(to: future)

        let task = TokenPurgeLoop.start(folders: sandbox.folders)
        defer { task.cancel() }
        for _ in 0..<500 where FileManager.default.fileExists(atPath: past.path) {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(!FileManager.default.fileExists(atPath: past.path))
        #expect(FileManager.default.fileExists(atPath: future.path))
    }

    /// The system calls themselves, in the test process. A signed, sandboxed build is what
    /// proves access across launches.
    @Test func theSystemBookmarkRoundTrips() throws {
        let sandbox = try Sandbox()
        defer { sandbox.remove() }
        let chosen = try sandbox.folder("chosen")
        let folders = TokenFolderStore(defaults: sandbox.defaults, bookmarks: .securityScoped)
        try folders.choose(chosen)
        let access = try folders.open()
        defer { access.end() }
        #expect(access.folder.resolvingSymlinksInPath().path == chosen.resolvingSymlinksInPath().path)
    }
}
