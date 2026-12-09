import Darwin
import Foundation
import Testing
@testable import Gate425

/// The real Unix-socket transport, end to end inside this process: a `UnixSocketAgentServer`
/// bound in a per-test temporary directory, and the real `UnixSocketAgentClientTransport`
/// talking to it.
///
/// What is faked is ONLY the peer verifier — the code-signing check needs two separately signed
/// binaries, which a hosted unit test cannot be. Everything else here — bind under umask, modes,
/// ownership lock, probe-before-unlink, framing over a real descriptor, deadlines, concurrency,
/// unverified-peer handling — is the production code path.
///
/// Never touches the real App Group container.
@Suite(.serialized)
struct AgentChannelSocketTests {
    // MARK: - End to end

    @Test func pingRoundTripsOverTheSocket() throws {
        try withServer { _, client in
            try client.ping()
        }
    }

    @Test func severalSequentialCallsEachGetAnAnswer() throws {
        try withServer { _, client in
            for _ in 0..<5 {
                try client.ping()
            }
        }
    }

    @Test func noSocketMeansAppNotRunning() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        let client = makeClient(directory: directory)
        do {
            try client.ping()
            Issue.record("expected app_not_running")
        } catch let error as AgentCallError {
            #expect(error.code == "app_not_running")
        }
    }

    @Test func stoppedServerMeansAppNotRunning() throws {
        try withServer { server, client in
            server.stop()
            do {
                try client.ping()
                Issue.record("expected app_not_running")
            } catch let error as AgentCallError {
                #expect(error.code == "app_not_running")
            }
        }
    }

    // MARK: - Peer verification

    /// The client checks the server BEFORE sending: a failed check means the app never sees
    /// the request at all.
    @Test func clientRefusesAnUnverifiedServerBeforeSendingAnything() throws {
        let handler = CountingHandler()
        try withServer(handler: handler) { _, _ in
            let client = AgentChannelClient(transport: UnixSocketAgentClientTransport(
                directory: try currentDirectory(),
                serverVerifier: DenyingVerifier()
            ))
            do {
                try client.ping()
                Issue.record("expected unverified_peer")
            } catch let error as AgentCallError {
                #expect(error.code == "unverified_peer")
            }
            Thread.sleep(forTimeInterval: 0.2)
            #expect(handler.count == 0)
        }
    }

    /// The server checks the client BEFORE reading: an unverified client gets `unverified_peer`
    /// and nothing else, and the handler never runs.
    @Test func serverAnswersAnUnverifiedClientWithUnverifiedPeerOnly() throws {
        let handler = CountingHandler()
        try withServer(handler: handler, verifier: DenyingVerifier()) { _, client in
            do {
                try client.ping()
                Issue.record("expected unverified_peer")
            } catch let error as AgentCallError {
                #expect(error.code == "unverified_peer")
            }
            #expect(handler.count == 0)
        }
    }

    // MARK: - Filesystem hardening

    @Test func directoryIs0700AndSocketIs0600() throws {
        try withServer { _, _ in
            let directory = try currentDirectory()
            #expect(try mode(of: AgentSocketPath.fileSystemPath(directory)) == 0o700)
            let socket = try AgentSocketPath.socketPath(in: directory)
            #expect(try mode(of: socket) == 0o600)
            #expect(try fileType(of: socket) == S_IFSOCK)
        }
    }

    @Test func aLooseDirectoryModeIsTightened() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        #expect(chmod(AgentSocketPath.fileSystemPath(directory), 0o755) == 0)
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        try server.start(handler: PingAgentRequestHandler())
        defer { server.stop() }
        #expect(try mode(of: AgentSocketPath.fileSystemPath(directory)) == 0o700)
    }

    @Test func aSymlinkedDirectoryIsRefused() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        let target = directory.deletingLastPathComponent()
            .appendingPathComponent("elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
        try FileManager.default.createSymbolicLink(at: directory, withDestinationURL: target)
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        do {
            try server.start(handler: PingAgentRequestHandler())
            server.stop()
            Issue.record("expected channelUnavailable")
        } catch let error as AgentChannelError {
            guard case .channelUnavailable = error else {
                Issue.record("expected channelUnavailable, got \(error)")
                return
            }
        }
    }

    /// A second instance must not steal a live socket.
    @Test func secondServerOnTheSameDirectoryRefusesToStart() throws {
        try withServer { _, client in
            let second = UnixSocketAgentServer(
                directory: try currentDirectory(),
                clientVerifier: AllowingVerifier()
            )
            do {
                try second.start(handler: PingAgentRequestHandler())
                second.stop()
                Issue.record("expected alreadyListening")
            } catch let error as AgentChannelError {
                #expect(error == .alreadyListening)
            }
            try client.ping()
        }
    }

    /// A socket file nobody listens on (a crashed previous run) is stale: probed, removed, and
    /// replaced.
    @Test func aStaleSocketIsReplaced() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let path = try AgentSocketPath.socketPath(in: directory)
        let stale = try UnixSocketAgentServer.bindAndListen(path: path, backlog: 1)
        Darwin.close(stale)
        #expect(try fileType(of: path) == S_IFSOCK)

        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        try server.start(handler: PingAgentRequestHandler())
        defer { server.stop() }
        try makeClient(directory: directory).ping()
    }

    /// The probe guards the case the lock cannot: a live listener the lock does not know about.
    @Test func aLiveListenerWithoutTheLockIsNotStolen() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let path = try AgentSocketPath.socketPath(in: directory)
        let live = try UnixSocketAgentServer.bindAndListen(path: path, backlog: 1)
        defer { Darwin.close(live) }
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        do {
            try server.start(handler: PingAgentRequestHandler())
            server.stop()
            Issue.record("expected alreadyListening")
        } catch let error as AgentChannelError {
            #expect(error == .alreadyListening)
        }
        #expect(try fileType(of: path) == S_IFSOCK)
    }

    @Test func aNonSocketFileAtTheSocketPathIsLeftAlone() throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let path = try AgentSocketPath.socketPath(in: directory)
        #expect(FileManager.default.createFile(atPath: path, contents: Data("keep".utf8)))
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        #expect(throws: AgentChannelError.self) {
            try server.start(handler: PingAgentRequestHandler())
        }
        #expect(FileManager.default.contents(atPath: path) == Data("keep".utf8))
    }

    // MARK: - Path length

    @Test func pathOverTheLimitIsSocketPathTooLong() {
        let deep = URL(fileURLWithPath: "/tmp/" + String(repeating: "d", count: 120), isDirectory: true)
        do {
            _ = try AgentSocketPath.socketPath(in: deep)
            Issue.record("expected socketPathTooLong")
        } catch let error as AgentChannelError {
            guard case .socketPathTooLong = error else {
                Issue.record("expected socketPathTooLong, got \(error)")
                return
            }
        } catch {
            Issue.record("unexpected \(error)")
        }
        #expect(AgentChannelError.socketPathTooLong(length: 140).code == .socketPathTooLong)
    }

    @Test func addressAcceptsExactly103BytesAndRejects104() throws {
        let fits = "/" + String(repeating: "p", count: 102)
        #expect(fits.utf8.count == 103)
        let address = try UnixSocket.address(for: fits)
        let stored = withUnsafeBytes(of: address.sun_path) { Array($0) }
        #expect(Array(stored.prefix(103)) == Array(fits.utf8))
        #expect(stored[103] == 0)

        do {
            _ = try UnixSocket.address(for: fits + "p")
            Issue.record("expected socketPathTooLong")
        } catch let error as AgentChannelError {
            #expect(error == .socketPathTooLong(length: 104))
        }
    }

    // MARK: - Framing and deadlines over a real descriptor

    @Test func oversizedRequestIsRejectedWithoutReachingTheHandler() throws {
        let handler = CountingHandler()
        try withServer(handler: handler) { _, _ in
            let stream = try rawConnection(directory: try currentDirectory())
            defer { stream.close() }
            try stream.writeAll(
                Data(Self.bigEndian(AgentFrame.requestCap + 1)),
                deadline: .now.advanced(by: .seconds(2))
            )
            let reply = try AgentFrameIO.readFrame(
                from: stream,
                cap: AgentFrame.responseCap,
                deadline: .now.advanced(by: .seconds(5))
            )
            let response = try AgentJSONCoding.decode(AgentResponse.self, from: reply)
            #expect(response.error?.knownCode == .protocolError)
            #expect(handler.count == 0)
        }
    }

    @Test func frameSplitAcrossWritesIsReassembled() throws {
        try withServer { _, _ in
            let stream = try rawConnection(directory: try currentDirectory())
            defer { stream.close() }
            let frame = try AgentFrame.encode(
                AgentJSONCoding.encode(AgentRequest(id: "split", op: AgentOp.ping)),
                cap: AgentFrame.requestCap
            )
            try stream.writeAll(frame.prefix(2), deadline: .now.advanced(by: .seconds(2)))
            Thread.sleep(forTimeInterval: 0.05)
            try stream.writeAll(frame.dropFirst(2).prefix(5), deadline: .now.advanced(by: .seconds(2)))
            Thread.sleep(forTimeInterval: 0.05)
            try stream.writeAll(frame.dropFirst(7), deadline: .now.advanced(by: .seconds(2)))
            let reply = try AgentFrameIO.readFrame(
                from: stream,
                cap: AgentFrame.responseCap,
                deadline: .now.advanced(by: .seconds(5))
            )
            #expect(
                try AgentJSONCoding.decode(AgentResponse.self, from: reply)
                    == .success(id: "split", result: AgentOp.pingResult)
            )
        }
    }

    /// A client that connects and says nothing is dropped at the read deadline.
    @Test func silentClientIsDisconnectedAtTheDeadline() throws {
        var limits = UnixSocketAgentServer.Limits()
        limits.firstRequestTimeout = .milliseconds(200)
        try withServer(limits: limits) { _, _ in
            let stream = try rawConnection(directory: try currentDirectory())
            defer { stream.close() }
            let reply = try AgentFrameIO.readFrame(
                from: stream,
                cap: AgentFrame.responseCap,
                deadline: .now.advanced(by: .seconds(5))
            )
            #expect(
                try AgentJSONCoding.decode(AgentResponse.self, from: reply).error?.knownCode
                    == .timeout
            )
            do {
                _ = try stream.readExactly(1, deadline: .now.advanced(by: .seconds(5)))
                Issue.record("expected endOfStream")
            } catch let error as AgentChannelError {
                #expect(error == .endOfStream(receivedBytes: 0))
            }
        }
    }

    @Test func readTimesOutWhenNothingArrives() throws {
        var fds: [Int32] = [-1, -1]
        #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        defer { Darwin.close(fds[1]) }
        let stream = try UnixSocketStream(fd: fds[0])
        defer { stream.close() }
        let start = ContinuousClock.now
        do {
            _ = try stream.readExactly(4, deadline: .now.advanced(by: .milliseconds(100)))
            Issue.record("expected timedOut")
        } catch let error as AgentChannelError {
            #expect(error == .timedOut)
        }
        #expect(start.duration(to: .now) < .seconds(2))
    }

    // MARK: - Concurrency

    /// A request whose handler is still waiting must not stop another client from being served.
    @Test func aBlockedHandlerDoesNotBlockOtherConnections() async throws {
        let gate = Gate()
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier()
        )
        try server.start(handler: GatedHandler(gate: gate))
        defer { server.stop() }
        let transport = UnixSocketAgentClientTransport(
            directory: directory,
            serverVerifier: AllowingVerifier()
        )

        let blocked = Task {
            try transport.send(
                AgentRequest(op: AgentOp.ping, reason: "wait"),
                timeout: .seconds(10)
            )
        }
        #expect(gate.waitUntilEntered(timeout: 5), "the slow handler never started")
        try AgentChannelClient(transport: transport).ping()
        gate.open()
        let response = try await blocked.value
        #expect(response.ok)
    }

    @Test func connectionsOverTheCapAreClosed() async throws {
        let gate = Gate()
        var limits = UnixSocketAgentServer.Limits()
        limits.maxConnections = 1
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        let server = UnixSocketAgentServer(
            directory: directory,
            clientVerifier: AllowingVerifier(),
            limits: limits
        )
        try server.start(handler: GatedHandler(gate: gate))
        defer { server.stop() }
        let transport = UnixSocketAgentClientTransport(
            directory: directory,
            serverVerifier: AllowingVerifier()
        )

        let blocked = Task {
            try transport.send(
                AgentRequest(op: AgentOp.ping, reason: "wait"),
                timeout: .seconds(10)
            )
        }
        #expect(gate.waitUntilEntered(timeout: 5))
        #expect(server.activeConnectionCount == 1)

        do {
            try AgentChannelClient(transport: transport).ping()
            Issue.record("expected protocol_error")
        } catch let error as AgentCallError {
            #expect(error.code == "protocol_error")
        }

        gate.open()
        let response = try await blocked.value
        #expect(response.ok)
    }

    // MARK: - Helpers (per-test directory via task-local)

    @TaskLocal private static var directoryForTest: URL?

    private func currentDirectory() throws -> URL {
        guard let directory = Self.directoryForTest else {
            Issue.record("no test directory")
            throw AgentChannelError.channelUnavailable("no test directory")
        }
        return directory
    }

    private func withServer(
        handler: any AgentRequestHandling = PingAgentRequestHandler(),
        verifier: any AgentPeerVerifier = AllowingVerifier(),
        limits: UnixSocketAgentServer.Limits = UnixSocketAgentServer.Limits(),
        _ body: (UnixSocketAgentServer, AgentChannelClient) throws -> Void
    ) throws {
        let directory = try makeDirectory()
        defer { cleanup(directory) }
        try Self.$directoryForTest.withValue(directory) {
            let server = UnixSocketAgentServer(
                directory: directory,
                clientVerifier: verifier,
                limits: limits
            )
            try server.start(handler: handler)
            defer { server.stop() }
            try body(server, makeClient(directory: directory))
        }
    }

    private func makeDirectory() throws -> URL {
        let name = "g4-" + UUID().uuidString.prefix(8)
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent(String(name), isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        let directory = base.appendingPathComponent(AgentSocketPath.directoryName, isDirectory: true)
        let pathLength = AgentSocketPath.fileSystemPath(directory).utf8.count + 2
        try #require(
            pathLength <= AgentSocketPath.maxPathBytes,
            "temporary directory path is too long for a Unix socket on this machine"
        )
        return directory
    }

    private func cleanup(_ directory: URL) {
        try? FileManager.default.removeItem(at: directory.deletingLastPathComponent())
    }

    private func makeClient(directory: URL) -> AgentChannelClient {
        AgentChannelClient(
            transport: UnixSocketAgentClientTransport(
                directory: directory,
                serverVerifier: AllowingVerifier()
            ),
            timeout: .seconds(5)
        )
    }

    private func rawConnection(directory: URL) throws -> UnixSocketStream {
        try UnixSocketStream(fd: UnixSocket.connect(path: AgentSocketPath.socketPath(in: directory)))
    }

    private func mode(of path: String) throws -> mode_t {
        var info = stat()
        guard lstat(path, &info) == 0 else {
            throw AgentChannelError.system(call: "lstat", errno: errno)
        }
        return info.st_mode & 0o777
    }

    private func fileType(of path: String) throws -> mode_t {
        var info = stat()
        guard lstat(path, &info) == 0 else {
            throw AgentChannelError.system(call: "lstat", errno: errno)
        }
        return info.st_mode & S_IFMT
    }

    private static func bigEndian(_ value: Int) -> [UInt8] {
        let v = UInt32(value)
        return [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }
}

// MARK: - Test doubles

struct AllowingVerifier: AgentPeerVerifier {
    func verify(socket fd: Int32) throws -> AgentPeer { AgentPeer(pid: UnixSocket.peerPID(fd)) }
}

struct DenyingVerifier: AgentPeerVerifier {
    func verify(socket fd: Int32) throws -> AgentPeer {
        throw AgentChannelError.unverifiedPeer("denied by test")
    }
}

final class CountingHandler: AgentRequestHandling, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    var count: Int { lock.withLock { calls } }

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        lock.withLock { calls += 1 }
        return await PingAgentRequestHandler().handle(request, from: peer)
    }
}

/// Holds a request until the test opens it.
final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var entered = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func pass() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumeNow = lock.withLock { () -> Bool in
                entered = true
                if isOpen { return true }
                waiters.append(continuation)
                return false
            }
            if resumeNow { continuation.resume() }
        }
    }

    func open() {
        let pending = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            isOpen = true
            defer { waiters = [] }
            return waiters
        }
        pending.forEach { $0.resume() }
    }

    func waitUntilEntered(timeout: TimeInterval) -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if lock.withLock({ entered }) { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return false
    }
}

struct GatedHandler: AgentRequestHandling {
    let gate: Gate
    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        // Blocks on a known op (reason marker): the processor rejects unknown ops before
        // the handler, so a fake op name never reaches here.
        if request.reason == "wait" {
            await gate.pass()
            return .success(id: request.id, result: .string("released"))
        }
        return await PingAgentRequestHandler().handle(request, from: peer)
    }
}
