import Darwin
import Foundation
import Synchronization

/// The server half of the transport seam.
protocol AgentServerTransport: AnyObject, Sendable {
    /// Starts listening. Throws `.alreadyListening` when another live process owns the channel,
    /// `.socketPathTooLong` / `.channelUnavailable` when it cannot be set up safely.
    func start(handler: any AgentRequestHandling) throws
    /// Stops accepting and removes the socket. Connections already in flight finish on their own.
    func stop()
}

/// The app's listener on the App Group Unix socket.
///
/// Hardening, item by item:
/// - path preflight ≤ 103 bytes with its own error (`AgentSocketPath`, `UnixSocket.address`);
/// - channel directory 0700, owned by this uid, not a symlink; socket bound under `umask(0177)`
///   and then checked to be 0600;
/// - a `flock` on `a/l` makes one process the owner; before unlinking an existing socket it is
///   probed with `connect` — a live listener is never stolen, a refused one is stale and removed;
/// - the accept loop only accepts: every connection runs on its own serial queue, and the
///   handler is awaited in a `Task`, so a slow request never blocks another client; at most
///   `Limits.maxConnections` are served at once, the rest are closed on accept;
/// - framing caps (64 KB in, 1 MB out) and read/write deadlines on every frame;
/// - the client's code signature is verified from its audit token BEFORE a byte is read from
///   it; an unverified client gets one `unverified_peer` frame and the connection is closed.
final class UnixSocketAgentServer: AgentServerTransport, @unchecked Sendable {
    struct Limits: Sendable {
        var maxConnections = 16
        /// Time a fresh connection has to deliver its first request.
        var firstRequestTimeout: Duration = .seconds(10)
        /// Time a connection may sit idle between requests.
        var idleTimeout: Duration = .seconds(30)
        var writeTimeout: Duration = .seconds(10)
        var listenBacklog: Int32 = 16
    }

    private struct State {
        var isRunning = false
        var lockFD: Int32 = -1
        var wakeWriteFD: Int32 = -1
        var socketPath: String?
        var activeConnections = 0
    }

    private let directory: URL
    private let clientVerifier: any AgentPeerVerifier
    private let limits: Limits
    private let log: @Sendable (String) -> Void
    // `@unchecked Sendable` above is justified by this: every mutable field lives in the Mutex.
    private let state = Mutex(State())

    /// - Parameters:
    ///   - directory: the channel directory (`AgentSocketPath.channelDirectory()` in the app; a
    ///     temporary directory in tests). Created 0700 if missing.
    ///   - clientVerifier: `CodeSigningPeerVerifier(requirement: AgentChannelIdentity.clientRequirement)`
    ///     in the app (caller identification from part C is wired later).
    ///   - log: diagnostics sink. Never receives request payloads.
    init(
        directory: URL,
        clientVerifier: any AgentPeerVerifier,
        limits: Limits = Limits(),
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.directory = directory
        self.clientVerifier = clientVerifier
        self.limits = limits
        self.log = log
    }

    deinit { stop() }

    var activeConnectionCount: Int { state.withLock { $0.activeConnections } }

    // MARK: - Start / stop

    func start(handler: any AgentRequestHandling) throws {
        guard state.withLock({ !$0.isRunning }) else { return }

        let directoryPath = AgentSocketPath.fileSystemPath(directory)
        // Preflight first: a path that can never be bound must fail with its own error before
        // anything is created on disk.
        let socketPath = try AgentSocketPath.socketPath(in: directory)
        try Self.prepareDirectory(directoryPath)
        let lockFD = try Self.acquireOwnership(lockPath: directoryPath + "/" + AgentSocketPath.lockName)

        let listenFD: Int32
        var pipeFDs: [Int32] = [-1, -1]
        do {
            try Self.removeStaleSocket(at: socketPath)
            listenFD = try Self.bindAndListen(path: socketPath, backlog: limits.listenBacklog)
            guard pipe(&pipeFDs) == 0 else {
                let error = errno
                Darwin.close(listenFD)
                unlink(socketPath)
                throw AgentChannelError.system(call: "pipe", errno: error)
            }
            for fd in pipeFDs { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        } catch {
            Darwin.close(lockFD)
            throw error
        }

        state.withLock {
            $0.isRunning = true
            $0.lockFD = lockFD
            $0.wakeWriteFD = pipeFDs[1]
            $0.socketPath = socketPath
        }

        let processor = AgentRequestProcessor(handler: handler)
        let wakeReadFD = pipeFDs[0]
        let thread = Thread { [self] in
            acceptLoop(listenFD: listenFD, wakeFD: wakeReadFD, processor: processor)
            Darwin.close(listenFD)
            Darwin.close(wakeReadFD)
        }
        thread.name = "app.gate425.agent-channel.accept"
        thread.start()
        log("agent channel listening at \(socketPath) (\(socketPath.utf8.count) bytes)")
    }

    func stop() {
        let snapshot: State? = state.withLock { current in
            guard current.isRunning else { return nil }
            let old = current
            current.isRunning = false
            current.lockFD = -1
            current.wakeWriteFD = -1
            current.socketPath = nil
            return old
        }
        guard let snapshot else { return }
        var byte: UInt8 = 1
        _ = write(snapshot.wakeWriteFD, &byte, 1)
        Darwin.close(snapshot.wakeWriteFD)
        // Unlink while still holding the lock, so a successor never sees our socket file.
        if let path = snapshot.socketPath { unlink(path) }
        Darwin.close(snapshot.lockFD)
    }

    // MARK: - Setup steps

    /// Creates the channel directory 0700, or checks an existing one: a real directory (not a
    /// symlink), owned by this uid. A wrong mode on our own directory is corrected; anything
    /// owned by someone else is refused.
    static func prepareDirectory(_ path: String) throws {
        if mkdir(path, 0o700) != 0 && errno != EEXIST {
            throw AgentChannelError.channelUnavailable("cannot create the channel directory (\(String(cString: strerror(errno))))")
        }
        var info = stat()
        guard lstat(path, &info) == 0 else {
            throw AgentChannelError.system(call: "lstat", errno: errno)
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw AgentChannelError.channelUnavailable("the channel path is not a directory")
        }
        guard info.st_uid == getuid() else {
            throw AgentChannelError.channelUnavailable("the channel directory is not owned by this user")
        }
        if info.st_mode & 0o777 != 0o700 {
            guard chmod(path, 0o700) == 0 else {
                throw AgentChannelError.system(call: "chmod", errno: errno)
            }
        }
    }

    /// An exclusive, non-blocking `flock` on the lock file, held for as long as this server
    /// runs. The kernel drops it when the process dies, so a crash never leaves the channel
    /// owned by nobody-who-can-release-it.
    static func acquireOwnership(lockPath: String) throws -> Int32 {
        let fd = open(lockPath, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw AgentChannelError.system(call: "open(lock)", errno: errno) }
        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let error = errno
            Darwin.close(fd)
            if error == EWOULDBLOCK { throw AgentChannelError.alreadyListening }
            throw AgentChannelError.system(call: "flock", errno: error)
        }
        return fd
    }

    /// Probe-before-unlink. Nothing at the path: nothing to do. A socket that accepts a connect:
    /// another live instance — refuse rather than steal it. A socket that refuses: stale, remove.
    /// Anything that is not a socket: refuse; this code never deletes a file it did not make.
    static func removeStaleSocket(at path: String) throws {
        var info = stat()
        if lstat(path, &info) != 0 {
            if errno == ENOENT { return }
            throw AgentChannelError.system(call: "lstat", errno: errno)
        }
        guard (info.st_mode & S_IFMT) == S_IFSOCK else {
            throw AgentChannelError.channelUnavailable("a non-socket file occupies the socket path")
        }
        do {
            let probe = try UnixSocket.connect(path: path)
            Darwin.close(probe)
            throw AgentChannelError.alreadyListening
        } catch AgentChannelError.appNotRunning {
            guard unlink(path) == 0 || errno == ENOENT else {
                throw AgentChannelError.system(call: "unlink", errno: errno)
            }
        }
    }

    /// `bind` under `umask(0177)` — so the socket is created 0600 rather than briefly
    /// world-connectable — then verified, then `listen`.
    ///
    /// `umask` is process-wide; for the few microseconds of the `bind`, a file another thread
    /// creates gets 0600 instead of its usual mode. That errs restrictive, never permissive.
    static func bindAndListen(path: String, backlog: Int32) throws -> Int32 {
        var address = try UnixSocket.address(for: path)
        let fd = try UnixSocket.makeStreamSocket()
        func fail(_ call: String, _ error: Int32) -> AgentChannelError {
            Darwin.close(fd)
            return .system(call: call, errno: error)
        }

        let previousMask = umask(0o177)
        let bindResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        let bindError = errno
        umask(previousMask)
        guard bindResult == 0 else { throw fail("bind", bindError) }

        // Belt and braces: the umask should already have produced 0600.
        var info = stat()
        guard chmod(path, 0o600) == 0 else { let e = errno; unlink(path); throw fail("chmod(socket)", e) }
        guard lstat(path, &info) == 0 else { let e = errno; unlink(path); throw fail("lstat(socket)", e) }
        guard info.st_mode & 0o777 == 0o600, info.st_uid == getuid() else {
            unlink(path)
            Darwin.close(fd)
            throw AgentChannelError.channelUnavailable("the socket did not get mode 0600")
        }

        guard listen(fd, backlog) == 0 else { let e = errno; unlink(path); throw fail("listen", e) }
        do {
            try UnixSocket.setNonBlocking(fd)
        } catch {
            unlink(path)
            Darwin.close(fd)
            throw error
        }
        return fd
    }

    // MARK: - Accept loop

    /// Waits on the listener and the wake pipe; accepts and hands off. Never reads a byte from a
    /// client itself.
    private func acceptLoop(listenFD: Int32, wakeFD: Int32, processor: AgentRequestProcessor) {
        while true {
            var descriptors = [
                pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wakeFD, events: Int16(POLLIN), revents: 0),
            ]
            let ready = poll(&descriptors, 2, -1)
            if ready < 0 {
                if errno == EINTR { continue }
                log("agent channel poll failed: errno \(errno); listener stopped")
                return
            }
            if descriptors[1].revents != 0 { return }
            if descriptors[0].revents & Int16(POLLNVAL | POLLERR) != 0 {
                log("agent channel listener failed; stopped")
                return
            }
            if descriptors[0].revents & Int16(POLLIN) != 0 {
                acceptPending(listenFD: listenFD, processor: processor)
            }
        }
    }

    private func acceptPending(listenFD: Int32, processor: AgentRequestProcessor) {
        while true {
            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                switch errno {
                case EINTR, ECONNABORTED:
                    continue
                case EAGAIN:
                    return
                case EMFILE, ENFILE:
                    // Out of descriptors: back off briefly instead of spinning on a listener
                    // that stays readable.
                    log("agent channel accept: out of file descriptors")
                    usleep(50_000)
                    return
                default:
                    log("agent channel accept failed: errno \(errno)")
                    return
                }
            }
            let admitted = state.withLock { current -> Bool in
                guard current.activeConnections < limits.maxConnections else { return false }
                current.activeConnections += 1
                return true
            }
            guard admitted else {
                Darwin.close(clientFD)
                log("agent channel: connection refused, \(limits.maxConnections) already active")
                continue
            }
            AgentConnectionSession(
                fd: clientFD,
                verifier: clientVerifier,
                processor: processor,
                limits: limits,
                log: log,
                onFinish: { [weak self] in
                    self?.state.withLock { $0.activeConnections -= 1 }
                }
            ).start()
        }
    }
}

/// One accepted connection: verify the peer, then read a request, answer it, repeat until the
/// client closes or goes idle.
///
/// All of its I/O runs on its own serial queue (blocking calls bounded by deadlines); the
/// handler runs in a `Task`, so an `await` that lasts a minute holds no thread and no other
/// connection. Keeps itself alive through the closures it schedules, and is released once
/// `finish()` has run.
private final class AgentConnectionSession: @unchecked Sendable {
    private let fd: Int32
    private let verifier: any AgentPeerVerifier
    private let processor: AgentRequestProcessor
    private let limits: UnixSocketAgentServer.Limits
    private let log: @Sendable (String) -> Void
    private let onFinish: @Sendable () -> Void
    private let queue = DispatchQueue(label: "app.gate425.agent-channel.connection")
    // Touched only on `queue`.
    private var stream: UnixSocketStream?
    private var peer = AgentPeer(pid: nil)
    private var isFinished = false
    private let acceptedAt = ContinuousClock.now

    init(
        fd: Int32,
        verifier: any AgentPeerVerifier,
        processor: AgentRequestProcessor,
        limits: UnixSocketAgentServer.Limits,
        log: @escaping @Sendable (String) -> Void,
        onFinish: @escaping @Sendable () -> Void
    ) {
        self.fd = fd
        self.verifier = verifier
        self.processor = processor
        self.limits = limits
        self.log = log
        self.onFinish = onFinish
    }

    func start() {
        queue.async { self.begin() }
    }

    private func begin() {
        do {
            try UnixSocket.configure(fd)
        } catch {
            Darwin.close(fd)
            isFinished = true
            onFinish()
            return
        }
        // `UnixSocketStream.init` closes the descriptor itself when it fails.
        guard let stream = try? UnixSocketStream(fd: fd) else {
            isFinished = true
            onFinish()
            return
        }
        self.stream = stream

        let verifyStarted = ContinuousClock.now
        do {
            peer = try verifier.verify(socket: fd)
        } catch {
            let detail = (error as? AgentChannelError)?.message ?? "\(error)"
            log("agent channel: rejected an unverified client (pid \(UnixSocket.peerPID(fd).map(String.init) ?? "?")): \(detail)")
            // The one thing an unverified peer is told: that it is unverified. Not the app's
            // version, not whether a key is imported.
            sendFailure(.unverifiedPeer, "This client failed Gate425's code-signing check.", id: nil)
            finish()
            return
        }
        log("agent channel: client pid \(peer.pid.map(String.init) ?? "?") verified in \(AgentTrace.ms(since: verifyStarted))ms (\(AgentTrace.ms(since: acceptedAt))ms since accept), attributed to \(peer.client.displayName) (\(peer.client.kind))")
        readNext(timeout: limits.firstRequestTimeout)
    }

    private func readNext(timeout: Duration) {
        guard let stream, !isFinished else { return }
        let payload: Data
        let readStarted = ContinuousClock.now
        do {
            payload = try AgentFrameIO.readFrame(
                from: stream,
                cap: AgentFrame.requestCap,
                deadline: .now.advanced(by: timeout)
            )
        } catch AgentChannelError.endOfStream(receivedBytes: 0) {
            finish()
            return
        } catch let error as AgentChannelError {
            // Oversized, truncated, empty or late: say so once, then hang up. Reading on after a
            // framing error would mean guessing where the next frame starts.
            sendFailure(error.code, error.message, id: nil)
            finish()
            return
        } catch {
            finish()
            return
        }

        log("agent channel: request frame (\(payload.count) bytes) read in \(AgentTrace.ms(since: readStarted))ms")
        let processor = processor
        let peer = peer
        let log = log
        Task {
            let processStarted = ContinuousClock.now
            let response = await processor.process(payload, from: peer)
            log("agent channel: request processed in \(AgentTrace.ms(since: processStarted))ms, answer \(response.count) bytes")
            self.queue.async { self.write(response) }
        }
    }

    private func write(_ response: Data) {
        guard let stream, !isFinished else { return }
        let writeStarted = ContinuousClock.now
        do {
            try AgentFrameIO.writeFrame(
                response,
                to: stream,
                // The processor already held the answer to the response cap.
                cap: AgentFrame.maximumResponseCap,
                deadline: .now.advanced(by: limits.writeTimeout)
            )
        } catch {
            log("agent channel: answer could not be written (\(AgentTrace.ms(since: writeStarted))ms); connection closed")
            finish()
            return
        }
        log("agent channel: answer written in \(AgentTrace.ms(since: writeStarted))ms")
        readNext(timeout: limits.idleTimeout)
    }

    private func sendFailure(_ code: AgentErrorCode, _ message: String, id: String?) {
        guard let stream,
              let data = try? AgentJSONCoding.encode(AgentResponse.failure(id: id, code: code, message: message))
        else { return }
        try? AgentFrameIO.writeFrame(
            data,
            to: stream,
            cap: AgentFrame.responseCap,
            deadline: .now.advanced(by: .seconds(1))
        )
    }

    private func finish() {
        guard !isFinished else { return }
        isFinished = true
        stream?.close()
        stream = nil
        onFinish()
    }
}
