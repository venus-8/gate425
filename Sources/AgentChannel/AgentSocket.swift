import Darwin
import Foundation

/// Where the socket lives, and the path helpers that constrain it.
///
/// `maxPathBytes` lives on the partial `AgentSocketPath` in `AgentFrame.swift`. This extension
/// adds the directory layout and the App Group lookup.
///
/// Layout inside the App Group container (both leaf names deliberately one character, because
/// every byte of `sun_path` counts):
///
///     ~/Library/Group Containers/2ZZ7AW39AW.app.gate425/a/     0700, owned by the user
///     ~/Library/Group Containers/2ZZ7AW39AW.app.gate425/a/s    the socket, 0600
///     ~/Library/Group Containers/2ZZ7AW39AW.app.gate425/a/l    the listener's flock file, 0600
///
/// A subdirectory rather than the container root, so the 0700 the channel relies on is a mode
/// this code sets and checks, not one it inherits from whatever created the container.
extension AgentSocketPath {
    static let directoryName = "a"
    static let socketName = "s"
    static let lockName = "l"

    /// The channel directory inside the App Group container. Does not create anything.
    static func channelDirectory(fileManager: FileManager = .default) throws -> URL {
        guard let container = fileManager.containerURL(
            forSecurityApplicationGroupIdentifier: AgentChannelIdentity.appGroupID
        ) else {
            throw AgentChannelError.channelUnavailable(
                "no App Group container for \(AgentChannelIdentity.appGroupID) (is this build signed?)"
            )
        }
        return container.appendingPathComponent(directoryName, isDirectory: true)
    }

    /// The file-system representation of `url` — the exact bytes a syscall will see.
    static func fileSystemPath(_ url: URL) -> String {
        url.withUnsafeFileSystemRepresentation { pointer in
            pointer.map { String(cString: $0) } ?? url.path(percentEncoded: false)
        }
    }

    /// The socket path for `directory`, preflighted against `sun_path`.
    static func socketPath(in directory: URL) throws -> String {
        let path = fileSystemPath(directory.appendingPathComponent(socketName, isDirectory: false))
        let length = path.utf8.count
        guard length <= maxPathBytes else { throw AgentChannelError.socketPathTooLong(length: length) }
        return path
    }
}

/// Thin, byte-careful wrappers over the BSD socket calls both ends need.
///
/// `peerPID` and `peerAuditToken` live on the partial `UnixSocket` in `AgentPeerVerification.swift`.
/// This extension adds connect, listen helpers and the stream configuration.
extension UnixSocket {
    /// A `sockaddr_un` for `path`, or `.socketPathTooLong`. Never truncates.
    static func address(for path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        // One byte reserved for the NUL. `capacity - 1` is 103 on Darwin, the same figure
        // `AgentSocketPath.maxPathBytes` preflights with.
        guard bytes.count <= capacity - 1 else {
            throw AgentChannelError.socketPathTooLong(length: bytes.count)
        }
        guard !bytes.isEmpty, !bytes.contains(0) else {
            throw AgentChannelError.channelUnavailable("invalid socket path")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return address
    }

    /// A new `AF_UNIX` stream socket with close-on-exec and `SO_NOSIGPIPE` set.
    ///
    /// `SO_NOSIGPIPE` is not optional in the app: a client that disconnects while the app is
    /// writing would otherwise deliver SIGPIPE, whose default action terminates the process.
    static func makeStreamSocket() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentChannelError.system(call: "socket", errno: errno) }
        do {
            try configure(fd)
        } catch {
            Darwin.close(fd)
            throw error
        }
        return fd
    }

    /// Close-on-exec and no-SIGPIPE. Applied to accepted sockets too: neither is reliably
    /// inherited from the listener.
    static func configure(_ fd: Int32) throws {
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
            throw AgentChannelError.system(call: "fcntl(F_SETFD)", errno: errno)
        }
        var on: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw AgentChannelError.system(call: "setsockopt(SO_NOSIGPIPE)", errno: errno)
        }
    }

    static func setNonBlocking(_ fd: Int32) throws {
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            throw AgentChannelError.system(call: "fcntl(O_NONBLOCK)", errno: errno)
        }
    }

    /// `connect(2)` to `path`. Returns the connected (blocking) descriptor, or throws
    /// `.appNotRunning` when there is no socket or no listener behind it.
    ///
    /// A Unix-domain connect does not wait on a network, so it is done blocking; the descriptor
    /// switches to non-blocking for the deadline-bound I/O that follows.
    static func connect(path: String) throws -> Int32 {
        var address = try address(for: path)
        let fd = try makeStreamSocket()
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if result != 0 {
            let error = errno
            Darwin.close(fd)
            switch error {
            case ENOENT, ECONNREFUSED, ENOTDIR:
                throw AgentChannelError.appNotRunning
            case EACCES, EPERM:
                // The sandbox (or the 0700/0600 modes) refused. Kept distinct from "not running"
                // so a misconfigured build is not reported as a closed app.
                throw AgentChannelError.channelUnavailable(
                    "connect was denied (\(String(cString: strerror(error))))"
                )
            default:
                throw AgentChannelError.system(call: "connect", errno: error)
            }
        }
        return fd
    }
}

/// A connected socket as an `AgentByteStream`, with every read and write bounded by a deadline.
///
/// The descriptor is non-blocking; a would-block result waits in `poll(2)` for the time left
/// until the deadline, so no single call can hang past it (a reader that loops on `read()` with no
/// timeout could hang forever).
final class UnixSocketStream: AgentByteStream {
    let fd: Int32
    private var isClosed = false

    /// Takes ownership of `fd`: `close()` (or deinit) closes it — and so does a failed init.
    init(fd: Int32) throws {
        do {
            try UnixSocket.setNonBlocking(fd)
        } catch {
            Darwin.close(fd)
            throw error
        }
        self.fd = fd
    }

    deinit { close() }

    func readExactly(_ count: Int, deadline: ContinuousClock.Instant) throws -> Data {
        precondition(count > 0)
        var buffer = Data(count: count)
        var received = 0
        while received < count {
            let n = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress! + received, count - received)
            }
            if n > 0 {
                received += n
            } else if n == 0 {
                throw AgentChannelError.endOfStream(receivedBytes: received)
            } else {
                let error = errno
                switch error {
                case EINTR:
                    continue
                case EAGAIN:
                    try Self.wait(fd: fd, events: Int16(POLLIN), deadline: deadline)
                case ECONNRESET:
                    throw AgentChannelError.endOfStream(receivedBytes: received)
                default:
                    throw AgentChannelError.system(call: "read", errno: error)
                }
            }
        }
        return buffer
    }

    func writeAll(_ data: Data, deadline: ContinuousClock.Instant) throws {
        var sent = 0
        while sent < data.count {
            let n = data.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress! + sent, data.count - sent)
            }
            if n >= 0 {
                sent += n
            } else {
                let error = errno
                switch error {
                case EINTR:
                    continue
                case EAGAIN:
                    try Self.wait(fd: fd, events: Int16(POLLOUT), deadline: deadline)
                case EPIPE, ECONNRESET:
                    throw AgentChannelError.endOfStream(receivedBytes: 0)
                default:
                    throw AgentChannelError.system(call: "write", errno: error)
                }
            }
        }
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true
        Darwin.close(fd)
    }

    /// Waits until `fd` is ready for `events` or the deadline passes. A hang-up or error
    /// condition returns too, so the next read/write reports it.
    static func wait(fd: Int32, events: Int16, deadline: ContinuousClock.Instant) throws {
        while true {
            let timeout = try millisecondsUntil(deadline)
            var descriptor = pollfd(fd: fd, events: events, revents: 0)
            let result = poll(&descriptor, 1, timeout)
            if result > 0 { return }
            if result == 0 { throw AgentChannelError.timedOut }
            if errno == EINTR { continue }
            throw AgentChannelError.system(call: "poll", errno: errno)
        }
    }

    /// Whole milliseconds left until `deadline`, rounded UP so a sub-millisecond remainder still
    /// polls once instead of spinning; throws `.timedOut` once it has passed.
    static func millisecondsUntil(_ deadline: ContinuousClock.Instant) throws -> Int32 {
        let remaining = ContinuousClock.now.duration(to: deadline)
        guard remaining > .zero else { throw AgentChannelError.timedOut }
        let (seconds, attoseconds) = remaining.components
        let milliseconds = seconds * 1000 + attoseconds / 1_000_000_000_000_000 + 1
        return Int32(clamping: milliseconds)
    }
}
