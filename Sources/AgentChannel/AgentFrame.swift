import Foundation

/// `sun_path` is 104 bytes on Darwin, including the terminating NUL. The channel error text
/// names this cap. Directory layout and the socket calls live with the socket; they extend
/// this type rather than restating the number.
enum AgentSocketPath {
    static let maxPathBytes = 103
}

/// Everything that can go wrong on the channel, below the level of an op's own answer.
///
/// `code` maps each case onto the stable wire/CLI vocabulary (`AgentErrorCode`); `message` is
/// for a human and never carries a secret.
enum AgentChannelError: Error, Equatable, Sendable {
    /// `sun_path` holds 104 bytes including the terminating NUL; the path would need `length`.
    case socketPathTooLong(length: Int)
    /// The App Group container could not be resolved or is unsafe to use.
    case channelUnavailable(String)
    /// No socket, or nobody listening on it.
    case appNotRunning
    /// Another live process already listens on the socket; this one must not steal it.
    case alreadyListening
    /// The other end failed the code-signing check (or the check could not be performed).
    case unverifiedPeer(String)
    /// A read or write did not complete before its deadline.
    case timedOut
    /// The peer closed the stream after `receivedBytes` of a read that wanted more. Zero at a
    /// frame boundary is an orderly close, not an error in itself — see `AgentFrameIO.readFrame`.
    case endOfStream(receivedBytes: Int)
    /// The stream ended part-way through a frame.
    case truncatedFrame
    /// A length prefix announced more than the direction's cap.
    case frameTooLarge(length: Int, cap: Int)
    /// A zero length prefix. No JSON object is zero bytes long.
    case emptyFrame
    /// The frame's payload was not the JSON this side expected.
    case malformedPayload(String)
    /// A system call failed in a way none of the cases above describes.
    case system(call: String, errno: Int32)

    var code: AgentErrorCode {
        switch self {
        case .socketPathTooLong: .socketPathTooLong
        case .channelUnavailable: .channelUnavailable
        case .appNotRunning: .appNotRunning
        case .alreadyListening: .internalError
        case .unverifiedPeer: .unverifiedPeer
        case .timedOut: .timeout
        case .endOfStream, .truncatedFrame, .frameTooLarge, .emptyFrame, .malformedPayload:
            .protocolError
        case .system: .internalError
        }
    }

    var message: String {
        switch self {
        case .socketPathTooLong(let length):
            "The agent socket path is \(length) bytes; the system limit is \(AgentSocketPath.maxPathBytes). "
                + "A very long home-folder path can cause this."
        case .channelUnavailable(let reason):
            "The Gate425 agent channel is unavailable: \(reason)"
        case .appNotRunning:
            "Gate425 is not running. Run open -a Gate425 and retry."
        case .alreadyListening:
            "Another Gate425 instance already serves the agent channel."
        case .unverifiedPeer(let reason):
            "The other end of the agent channel failed its code-signing check: \(reason)"
        case .timedOut:
            "The agent channel timed out."
        case .endOfStream:
            "The connection closed unexpectedly."
        case .truncatedFrame:
            "The connection closed in the middle of a message."
        case .frameTooLarge(let length, let cap):
            "A message of \(length) bytes exceeds the \(cap)-byte limit."
        case .emptyFrame:
            "An empty message was received."
        case .malformedPayload(let reason):
            "A malformed message was received: \(reason)"
        case .system(let call, let errno):
            "\(call) failed: \(String(cString: strerror(errno))) (errno \(errno))."
        }
    }
}

/// Length-prefixed framing: a 4-byte **big-endian** unsigned length, then exactly that many
/// bytes of UTF-8 JSON. Big-endian is fixed by the protocol, not by the host (a native-endian
/// length would be right only by accident of the hardware).
///
/// The cap is checked on the 4-byte header, BEFORE a single payload byte is buffered: a hostile
/// peer announcing 4 GiB must cost us 4 bytes of reading, not 4 GiB of allocation.
enum AgentFrame {
    static let headerLength = 4
    /// Client → app.
    static let requestCap = 64 * 1024
    /// App → client. Every v1 answer is held to this.
    static let responseCap = 1024 * 1024
    /// The largest any answer can be. The server writes with this name, and it is `responseCap`:
    /// no op raises the ceiling.
    static let maximumResponseCap = responseCap

    /// The 4-byte prefix for a payload of `length` bytes.
    static func header(payloadLength length: Int, cap: Int) throws -> [UInt8] {
        guard length > 0 else { throw AgentChannelError.emptyFrame }
        guard length <= cap else { throw AgentChannelError.frameTooLarge(length: length, cap: cap) }
        let value = UInt32(length)
        return [
            UInt8(truncatingIfNeeded: value >> 24),
            UInt8(truncatingIfNeeded: value >> 16),
            UInt8(truncatingIfNeeded: value >> 8),
            UInt8(truncatingIfNeeded: value),
        ]
    }

    /// Header followed by payload, ready for one write.
    static func encode(_ payload: Data, cap: Int) throws -> Data {
        var frame = Data(try header(payloadLength: payload.count, cap: cap))
        frame.append(payload)
        return frame
    }

    /// The payload length a header announces, validated against `cap`.
    static func payloadLength(header: Data, cap: Int) throws -> Int {
        guard header.count == headerLength else { throw AgentChannelError.truncatedFrame }
        // Index from startIndex: a `Data` slice does not start at 0.
        let bytes = [UInt8](header)
        let value = UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3])
        // Compared as UInt64-safe Int: on a 64-bit host every UInt32 fits in Int.
        let length = Int(value)
        guard length > 0 else { throw AgentChannelError.emptyFrame }
        guard length <= cap else { throw AgentChannelError.frameTooLarge(length: length, cap: cap) }
        return length
    }
}

/// A bidirectional byte stream with deadlines — the socket, or a fake in tests.
///
/// Blocking by contract: callers run it on a thread they own (the CLI's main thread, or a
/// per-connection dispatch queue in the app), never on the Swift-concurrency cooperative pool.
protocol AgentByteStream: AnyObject {
    /// Exactly `count` bytes, or a throw: `.endOfStream(receivedBytes:)` if the peer closed first,
    /// `.timedOut` if `deadline` passed first.
    func readExactly(_ count: Int, deadline: ContinuousClock.Instant) throws -> Data
    /// All of `data`, or a throw.
    func writeAll(_ data: Data, deadline: ContinuousClock.Instant) throws
    func close()
}

/// Frame-level reads and writes over any `AgentByteStream`.
enum AgentFrameIO {
    /// One whole frame's payload.
    ///
    /// An orderly close before the first header byte is reported as `.endOfStream(receivedBytes:
    /// 0)`, which a server treats as "the client is done"; a close anywhere after that is
    /// `.truncatedFrame`.
    static func readFrame(
        from stream: any AgentByteStream,
        cap: Int,
        deadline: ContinuousClock.Instant
    ) throws -> Data {
        let header: Data
        do {
            header = try stream.readExactly(AgentFrame.headerLength, deadline: deadline)
        } catch AgentChannelError.endOfStream(let received) where received > 0 {
            throw AgentChannelError.truncatedFrame
        }
        let length = try AgentFrame.payloadLength(header: header, cap: cap)
        do {
            return try stream.readExactly(length, deadline: deadline)
        } catch AgentChannelError.endOfStream {
            throw AgentChannelError.truncatedFrame
        }
    }

    static func writeFrame(
        _ payload: Data,
        to stream: any AgentByteStream,
        cap: Int,
        deadline: ContinuousClock.Instant
    ) throws {
        try stream.writeAll(AgentFrame.encode(payload, cap: cap), deadline: deadline)
    }
}

/// JSON coding shared by both ends, so they agree on key order (sorted — stable for tests and
/// logs) and on never escaping `/`.
enum AgentJSONCoding {
    static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }

    static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            // The decoder's own description can quote the payload; keep only its kind.
            throw AgentChannelError.malformedPayload("not a valid \(T.self) object")
        }
    }
}
