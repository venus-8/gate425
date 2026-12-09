import Foundation
import os

/// Per-step timing for one agent call, on both ends of the channel.
///
/// Both `gate425` and the app log with subsystem `app.gate425`, so one `log show` covers the whole
/// round trip. `notice` is persisted (`info` is not). Only op names, request ids, durations and
/// reason enums are ever logged; never a token, a key, or a secret.
enum AgentTrace {
    /// `gate425`'s side: the stdio loop, the retry wrapper and the socket transport.
    static let client = Logger(subsystem: "app.gate425", category: "agent-client")
    /// The app's side: the connection session and the handling of a request.
    static let server = Logger(subsystem: "app.gate425", category: "agent-channel")
    /// `gate425 mcp` process lifecycle: start, re-exec, stdin EOF, termination signal, and the
    /// JSON-RPC internal-error catch-all. Without it a dead MCP child leaves no cause.
    static let mcp = Logger(subsystem: "app.gate425", category: "mcp")

    /// Elapsed time since `start` in whole milliseconds.
    static func ms(since start: ContinuousClock.Instant) -> Int {
        let (seconds, attoseconds) = start.duration(to: .now).components
        return Int(seconds) * 1000 + Int(attoseconds / 1_000_000_000_000_000)
    }

    /// The first eight characters of a request id tie a `gate425` line to the app's line for the
    /// same call.
    static func short(_ id: String?) -> String {
        guard let id else { return "-" }
        return String(id.prefix(8))
    }
}
