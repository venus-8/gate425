import Foundation
import os

/// Owns the app's end of the agent channel: at most one listener per process.
///
/// Started at app launch by `Gate425AppDelegate`, independent of any window. Not started under a
/// test host or `-ui-testing`: the unit suite is hosted inside a Gate425 process, and a test host
/// claiming the real App Group socket would answer — or, via the ownership lock, block — a real
/// Gate425 running next to it.
@MainActor
final class ChannelHost {
    private static let logger = Logger(subsystem: "app.gate425", category: "agent-channel")

    private let handler: any AgentRequestHandling
    private var server: (any AgentServerTransport)?
    private var didStart = false

    init(handler: any AgentRequestHandling) {
        self.handler = handler
    }

    /// Whether this process should serve the channel at all.
    nonisolated static func shouldServe(environment: [String: String], isUITesting: Bool) -> Bool {
        guard !isUITesting else { return false }
        return !isHostedTestProcess(environment: environment)
    }

    /// Xcode injects these for every hosted test run (unit). An app an XCUITest launches is a
    /// separate process; callers still check `-ui-testing` on their own.
    nonisolated static func isHostedTestProcess(environment: [String: String]) -> Bool {
        environment["XCTestConfigurationFilePath"] != nil
            || environment["XCTestBundlePath"] != nil
            || environment["XCTestSessionIdentifier"] != nil
    }

    /// Idempotent: the first call decides, later calls are no-ops.
    func startIfNeeded(isUITesting: Bool = false) {
        guard !didStart else { return }
        didStart = true
        guard Self.shouldServe(
            environment: ProcessInfo.processInfo.environment,
            isUITesting: isUITesting
        ) else {
            return
        }
        startListening()
    }

    func stop() {
        guard let server else { return }
        server.stop()
        self.server = nil
        Self.logger.notice("agent channel stopped")
    }

    private func startListening() {
        guard server == nil else { return }
        let logger = Self.logger
        do {
            let server = UnixSocketAgentServer(
                directory: try AgentSocketPath.channelDirectory(),
                // The code-signing check, then the client identity from the audit token's pid:
                // the grant is keyed by that identity, never by anything on the wire.
                clientVerifier: ClientIdentifyingPeerVerifier(
                    base: CodeSigningPeerVerifier(requirement: AgentChannelIdentity.clientRequirement)
                ),
                log: { message in logger.notice("\(message, privacy: .public)") }
            )
            try server.start(handler: handler)
            self.server = server
        } catch let error as AgentChannelError {
            // Not fatal: the app works without the agent channel. `alreadyListening` is the
            // expected outcome for a second running instance.
            logger.error(
                "agent channel not started: \(error.code.rawValue, privacy: .public): \(error.message, privacy: .public)"
            )
        } catch {
            logger.error("agent channel not started: \(String(describing: error), privacy: .public)")
        }
    }
}
