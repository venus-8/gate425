import Foundation

/// Maps relay wire payloads onto broker / agent types. Keeps ApprovalProtocol free of
/// AgentChannel dependencies.
enum RelayBrokerBridge {
    /// `RelayWireIdentity` → `AgentClientIdentity` + optional pid for `AgentPeer`.
    static func peer(from identity: RelayWireIdentity) -> AgentPeer? {
        guard let kind = kind(from: identity.kind) else { return nil }
        let client = AgentClientIdentity(
            key: identity.key,
            kind: kind,
            displayName: identity.displayName,
            detail: identity.detail
        )
        return AgentPeer(pid: identity.pid, client: client)
    }

    /// Verified local peer → wire identity for a `relayCall` (never `request.client`).
    static func wireIdentity(from peer: AgentPeer) -> RelayWireIdentity {
        RelayWireIdentity(
            key: peer.client.key,
            kind: kindString(peer.client.kind),
            displayName: peer.client.displayName,
            detail: peer.client.detail,
            pid: peer.pid
        )
    }

    static func kind(from raw: String) -> AgentClientIdentity.Kind? {
        switch raw {
        case "application": .application
        case "executable": .executable
        case "agentCLI": .agentCLI
        case "interpreter": .interpreter
        case "terminal": .terminal
        case "unattributed": .unattributed
        default: nil
        }
    }

    static func kindString(_ kind: AgentClientIdentity.Kind) -> String {
        switch kind {
        case .application: "application"
        case .executable: "executable"
        case .agentCLI: "agentCLI"
        case .interpreter: "interpreter"
        case .terminal: "terminal"
        case .unattributed: "unattributed"
        }
    }

    /// Decodes the agent args object from `relayArgs` JSON bytes.
    static func args(from data: Data?) -> [String: AgentJSON]? {
        guard let data, !data.isEmpty else { return [:] }
        guard let json = try? JSONDecoder().decode(AgentJSON.self, from: data) else { return nil }
        guard case .object(let object) = json else { return nil }
        return object
    }

    /// Encodes an `AgentJSON` success result for `relayResult`.
    static func encodeResult(_ result: AgentJSON) -> Data? {
        try? AgentJSONCoding.encode(result)
    }

    /// Encodes `{code,message}` for `relayError`.
    static func encodeError(code: String, message: String) -> Data? {
        struct WireError: Codable {
            let code: String
            let message: String
        }
        return try? JSONEncoder().encode(WireError(code: code, message: message))
    }
}

/// Seam the coordinator calls so tests can inject a fake without a full `Broker`.
/// `host` is always the paired `relayID` uuid string; `relayName` is the paired display name.
protocol RelayBrokerDispatching: Sendable {
    func catalog(for client: AgentClientIdentity, host: String?) async -> AgentJSON
    func status(for client: AgentClientIdentity, host: String?) async -> AgentJSON
    /// All grants for the paired relay host; no tokens.
    func status(forHost host: String) async -> AgentJSON
    func githubToken(
        arguments: ValidatedGitHubTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func infisicalToken(
        arguments: ValidatedInfisicalTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func infisicalSecrets(
        arguments: ValidatedInfisicalSecretsArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func kubernetesToken(
        arguments: ValidatedKubernetesTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func kvEnv(
        arguments: ValidatedKVEnvArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func awsCredential(
        arguments: ValidatedAwsCredentialArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func walletAddress(
        arguments: ValidatedWalletAddressArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func walletSend(
        arguments: ValidatedWalletSendArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func repositories(
        arguments: ValidatedRepositoriesArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure>
    func endGrants(forHost host: String) async
}

/// Live bridge onto the composition-root `Broker`.
struct BrokerRelayDispatcher: RelayBrokerDispatching {
    let broker: Broker

    func catalog(for client: AgentClientIdentity, host: String?) async -> AgentJSON {
        await broker.catalog(for: client, host: host).json
    }

    func status(for client: AgentClientIdentity, host: String?) async -> AgentJSON {
        let grants = await broker.status(for: client, host: host)
        return GrantSummary.statusJSON(grants, server: VersionLine.processServerFields())
    }

    func status(forHost host: String) async -> AgentJSON {
        GrantSummary.statusJSON(
            await broker.status(forHost: host),
            server: VersionLine.processServerFields()
        )
    }

    func githubToken(
        arguments: ValidatedGitHubTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.githubToken(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func infisicalToken(
        arguments: ValidatedInfisicalTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.infisicalToken(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func infisicalSecrets(
        arguments: ValidatedInfisicalSecretsArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.infisicalSecrets(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func kubernetesToken(
        arguments: ValidatedKubernetesTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.kubernetesToken(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func kvEnv(
        arguments: ValidatedKVEnvArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.kvEnv(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func awsCredential(
        arguments: ValidatedAwsCredentialArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.awsCredential(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func walletAddress(
        arguments: ValidatedWalletAddressArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.walletAddress(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func walletSend(
        arguments: ValidatedWalletSendArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.walletSend(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func repositories(
        arguments: ValidatedRepositoriesArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?
    ) async -> Result<AgentJSON, BrokerFailure> {
        switch await broker.repositories(
            arguments, reason: reason, peer: peer, host: host, relayName: relayName
        ) {
        case .success(let reply): .success(reply.json)
        case .failure(let failure): .failure(failure)
        }
    }

    func endGrants(forHost host: String) async {
        await broker.endGrants(forHost: host)
    }
}

/// One continuous deadline from Gate receipt through all queue turns and owner approval.
/// Task-local so the same deadline reaches every broker entry point, including its key queue.
/// Direct calls have no relay budget. The detached authorizer is bounded by the broker timer.
struct RelayApprovalBudget: Sendable {
    @TaskLocal static var current: RelayApprovalBudget?
    static let seconds = ApprovalWait.maximumSeconds + 5
    static let expired = BrokerFailure(.timeout, "The relay approval deadline expired while waiting for authorization.")

    private let end: ContinuousClock.Instant
    private let now: @Sendable () -> ContinuousClock.Instant

    init(now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.now = now
        end = now().advanced(by: .seconds(Self.seconds))
    }

    var remaining: TimeInterval { now().seconds(until: end) }
}
