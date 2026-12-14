import Foundation

/// The app's answer to the agent channel: `ping`, and `status` / `catalog` / `github_token` /
/// `infisical_token` / `infisical_secrets` / `kubernetes_token` / `repositories` through the
/// broker. The peer's client identity (from `ClientIdentifyingPeerVerifier`) is the only input
/// that decides who the caller is; `request.client` is never read.
struct BrokerRequestHandler: AgentRequestHandling {
    let broker: Broker

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch request.op {
        case AgentOp.ping:
            return .success(id: request.id, result: AgentOp.pingResult)
        case AgentOp.status:
            let grants = await broker.status(for: peer.client)
            return .success(
                id: request.id,
                result: GrantSummary.statusJSON(grants, server: VersionLine.processServerFields())
            )
        case AgentOp.catalog:
            let reply = await broker.catalog(for: peer.client)
            return .success(id: request.id, result: reply.json)
        case AgentOp.githubToken:
            let arguments: ValidatedGitHubTokenArguments
            do {
                arguments = try ValidatedGitHubTokenArguments.parse(request.args)
            } catch {
                return .failure(id: request.id, code: error.code, message: error.message)
            }
            switch await broker.githubToken(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.repositories:
            let arguments: ValidatedRepositoriesArguments
            do {
                arguments = try ValidatedRepositoriesArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.repositories(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.infisicalToken:
            let arguments: ValidatedInfisicalTokenArguments
            do {
                arguments = try ValidatedInfisicalTokenArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.infisicalToken(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.infisicalSecrets:
            let arguments: ValidatedInfisicalSecretsArguments
            do {
                arguments = try ValidatedInfisicalSecretsArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.infisicalSecrets(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.kubernetesToken:
            let arguments: ValidatedKubernetesTokenArguments
            do {
                arguments = try ValidatedKubernetesTokenArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.kubernetesToken(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.awsCredential:
            let arguments: ValidatedAwsCredentialArguments
            do {
                arguments = try ValidatedAwsCredentialArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.awsCredential(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
#if !GATE425_STORE
        case AgentOp.walletAddress:
            let arguments: ValidatedWalletAddressArguments
            do {
                arguments = try ValidatedWalletAddressArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.walletAddress(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        case AgentOp.walletSend:
            let arguments: ValidatedWalletSendArguments
            do {
                arguments = try ValidatedWalletSendArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.walletSend(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
#endif
        case AgentOp.kvEnv:
            let arguments: ValidatedKVEnvArguments
            do {
                arguments = try ValidatedKVEnvArguments.parse(request.args)
            } catch {
                let code = AgentErrorCode(rawValue: error.code) ?? .badRequest
                return .failure(id: request.id, code: code, message: error.message)
            }
            switch await broker.kvEnv(arguments, reason: request.reason, peer: peer) {
            case .success(let reply):
                return .success(id: request.id, result: reply.json)
            case .failure(let failure):
                return .failure(id: request.id, code: failure.code, message: failure.message)
            }
        default:
            // Unreachable: the processor rejects unknown ops before the handler runs.
            return .failure(id: request.id, code: .internalError, message: "Unhandled op.")
        }
    }
}
