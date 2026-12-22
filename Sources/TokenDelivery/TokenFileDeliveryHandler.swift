import Foundation

/// Serves `delivery=file` in the app, around the mode-aware handler. The broker (gate mode) or
/// the paired gate (relay mode, which is never sent `delivery`) answers inline; the files are
/// written here, on the agent's Mac.
struct TokenFileDeliveryHandler: AgentRequestHandling {
    let inner: any AgentRequestHandling
    let folders: TokenFolderStore
    var now: @Sendable () -> Date = { Date() }

    func handle(_ request: AgentRequest, from peer: AgentPeer) async -> AgentResponse {
        switch request.delivery {
        case nil, MCPTokenDelivery.inline.rawValue:
            return await inner.handle(request, from: peer)
        case MCPTokenDelivery.file.rawValue:
            break
        default:
            return .failure(id: request.id, code: .badRequest, message: "delivery must be inline or file.")
        }
        guard [AgentOp.githubToken, AgentOp.infisicalToken, AgentOp.kubernetesToken].contains(request.op) else {
            return .failure(
                id: request.id,
                code: .badRequest,
                message: "delivery=file applies to github_token, infisical_token and kubernetes_token."
            )
        }
        // Before the broker: a folder that cannot take the files must cost no approval and no mint.
        do {
            try prepareFolder()
        } catch {
            return .failure(id: request.id, code: .deliveryFailed, message: error.message)
        }
        let response = await inner.handle(request.withDelivery(nil), from: peer)
        guard response.ok, let result = response.result else { return response }
        do {
            return .success(id: request.id, result: try write(result, op: request.op))
        } catch {
            return .failure(id: request.id, code: .deliveryFailed, message: error.message)
        }
    }

    private func prepareFolder() throws(AgentCallError) {
        let access: TokenFolderStore.Access
        do {
            access = try folders.open()
        } catch {
            let message = switch error {
            case .notChosen:
                "delivery=file needs a token folder and none is chosen. Choose one in "
                    + "Gate425 Settings › MCP, or call again with delivery=inline. No token was minted."
            case .unavailable(let detail):
                MCPTokenFileDelivery.folderUnusable(detail)
            }
            throw AgentCallError(AgentWireError(code: .deliveryFailed, message: message))
        }
        defer { access.end() }
        do {
            try MCPTokenFileDelivery(root: access.root).prepare()
        } catch let error as AgentCallError {
            throw error
        } catch {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: MCPTokenFileDelivery.folderUnusable(error.localizedDescription)
            ))
        }
    }

    private func write(_ result: AgentJSON, op: String) throws(AgentCallError) -> AgentJSON {
        let extra = op == AgentOp.kubernetesToken ? MCPTokenFileDelivery.kubernetesUndeliverableSentence : nil
        func undeliverable(_ detail: String) -> AgentCallError {
            AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: MCPTokenFileDelivery.mintedButUndeliverable(detail, extraSentence: extra)
            ))
        }
        let access: TokenFolderStore.Access
        do {
            access = try folders.open()
        } catch {
            throw undeliverable("the token folder is no longer available.")
        }
        defer { access.end() }
        let files = MCPTokenFileDelivery(root: access.root)
        do {
            if op == AgentOp.kubernetesToken {
                return try files.deliverKubernetesKubeconfigReply(from: result, now: now())
            }
            return try files.deliverFileReply(
                from: result,
                now: now(),
                includeHelpers: op == AgentOp.githubToken
            )
        } catch let error as AgentCallError {
            throw error
        } catch {
            throw undeliverable("could not write token files.")
        }
    }
}
