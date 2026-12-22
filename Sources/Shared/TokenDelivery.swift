import Foundation

/// How `github_token`, `infisical_token`, and `kubernetes_token` return the minted token.
/// `file` travels to the app in `AgentRequest.delivery`: Gate425.app writes the files and
/// answers with paths. The `gate425` tool writes none.
enum MCPTokenDelivery: String, Sendable {
    /// The JSON reply includes `token`.
    case inline
    /// Token and helper fragments on disk; reply carries paths only.
    case file
}

/// The tool's check on a `delivery=file` reply. A running app older than the tool ignores
/// `delivery` and answers with the token; that reply is refused so it never reaches the caller.
enum TokenFileReply {
    static func verified(_ result: AgentJSON, op: String) throws(AgentCallError) -> AgentJSON {
        let kubernetes = op == AgentOp.kubernetesToken
        let pathKey = kubernetes ? "kubeconfig_file" : "token_file"
        guard case .object(let object) = result,
              object["token"] == nil,
              case .string(let path)? = object[pathKey],
              !path.isEmpty
        else {
            var message = "The running Gate425 app did not write a token file (it is older than "
                + "this gate425). A token was minted and discarded. "
            if kubernetes {
                message += "A Kubernetes ServiceAccount token cannot be revoked. "
            }
            message += "Quit and reopen Gate425, or call again with delivery=inline."
            throw AgentCallError(AgentWireError(code: .deliveryFailed, message: message))
        }
        return result
    }
}
