import Foundation
import os

/// Hand-rolled MCP over stdio: newline-delimited JSON-RPC 2.0, four methods.
///
/// Newline-delimited JSON-RPC framing: `initialize`, `tools/list`, `tools/call`,
/// `ping`; notifications (no `id`) ignored; same error codes. Tools are `catalog`, `github_token`,
/// `infisical_token`, `kubernetes_token`, `kv_env`, `repositories` and `status`. A tool failure returns
/// `isError: true` with the wire error, never a JSON-RPC transport error.
enum Gate425MCP {
    static let supportedProtocolVersions = ["2024-11-05", "2025-03-26", "2025-06-18"]
    static let fallbackProtocolVersion = "2025-03-26"

    static let parseError = -32700
    static let invalidRequest = -32600
    static let methodNotFound = -32601
    static let invalidParams = -32602
    static let internalError = -32603

    /// Written to stdout after re-exec, before the pending line is replayed.
    static let toolsListChangedNotification =
        #"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#
}

struct Gate425MCPServer {
    /// One channel call. The closure picks the timeout (`operation` for `github_token`,
    /// `connect` for `status`).
    var call: (AgentRequest, Duration) throws -> AgentJSON
    let session = Gate425MCPSession()
    /// Same string `gate425 --version` prints; `initialize` reports it as `serverInfo.version`.
    var versionLine: String
    /// Running MCP binary parts: always attached as `mcp`; fill `server` only when the broker omitted it. Empty keys omitted.
    var serverInfo: [String: String]
    init(
        versionLine: String,
        serverInfo: [String: String] = [:],
        call: @escaping (AgentRequest, Duration) throws -> AgentJSON
    ) {
        self.versionLine = versionLine
        self.serverInfo = serverInfo
        self.call = call
    }

    /// One JSON-RPC message. `nil` means write nothing (notification, or a blank line).
    func handle(_ line: String) -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }
        guard let data = trimmed.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data)
        else {
            return Gate425MCPCodec.error(id: nil, code: Gate425MCP.parseError, message: "Parse error")
        }
        guard let message = parsed as? [String: Any] else {
            return Gate425MCPCodec.error(id: nil, code: Gate425MCP.invalidRequest, message: "Invalid Request")
        }
        let id = message["id"]
        guard message.keys.contains("id") else { return nil }
        guard (message["jsonrpc"] as? String) == "2.0", let method = message["method"] as? String else {
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.invalidRequest, message: "Invalid Request")
        }
        if !Gate425MCPCodec.isValidID(id) {
            return Gate425MCPCodec.error(id: nil, code: Gate425MCP.invalidRequest, message: "Invalid Request")
        }

        switch method {
        case "initialize":
            session.clientName = Gate425MCPSession.clientName(fromInitializeParams: message["params"])
            return Gate425MCPCodec.result(id: id, value: initializeResult(message["params"]))
        case "ping":
            return Gate425MCPCodec.result(id: id, value: [String: Any]())
        case "tools/list":
            return Gate425MCPCodec.result(id: id, value: ["tools": Gate425MCPTools.definitions()])
        case "tools/call":
            return callTool(id: id, params: message["params"])
        default:
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.methodNotFound, message: "Method not found")
        }
    }

    /// After re-exec: restore client name, emit `tools/list_changed`, then handle the pending line.
    func responsesAfterResume(clientName: String?, line: String) -> [String] {
        session.clientName = clientName
        var lines = [Gate425MCP.toolsListChangedNotification]
        if let response = handle(line) {
            lines.append(response)
        }
        return lines
    }

    private func initializeResult(_ params: Any?) -> [String: Any] {
        var version = Gate425MCP.fallbackProtocolVersion
        if let object = params as? [String: Any],
           let offered = object["protocolVersion"] as? String,
           Gate425MCP.supportedProtocolVersions.contains(offered) {
            version = offered
        }
        return [
            "protocolVersion": version,
            "capabilities": ["tools": ["listChanged": true]],
            "serverInfo": ["name": "gate425", "version": versionLine],
        ]
    }

    private func callTool(id: Any?, params: Any?) -> String {
        guard let params = params as? [String: Any], let name = params["name"] as? String else {
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.invalidParams, message: "tools/call needs a name")
        }
        let arguments: [String: AgentJSON]
        if params["arguments"] == nil {
            arguments = [:]
        } else if let raw = params["arguments"] as? [String: Any],
                  let object = Gate425MCPCodec.agentObject(raw) {
            arguments = object
        } else {
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.invalidParams, message: "arguments must be an object")
        }

        let request: AgentRequest
        let timeout: Duration
        let delivery: MCPTokenDelivery
        do {
            (request, timeout, delivery) = try Gate425MCPTools.request(name: name, arguments: arguments)
        } catch {
            // Wire codes such as permissions_required / unknown-preset bad_request are tool
            // errors (isError + code), so the agent can key on them; other malformed args stay
            // JSON-RPC invalidParams.
            if error.code == AgentErrorCode.permissionsRequired.rawValue
                || (error.code == AgentErrorCode.badRequest.rawValue && error.message.hasPrefix("Unknown preset"))
                || (error.code == AgentErrorCode.badRequest.rawValue && error.message.hasPrefix("delivery must"))
            {
                let text = "{\"code\":\(Gate425MCPCodec.quoted(error.code)),\"message\":\(Gate425MCPCodec.quoted(error.message))}"
                return Gate425MCPCodec.result(id: id, value: Gate425MCPTools.content(text, isError: true))
            }
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.invalidParams, message: error.message)
        }
        let tagged = request.withClient(session.clientName)
            .withDelivery(delivery == .file ? delivery.rawValue : nil)

        do {
            let result = try call(tagged, timeout)
            let text: String
            if delivery == .file {
                // The app wrote the files; this process only refuses a reply that still holds a token.
                text = try Gate425MCPCodec.text(of: TokenFileReply.verified(result, op: request.op))
            } else if name == "catalog" || name == "status" {
                text = try Gate425MCPCodec.text(of: Self.mergingServerInfo(serverInfo, into: result))
            } else if name == "aws_credential" {
                // Inline only, never a file. The wire object is cut into the
                // tool's reply shape; a shape the mapper does not know is a protocol error.
                guard let reply = AwsCredentialWire.mcpReply(from: result) else {
                    throw AgentCallError(AgentWireError(
                        code: .protocolError,
                        message: "aws_credential result had an unexpected shape"
                    ))
                }
                text = try Gate425MCPCodec.text(of: reply)
            } else {
                // `kv_env` lands here on purpose: its values go back inline and are never written
                // to disk (owner, 2026-12-09).
                text = try Gate425MCPCodec.text(of: result)
            }
            return Gate425MCPCodec.result(id: id, value: Gate425MCPTools.content(text, isError: false))
        } catch let error as AgentCallError {
            let text = "{\"code\":\(Gate425MCPCodec.quoted(error.code)),\"message\":\(Gate425MCPCodec.quoted(error.message))}"
            return Gate425MCPCodec.result(id: id, value: Gate425MCPTools.content(text, isError: true))
        } catch {
            // The host only sees "Internal error"; the cause goes to the log. Errors here are
            // delivery/codec failures (paths, coding keys), never token values.
            AgentTrace.mcp.error(
                "mcp \(name, privacy: .public) internal error: \(String(describing: error), privacy: .public)"
            )
            return Gate425MCPCodec.error(id: id, code: Gate425MCP.internalError, message: "Internal error")
        }
    }

    /// Attach local MCP fields as `mcp`. Preserve broker `server` when present; otherwise copy local fields into `server` for local-only / old-gate replies.
    static func mergingServerInfo(_ serverInfo: [String: String], into result: AgentJSON) -> AgentJSON {
        guard !serverInfo.isEmpty, case .object(var object) = result else { return result }
        guard let local = VersionLine.versionObject(serverInfo) else { return result }
        object["mcp"] = local
        if object["server"] == nil {
            object["server"] = local
        }
        return .object(object)
    }
}

/// Per-connection MCP state shared by every copy of the server value.
final class Gate425MCPSession: @unchecked Sendable {
    /// `clientInfo.name` plus `version` from `initialize`, at most 64 characters. UNTRUSTED.
    var clientName: String?

    static let maxClientNameLength = 64

    static func clientName(fromInitializeParams params: Any?) -> String? {
        guard let params = params as? [String: Any],
              let info = params["clientInfo"] as? [String: Any],
              let name = (info["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty
        else { return nil }
        let version = (info["version"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let full = version.map { $0.isEmpty ? name : "\(name) \($0)" } ?? name
        return String(full.prefix(maxClientNameLength))
    }
}

enum Gate425MCPTools {
    static func definitions() -> [[String: Any]] {
        [
            tool(
                "catalog",
                "Returns grant limits, GitHub Apps, Infisical identities, clusters, AWS/R2 profiles and KV sources.",
                properties: [:],
                required: ["reason"]
            ),
            tool(
                "github_token",
                "GitHub App token. Reuse by default with >45 min left. cached=true on reuse. GH_TOKEN=\"$(cat <token_file>)\" gh …",
                properties: [
                    "owner": stringProperty("GitHub user or org."),
                    "repo": stringProperty("Bare name; not with repos. Neither: all repos of the installation."),
                    "repos": [
                        "type": "array",
                        "items": ["type": "string"],
                        "minItems": 1,
                        "maxItems": 10,
                        "description": "1-10 bare names; not with repo.",
                    ],
                    "permissions": [
                        "type": "object",
                        "additionalProperties": ["type": "string"],
                        "description": "{\"contents\":\"read\"}; levels read|write|admin. This or preset; replaces preset.",
                    ],
                    "preset": stringProperty("read_repo|open_pr|manage_issues. This or permissions."),
                    "ttl_seconds": integerProperty("Grant lifetime."),
                    "min_remaining_minutes": [
                        "type": "integer",
                        "minimum": GitHubTokenArguments.minRemainingMinutesRange.lowerBound,
                        "maximum": GitHubTokenArguments.minRemainingMinutesRange.upperBound,
                        "description": "Require at least this many minutes until token expiry (1-59). The grant may end sooner (ttl_seconds).",
                    ],
                    "app": stringProperty("App id or catalog alias."),
                    "delivery": stringProperty(
                        "inline|file. file: git -c include.path=<git_config_file> … or curl -H @<curl_header_file> …"
                    ),
                ],
                required: ["reason", "owner"]
            ),
            tool(
                "infisical_token",
                "Returns an Infisical identity token. Allowed-secrets identities: CLI gate425 infisical-secrets.",
                properties: [
                    "identity": stringProperty("Catalog id or display_name; required if more than one."),
                    "ttl_seconds": integerProperty("Grant lifetime."),
                    "delivery": stringProperty("inline|file."),
                ],
                required: ["reason"]
            ),
            tool(
                "kubernetes_token",
                "Returns a ServiceAccount token. File delivery: kubectl --kubeconfig <kubeconfig_file> …",
                properties: [
                    "cluster": stringProperty("Catalog id or alias; required if more than one."),
                    "ttl_seconds": integerProperty("Grant lifetime."),
                    "expiration_seconds": integerProperty("Token lifetime, at least 600."),
                    "delivery": stringProperty("inline|file."),
                ],
                required: ["reason"]
            ),
            tool(
                "kv_env",
                "Returns env secrets of one KV source inline: {secrets, missing}; no secrets if any key is missing.",
                properties: [
                    "source": stringProperty("Exactly one of source or uid."),
                    "uid": stringProperty("Exactly one of source or uid."),
                    "keys": [
                        "type": "array",
                        "items": ["type": "string"],
                        "minItems": 1,
                        "maxItems": 100,
                        "description": "1-100 distinct env var names.",
                    ],
                ],
                required: ["reason", "keys"]
            ),
            tool(
                "aws_credential",
                "Returns one AWS/R2 profile inline: access key id, secret access key, session token if any.",
                properties: [
                    "profile": stringProperty("Exactly one of profile or uid."),
                    "uid": stringProperty("Exactly one of profile or uid."),
                ],
                required: ["reason"]
            ),
            tool(
                "repositories",
                "Returns repository names your live GitHub grant covers for an owner; call github_token first.",
                properties: [
                    "owner": stringProperty("GitHub user or org."),
                    "app": stringProperty("App id or catalog alias."),
                ],
                required: ["reason", "owner"]
            ),
            tool(
                "status",
                "Returns your live grants, without tokens.",
                properties: [:],
                required: ["reason"]
            ),
        ]
    }

    static func request(
        name: String,
        arguments: [String: AgentJSON]
    ) throws(AgentCallError) -> (AgentRequest, Duration, MCPTokenDelivery) {
        switch name {
        case "catalog":
            let reason = try requiredReason(arguments)
            return (AgentRequest(op: AgentOp.catalog, reason: reason), AgentClientTimeout.connect, .inline)
        case "github_token":
            let delivery = try parseDelivery(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "delivery")
            return (
                try GitHubTokenArguments.makeRequest(fromMCP: stripped),
                AgentClientTimeout.operation,
                delivery
            )
        case "infisical_token":
            let delivery = try parseDelivery(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "delivery")
            let reason = try requiredReason(stripped)
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedInfisicalTokenArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.infisicalToken, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                delivery
            )
        case "kubernetes_token":
            let delivery = try parseDelivery(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "delivery")
            let reason = try requiredReason(stripped)
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedKubernetesTokenArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.kubernetesToken, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                delivery
            )
        case "kv_env":
            // No `delivery`: a file would put secret values on disk, so the reply is inline only.
            // `delivery` is not stripped, so the shared parser refuses it as an unknown argument.
            let reason = try requiredReason(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedKVEnvArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.kvEnv, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                .inline
            )
        case "aws_credential":
            // No `delivery`: a file would put the secret on disk, so the reply is inline only.
            // `delivery` is not stripped, so the shared parser refuses it as an unknown argument.
            // Exactly one selector, unlike the wire (which lets the broker pick a single profile).
            let reason = try requiredReason(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedAwsCredentialArguments.parse(stripped)
            guard parsed.profile != nil || parsed.uid != nil else {
                throw AgentCallError(AgentWireError(
                    code: .badRequest,
                    message: "Pass exactly one of profile or uid."
                ))
            }
            return (
                AgentRequest(op: AgentOp.awsCredential, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                .inline
            )
        case "repositories":
            let reason = try requiredReason(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedRepositoriesArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.repositories, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                .inline
            )
        case "status":
            let reason = try requiredReason(arguments)
            return (AgentRequest(op: AgentOp.status, reason: reason), AgentClientTimeout.connect, .inline)
        default:
            throw AgentCallError(AgentWireError(code: .badRequest, message: "Unknown tool \(name)."))
        }
    }

    /// `delivery` absent/null → `inline`. Unknown string → `bad_request`.
    static func parseDelivery(_ arguments: [String: AgentJSON]) throws(AgentCallError) -> MCPTokenDelivery {
        switch arguments["delivery"] {
        case nil, .null?:
            return .inline
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let value = MCPTokenDelivery(rawValue: trimmed) else {
                throw AgentCallError(AgentWireError(
                    code: .badRequest,
                    message: "delivery must be inline or file."
                ))
            }
            return value
        default:
            throw AgentCallError(AgentWireError(
                code: .badRequest,
                message: "delivery must be a string."
            ))
        }
    }

    static func content(_ text: String, isError: Bool) -> [String: Any] {
        [
            "content": [["type": "text", "text": text]],
            "isError": isError,
        ]
    }

    private static func requiredReason(_ arguments: [String: AgentJSON]) throws(AgentCallError) -> String {
        guard case .string(let reason) = arguments["reason"] ?? .null else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "reason is required."))
        }
        let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw AgentCallError(AgentWireError(code: .badRequest, message: "reason is required."))
        }
        return trimmed
    }

    private static func tool(
        _ name: String,
        _ description: String,
        properties: [String: Any],
        required: [String]
    ) -> [String: Any] {
        var props = properties
        props["reason"] = stringProperty("Shown to the approver.")
        return [
            "name": name,
            "description": description,
            "inputSchema": [
                "type": "object",
                "properties": props,
                "required": required,
            ],
        ]
    }

    private static func stringProperty(_ description: String) -> [String: Any] {
        ["type": "string", "description": description]
    }

    private static func integerProperty(_ description: String) -> [String: Any] {
        ["type": "integer", "description": description]
    }
}

/// JSON-RPC encoding that keeps the caller's id type (number stays a number).
enum Gate425MCPCodec {
    static func isValidID(_ id: Any?) -> Bool {
        guard let id else { return false }
        if id is NSNull || id is String { return true }
        guard let number = id as? NSNumber else { return false }
        return CFGetTypeID(number) != CFBooleanGetTypeID()
    }

    static func result(id: Any?, value: Any) -> String {
        encode(["jsonrpc": "2.0", "id": id ?? NSNull(), "result": value])
    }

    static func error(id: Any?, code: Int, message: String) -> String {
        encode([
            "jsonrpc": "2.0",
            "id": id ?? NSNull(),
            "error": ["code": code, "message": message],
        ])
    }

    static func agentObject(_ raw: [String: Any]) -> [String: AgentJSON]? {
        guard JSONSerialization.isValidJSONObject(raw),
              let data = try? JSONSerialization.data(withJSONObject: raw),
              let value = try? AgentJSONCoding.decode(AgentJSON.self, from: data),
              case .object(let object) = value
        else { return nil }
        return object
    }

    static func text(of value: AgentJSON) throws -> String {
        let data = try AgentJSONCoding.encode(value)
        return String(decoding: data, as: UTF8.self)
    }

    static func quoted(_ value: String) -> String {
        var escaped = "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\\": escaped += "\\\\"
            case "\"": escaped += "\\\""
            case "\n": escaped += "\\n"
            case "\r": escaped += "\\r"
            case "\t": escaped += "\\t"
            default:
                if scalar.value < 0x20 {
                    escaped += String(format: "\\u%04x", scalar.value)
                } else {
                    escaped.append(Character(scalar))
                }
            }
        }
        escaped += "\""
        return escaped
    }

    private static func encode(_ object: [String: Any]) -> String {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]),
              let text = String(data: data, encoding: .utf8)
        else {
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
        }
        return text
    }
}
