import Foundation
import os

/// Hand-rolled MCP over stdio: newline-delimited JSON-RPC 2.0, four methods.
///
/// Newline-delimited JSON-RPC framing: `initialize`, `tools/list`, `tools/call`,
/// `ping`; notifications (no `id`) ignored; same error codes. Tools are `catalog`, `github_token`,
/// `infisical_token`, `kubernetes_token`, `kv_env`, `repositories` and `status` (and the wallet
/// tools). A tool failure returns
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
    /// File delivery root for `delivery=file`. Tests inject a temp directory.
    var tokenFiles: MCPTokenFileDelivery
    /// Wall clock for purge and file name epochs. Tests pin edges.
    var now: @Sendable () -> Date

    init(
        versionLine: String,
        serverInfo: [String: String] = [:],
        tokenFiles: MCPTokenFileDelivery = MCPTokenFileDelivery(),
        now: @escaping @Sendable () -> Date = { Date() },
        call: @escaping (AgentRequest, Duration) throws -> AgentJSON
    ) {
        self.versionLine = versionLine
        self.serverInfo = serverInfo
        self.tokenFiles = tokenFiles
        self.now = now
        self.call = call
    }

    /// `gate425 <short> (<build>)` appended to the catalog tool description when both parts exist.
    var catalogBuildLabel: String? {
        VersionLine.catalogBuildLabel(from: serverInfo)
    }

    /// Drop expired token files. Call on MCP process start and before each token tool.
    func purgeExpiredTokenFiles() {
        tokenFiles.purgeExpired(now: now())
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
            return Gate425MCPCodec.result(
                id: id,
                value: ["tools": Gate425MCPTools.definitions(catalogBuildLabel: catalogBuildLabel)]
            )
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
            "instructions": """
            Pass delivery=file when you can read the returned paths; use inline only when the host cannot. \
            Call catalog first: it returns this client's kind, the current ttl_hours bounds \
            (Settings range capped by the policy ceiling), elevation_ttl_hours, the normal \
            permission tier, elevated_when (when a request needs a separate elevation approval), \
            and the configured GitHub Apps (no key material). gate425 hands out short-lived \
            GitHub App installation tokens under a time-boxed grant. infisical_token mints for \
            an Infisical machine identity imported in Gate425, the full scope of that identity; \
            call catalog first and pass identity when more than one is listed. Approval is Touch \
            ID on this Mac, once per identity. delivery=file for infisical_token writes only a \
            .token file. kubernetes_token mints a short-lived ServiceAccount credential for a \
            cluster imported in Gate425; call catalog first and pass cluster when more than one \
            is listed. kv_env returns static environment secrets of one KV source imported in \
            Gate425 (source or uid from catalog, plus keys); values come back inline in the reply, \
            all or nothing, and are never written to a file; Touch ID on this Mac once per source \
            per grant. aws_credential returns the access key id, secret and optional session token \
            of one AWS/R2 profile imported in Gate425 (profile or uid from catalog); values come \
            back inline in the reply and are never written to a file; Touch ID on this Mac once \
            per profile per grant. github_token needs owner, reason, and \
            either a non-empty permissions object (example {\"contents\":\"read\"}) or a preset: \
            read_repo → {contents:read}; open_pr → {contents:write, pull_requests:write}; \
            manage_issues → {issues:write}. Explicit non-empty permissions replace the preset. \
            Optionally repo or repos (1…10 bare names), ttl_hours (login only; elevation uses \
            elevation_ttl_hours), app (App id or catalog alias), and delivery (inline default, \
            or file). Prefer delivery=file when you can run git -c include.path=…, \
            GH_TOKEN=\"$(cat <token_file>)\" <cmd> (gh, or git when -c is refused and \
            credential.helper is gh), or curl -H @file so the raw token stays out of this \
            context; use inline when the host cannot read the files. Neither permissions nor preset → permissions_required; \
            unknown preset → bad_request. A first normal request for an owner is a login; further \
            normal requests for that owner reuse it. While that login is still live, pass \
            ttl_hours (see catalog max) when the work should run longer than grant_expires_at: \
            if now plus ttl_hours is later, the grant end moves there with no new approval and \
            one audit line. A shorter ttl_hours does not shrink it. Omitting ttl_hours does not \
            move it. \
            After the grant has ended, the next login asks again. A GitHub installation token \
            still expires in about one hour; mint again under the grant. The same live-login \
            extension applies to infisical_token and kubernetes_token. Owner-wide repos, admin, \
            or any permission \
            outside/above the normal tier need a separate elevation approval. Other refusals \
            (app_not_installed, not_configured) point at catalog or Settings. The person approves \
            in the Gate425 app. repositories lists the repository names a live grant for an owner \
            covers (GET /installation/repositories); args owner, optional app, reason; no live \
            grant → not_found (call github_token first); never returns a token and never shows an \
            approval sheet. status returns the caller's live grants (grant id, App, grant and \
            token expiries, served_without_prompt) with no tokens. Every tool requires reason, \
            which is shown to that person. Do not add a timeout of your own for github_token: \
            the app ends an unanswered approval itself. If the build named in the catalog tool \
            description differs from mcp in a catalog reply, this host's tool list is stale; \
            ask the user to reconnect the gate425 MCP server.
            """,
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

        if name == "github_token" || name == "infisical_token" || name == "kubernetes_token" {
            tokenFiles.purgeExpired(now: now())
        }

        do {
            let result = try call(tagged, timeout)
            let text: String
            if name == "kubernetes_token", delivery == .file {
                let rewritten = try tokenFiles.deliverKubernetesKubeconfigReply(
                    from: result,
                    now: now()
                )
                text = try Gate425MCPCodec.text(of: rewritten)
            } else if (name == "github_token" || name == "infisical_token"), delivery == .file {
                let rewritten = try tokenFiles.deliverFileReply(
                    from: result,
                    now: now(),
                    includeHelpers: name == "github_token"
                )
                text = try Gate425MCPCodec.text(of: rewritten)
            } else if name == "catalog" || name == "status" {
                text = try Gate425MCPCodec.text(of: Self.mergingServerInfo(serverInfo, into: result))
            } else if name == "aws_credential" {
                // Inline only, never through `tokenFiles`. The wire object is cut into the
                // tool's reply shape; a shape the mapper does not know is a protocol error.
                guard let reply = AwsCredentialWire.mcpReply(from: result) else {
                    throw AgentCallError(AgentWireError(
                        code: .protocolError,
                        message: "aws_credential result had an unexpected shape"
                    ))
                }
                text = try Gate425MCPCodec.text(of: reply)
            } else {
                // `kv_env` lands here on purpose: its values go back inline and never through
                // `tokenFiles`, so nothing secret is written to disk (owner, 2026-12-09).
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
    static func definitions(catalogBuildLabel: String? = nil) -> [[String: Any]] {
        var catalogDescription =
            "Pass delivery=file when you can read the returned paths; use inline only when the host cannot. Return this client's live grant contract: client kind, ttl_hours bounds (min, default, max, policy_max), elevation_ttl_hours, normal (permission ceiling for a login), elevated_when (short strings: owner-wide repositories; admin; any permission outside normal or above its level), configured GitHub Apps (app id, display name if set, key fingerprint, key protection), imported Infisical identities (id, display_name, host; no secrets), imported Kubernetes clusters (id, alias, server_host, namespace, service_account; no secrets), imported AWS/R2 profiles under r2 (id, alias = the profile name, uid, accessKeyId; never the secret or session token), and imported KV sources (name, uid, keys = the env var names the source holds; never values). No approval. Never returns a token, key material, AWS secret or KV value. Call this before github_token, infisical_token, kubernetes_token, aws_credential, and kv_env. When minting GitHub tokens, prefer github_token delivery=file if you can run git -c include.path=…, GH_TOKEN=\"$(cat <token_file>)\" <cmd> (gh; also git when -c is refused and credential.helper is gh), or curl -H @file; use inline when the host cannot read the files."
        if let catalogBuildLabel {
            catalogDescription += " Server build: \(catalogBuildLabel)."
        }
        var tools: [[String: Any]] = [
        tool(
            "catalog",
            catalogDescription,
            properties: [:],
            required: ["reason"]
        ),
        tool(
            "github_token",
            "Pass delivery=file when you can read the returned paths; use inline only when the host cannot. Request a GitHub App installation access token for an owner, narrowed by permissions or a preset and optionally by repo or repos. Optional preset expands before the channel: read_repo → {contents:read}; open_pr → {contents:write, pull_requests:write}; manage_issues → {issues:write}. Explicit non-empty permissions replace the preset. Unknown preset → bad_request listing those three names. Neither permissions nor preset → permissions_required. Optional app selects which configured GitHub App to use (App id digits, or the alias catalog shows as display_name); unknown app is bad_request naming catalog; that App not installed at the owner is app_not_installed naming owner and App, no fallback. A request that names an App gets its own login/elevation; a different App is a new authorization. A first normal request for an owner is a login (all repositories at the normal tier); further normal requests reuse it. Owner-wide repos, admin, or any permission outside/above normal need a separate elevation approval (elevation_ttl_hours; covered when the approved elevation scope covers the request). Waits for the person to approve in Gate425 when none covers the request. Optional delivery: inline (default) returns {token, expires_at, repositories, permissions, grant_expires_at}; file writes the token under ~/Library/Caches/gate425-tokens/ (readable by the same macOS user, removed after expiry) and returns the same fields without token, plus token_file, git_config_file, curl_header_file, and usage (git -c include.path=… / GH_TOKEN=\"$(cat <token_file>)\" <cmd> for gh, or for git when -c is refused and credential.helper is gh / curl -H @file). Prefer file when you can run those commands so the raw token stays out of the model context; use inline when the host cannot read the files. Write failure after a mint → delivery_failed (token was minted; message has a non-secret hint). Call catalog for the normal tier and elevated_when. Absent both repo and repos means owner-wide (elevated). repo and repos are mutually exclusive. ttl_hours applies to login only (clamped into the Settings range capped by the policy ceiling); elevation ignores it and uses elevation_ttl_hours. While a login is still live, a ttl_hours that ends later than grant_expires_at moves that end to now plus ttl_hours with no new approval (one audit line); a shorter ttl_hours does not shrink it, and omitting ttl_hours leaves the end. After the grant has ended, the next login asks again. The GitHub token expires_at stays about one hour either way; mint again under the grant. Other refusals: app_not_installed, not_configured (import a key in Settings).",
            properties: [
                "owner": stringProperty("GitHub user or org login."),
                "repo": stringProperty(
                    "Optional bare repository name under owner. Mutually exclusive with repos. Absent with repos also absent: owner-wide (elevated)."
                ),
                "repos": [
                    "type": "array",
                    "items": ["type": "string"],
                    "minItems": 1,
                    "maxItems": 10,
                    "description":
                        "Optional list of 1…10 unique bare repository names under owner. Mutually exclusive with repo.",
                ],
                "permissions": [
                    "type": "object",
                    "additionalProperties": ["type": "string"],
                    "description":
                        "Non-empty map of GitHub App permission names (lowercase snake_case: contents, pull_requests, issues, …) to level read, write or admin. Call catalog for the normal tier. Example: {\"contents\":\"read\"}. When non-empty, replaces preset entirely. Permissions outside or above normal elevate.",
                ],
                "preset": stringProperty(
                    "Optional task preset: read_repo ({contents:read}), open_pr ({contents:write, pull_requests:write}), manage_issues ({issues:write}). Satisfies the permissions requirement when permissions is absent or {}. Unknown name → bad_request."
                ),
                "ttl_hours": [
                    "type": "integer",
                    "description":
                        "Optional grant lifetime in hours. Clamped into the Settings range capped by the policy ceiling; call catalog for the current min, default and max. While this login is still live, a value that ends later than the current grant end moves the grant to now plus that many hours with no new approval (logged). A shorter value leaves the end. Omitting this does not move it. A grant that has already ended needs a new approval. This is the grant window: a GitHub installation token still expires in about one hour, so mint again before that.",
                ],
                "app": stringProperty(
                    "Optional GitHub App selector: App id (digits) or the alias catalog shows as display_name. Call catalog for configured Apps. Unknown → bad_request. When set, only that App is used for the owner."
                ),
                "delivery": stringProperty(
                    "Optional token delivery: inline (default, reply includes token) or file (token and git/curl helper fragments written under ~/Library/Caches/gate425-tokens/, readable by the same macOS user, removed after expiry; reply carries paths and usage only). Prefer file when you can run git -c include.path=…, GH_TOKEN=\"$(cat <token_file>)\" <cmd> (gh; also git when -c is refused and credential.helper is gh), or curl -H @file. Use inline when the host cannot read the files."
                ),
            ],
            required: ["reason", "owner"]
        ),
        tool(
            "infisical_token",
            "Pass delivery=file when you can read the returned paths; use inline only when the host cannot. Call catalog first. Optional identity is a catalog id or display_name (required when more than one identity is imported). Optional ttl_hours is a login lifetime, clamped like a GitHub login (Settings range, then the policy ceiling); there is no elevation. The person approves with Touch ID on this Mac, once per identity; a later request for that identity reuses the grant. A ttl_hours that ends later than the live grant moves the grant to now plus ttl_hours with no new approval (logged); a shorter ttl_hours does not shrink it, and omitting ttl_hours leaves the end. After the grant has ended, the next request asks again. Optional delivery: inline (default) returns {token, expires_at, grant_expires_at, identity, host}; file writes only a .token file under ~/Library/Caches/gate425-tokens/ (no gitconfig, no curl helper) and returns token_file instead of token. Refusals: not_configured (import one in Gate425 Settings › Infisical), bad_request naming catalog, no_biometry.",
            properties: [
                "identity": stringProperty(
                    "Optional catalog id or display_name. Omit only when catalog lists exactly one Infisical identity. Unknown or ambiguous → bad_request naming catalog."
                ),
                "ttl_hours": [
                    "type": "integer",
                    "description":
                        "Optional grant lifetime in hours. Clamped into the Settings range capped by the policy ceiling; call catalog for the current min, default and max. While this login is still live, a value that ends later than the current grant end moves the grant to now plus that many hours with no new approval (logged). A shorter value leaves the end. Omitting this does not move it. A grant that has already ended needs a new approval.",
                ],
                "delivery": stringProperty(
                    "Optional token delivery: inline (default, reply includes token) or file (only a .token file under ~/Library/Caches/gate425-tokens/, readable by the same macOS user, removed after expiry; reply carries token_file and no token, no gitconfig, no curl helper)."
                ),
            ],
            required: ["reason"]
        ),
        tool(
            "kubernetes_token",
            "Pass delivery=file when you can read the returned paths; use inline only when the host cannot. Call catalog first. Optional cluster is a catalog id or alias (required when more than one cluster is imported). Optional ttl_hours is a login lifetime, clamped like a GitHub login; there is no elevation. Optional expiration_seconds is the TokenRequest lifetime (default 3600, floor 600), clamped to the grant. The person approves with Touch ID on this Mac, once per cluster; a later request for that cluster reuses the grant. A ttl_hours that ends later than the live grant moves the grant to now plus ttl_hours with no new approval (logged); a shorter ttl_hours does not shrink it, and omitting ttl_hours leaves the end. After the grant has ended, the next request asks again. expiration_seconds stays clamped to the time left in the grant. Optional delivery: inline (default) returns {token, server, ca_data, context, expires_at, grant_expires_at, cluster}; file writes one .kubeconfig under ~/Library/Caches/gate425-tokens/ and returns kubeconfig_file and usage (KUBECONFIG=<file> kubectl …) with no token. Refusals: not_configured (import one in Gate425 Settings › Kubernetes), bad_request naming catalog, no_biometry.",
            properties: [
                "cluster": stringProperty(
                    "Optional catalog id or alias. Omit only when catalog lists exactly one Kubernetes cluster. Unknown or ambiguous → bad_request naming catalog."
                ),
                "ttl_hours": [
                    "type": "integer",
                    "description":
                        "Optional grant lifetime in hours. Clamped into the Settings range capped by the policy ceiling; call catalog for the current min, default and max. While this login is still live, a value that ends later than the current grant end moves the grant to now plus that many hours with no new approval (logged). A shorter value leaves the end. Omitting this does not move it. A grant that has already ended needs a new approval. expiration_seconds is still clamped to the time left after that move.",
                ],
                "expiration_seconds": [
                    "type": "integer",
                    "description":
                        "Optional TokenRequest lifetime in seconds (default 3600). Must be at least 600. Clamped to the time left in the grant.",
                ],
                "delivery": stringProperty(
                    "Optional token delivery: inline (default, reply includes token, server, ca_data, context) or file (one .kubeconfig under ~/Library/Caches/gate425-tokens/, readable by the same macOS user, removed after expiry; reply carries kubeconfig_file and usage, no token)."
                ),
            ],
            required: ["reason"]
        ),
        tool(
            "kv_env",
            "Return static environment secrets (API keys and similar) of one KV source imported in Gate425 Settings › Sources. Call catalog first: its kv list gives each source's name, uid and the key names it holds (never values). Pass exactly one of source (the name) or uid, plus keys: 1…100 distinct environment variable names ([A-Za-z_][A-Za-z0-9_]*, at most 128 characters). Values come back INLINE in the reply and are never written to a file (there is no delivery argument), so they enter this conversation's context: ask only for the keys you need. Reply: {source, uid, secrets: {KEY: value}, missing: [KEY]}. All or nothing: when the source lacks any requested key, secrets is empty and missing names every absent key. The person approves with Touch ID on this Mac, once per source; a later request for that source reuses the grant until it ends (the login TTL from Settings; there is no ttl_hours), and a source replaced or removed in Settings ends its grant. Works from a paired Mac too: the gate Mac approves. Refusals: not_found (no such source; import one in Settings › Sources), bad_request (selector or key names invalid, or the name is ambiguous), no_biometry.",
            properties: [
                "source": stringProperty(
                    "KV source name as catalog shows it (owner-chosen, e.g. cf-example). Exactly one of source or uid."
                ),
                "uid": stringProperty(
                    "KV source uid as catalog shows it (kv_ plus six hex digits). Exactly one of source or uid."
                ),
                "keys": [
                    "type": "array",
                    "items": ["type": "string"],
                    "minItems": 1,
                    "maxItems": 100,
                    "description":
                        "1…100 distinct environment variable names to read from the source, e.g. [\"CLOUDFLARE_API_TOKEN\"]. Call catalog for the names a source holds.",
                ],
            ],
            required: ["reason", "keys"]
        ),
        tool(
            "aws_credential",
            "Return the static AWS/R2 credential of one profile imported in Gate425 Settings › Sources: access key id, secret access key and, when the profile has one, a session token. Call catalog first: its r2 list gives each profile's name (alias), uid and access key id (never the secret). Pass exactly one of profile (the name) or uid. The values come back INLINE in the reply and are never written to a file (there is no delivery argument), so they enter this conversation's context. Reply: {access_key_id, secret_access_key, session_token?, expiration, profile, uid}; expiration is the end of the grant (RFC 3339), not a property of the key. The person approves with Touch ID on this Mac, once per profile; a later request for that profile reuses the grant until it ends (the AWS minutes window from Settings; there is no ttl argument), and a profile replaced or removed in Settings ends its grant. Works from a paired Mac too: the gate Mac approves. Refusals: not_found (no profile with that uid), bad_request (selector invalid, or the name is ambiguous), not_configured (nothing imported), no_biometry.",
            properties: [
                "profile": stringProperty(
                    "AWS profile name as catalog shows it (alias, e.g. r2-example). Exactly one of profile or uid."
                ),
                "uid": stringProperty(
                    "AWS profile uid as catalog shows it (aws_ plus six hex digits). Exactly one of profile or uid."
                ),
            ],
            required: ["reason"]
        ),
        tool(
            "repositories",
            "List repository names covered by the caller's live GitHub grant for an owner (GitHub GET /installation/repositories with a token minted inside that grant's approved scope). Args: owner (required), optional app (App id or catalog alias; same rules as github_token), reason (required). No live grant → not_found with a hint to call github_token first. Never returns a token and never shows an approval sheet. Reply: {owner, app_id, app_alias?, repositories: [name], truncated} (truncated true past 1000 names).",
            properties: [
                "owner": stringProperty("GitHub user or org login."),
                "app": stringProperty(
                    "Optional GitHub App selector: App id (digits) or the alias catalog shows as display_name. Call catalog for configured Apps. Unknown → bad_request. When set, only a live grant for that App is used."
                ),
            ],
            required: ["reason", "owner"]
        ),
        ]
#if !GATE425_STORE
        tools.append(contentsOf: [
        tool(
            "wallet_address",
            "Return an EIP-55 address for a throwaway EVM test wallet imported in Gate425 Settings › Sources. The BIP-39 phrase (12 or 24 English words) and private key never leave the vault: this tool never returns them. Call catalog first; optional wallet is a catalog id or alias (required when more than one wallet is listed). Optional account_index is 0…20 (default 0; derivation m/44'/60'/0'/0/{index}). Optional ttl_hours is a login lifetime, clamped like a GitHub login; Touch ID once per wallet, then reuse. Reply: {address, alias, account_index}. Refusals: not_configured (import in Settings › Sources), bad_request naming catalog, no_biometry.",
            properties: [
                "wallet": stringProperty(
                    "Optional catalog id or alias. Omit only when catalog lists exactly one wallet. Unknown or ambiguous → bad_request naming catalog."
                ),
                "account_index": [
                    "type": "integer",
                    "description": "Optional account index 0…20 (default 0). Path m/44'/60'/0'/0/{index}.",
                ],
                "ttl_hours": [
                    "type": "integer",
                    "description":
                        "Optional grant lifetime in hours. Clamped into the Settings range capped by the policy ceiling; call catalog for the current min, default and max.",
                ],
            ],
            required: ["reason"]
        ),
        tool(
            "wallet_send",
            "Send native EVM coin from a throwaway test wallet imported in Gate425. EIP-1559 only (21_000 gas, empty data). The BIP-39 phrase (12 or 24 English words) and private key never leave the vault and are never returned. Args: to (0x + 40 hex), value_wei (decimal string, not a JSON number), rpc_url (http or https only; may carry an API key — never echoed), optional wallet, optional account_index 0…20 (default 0), optional ttl_hours, required reason. Touch ID once per wallet. Reply: {hash, from, to, value_wei} as strings. The hash indicates RPC node acceptance. Check the transaction receipt for on-chain confirmation. Refusals: not_configured, bad_request naming catalog, no_biometry, rpc is not EIP-1559.",
            properties: [
                "wallet": stringProperty(
                    "Optional catalog id or alias. Omit only when catalog lists exactly one wallet. Unknown or ambiguous → bad_request naming catalog."
                ),
                "to": stringProperty("Destination address: 0x and 40 hex characters."),
                "value_wei": stringProperty(
                    "Amount in wei as a decimal string (not a JSON number)."
                ),
                "rpc_url": stringProperty(
                    "HTTP or HTTPS JSON-RPC endpoint. May include an API key; never logged or echoed."
                ),
                "account_index": [
                    "type": "integer",
                    "description": "Optional account index 0…20 (default 0).",
                ],
                "ttl_hours": [
                    "type": "integer",
                    "description":
                        "Optional grant lifetime in hours. Clamped into the Settings range capped by the policy ceiling.",
                ],
            ],
            required: ["reason", "to", "value_wei", "rpc_url"]
        ),
        ])
#endif
        let providers = WalletBuild.enabled ? "github, infisical, kubernetes, r2, wallet, or kv" : "github, infisical, kubernetes, r2, or kv"
        let walletAlias = WalletBuild.enabled ? ", wallet alias" : ""
        tools.append(tool(
            "status",
            "List the calling client's live grants: provider (\(providers)), grant_id, owner (GitHub owner, Infisical identity label, Kubernetes alias, AWS alias\(walletAlias), or KV source name), app_id and app_alias when known, issued_at, grant_expires_at, expires_at of a cached token when present, granted repos and permissions (empty for non-GitHub providers), served_without_prompt (true while the grant is live: a covered request mints with no sheet). Never returns tokens.",
            properties: [:],
            required: ["reason"]
        ))
        return tools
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
#if !GATE425_STORE
        case "wallet_address":
            let reason = try requiredReason(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedWalletAddressArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.walletAddress, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                .inline
            )
        case "wallet_send":
            let reason = try requiredReason(arguments)
            var stripped = arguments
            stripped.removeValue(forKey: "reason")
            let parsed = try ValidatedWalletSendArguments.parse(stripped)
            return (
                AgentRequest(op: AgentOp.walletSend, args: parsed.wireArgs, reason: reason),
                AgentClientTimeout.operation,
                .inline
            )
#endif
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
        props["reason"] = stringProperty("Why this call is being made. Shown to the person approving it.")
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
