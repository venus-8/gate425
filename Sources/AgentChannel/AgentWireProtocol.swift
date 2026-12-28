import Foundation

// MARK: - Wire protocol
//
// One JSON object per frame (see `AgentFrame` for the framing). Every frame carries the protocol
// version `v`, in both directions, so a future `v: 2` can be told apart from a malformed `v: 1`
// instead of being half-understood.
//
//   request  {"v":1,"id":"…","op":"ping","args":{…},"reason":"…","client":"…","delivery":"file"}
//   success  {"v":1,"id":"…","ok":true,"result":…}
//   failure  {"v":1,"id":"…","ok":false,"error":{"code":"…","message":"…"}}
//
// There is no `db` member. A key this build does not decode (`db` included) is ignored, the same
// way the sibling's decoder ignores a key it does not know. v1 ops are `ping`, `status`,
// `catalog`, `github_token`, `infisical_token`, `infisical_secrets`, `kubernetes_token`, and
// `repositories`.

enum AgentProtocol {
    /// The one protocol version this build speaks.
    static let version = 1
}

/// Every error code that can cross the channel, plus the CLI-side ones a client raises on its
/// own. Stable strings: an agent keys on them, so a code is never renamed — only added.
///
/// Exit numbers that stay unused, for codes that were not ported: 3 `db_not_open`, 10 `locked`,
/// 17 (retired), 18 `write_not_granted`, 19 `read_only`, 20 `ssh_agent_disabled`,
/// 22 `ssh_socket_unavailable`, 23 `ssh_no_marked_keys`. 21 was already unused.
enum AgentErrorCode: String, Codable, Sendable, CaseIterable {
    case appNotRunning = "app_not_running"
    case disabled
    case denied
    case timeout
    case notFound = "not_found"
    case forbidden
    case badRequest = "bad_request"
    case rateLimited = "rate_limited"
    case socketPathTooLong = "socket_path_too_long"
    case unverifiedPeer = "unverified_peer"
    /// The App Group container could not be resolved — the binary lacks the entitlement (an
    /// unsigned build) or the sandbox refused it. Distinct from `app_not_running`, which would
    /// send the user off to launch an app that is in fact running.
    case channelUnavailable = "channel_unavailable"
    /// The bytes on the wire were not a valid frame (bad length prefix, over the cap, truncated,
    /// not JSON, wrong protocol version from the server).
    case protocolError = "protocol_error"
    /// The app answered with something this build cannot act on, or failed internally.
    case internalError = "internal_error"
    /// The bundled policy refused this client, owner or repo. Message names what did not match
    /// and points at `catalog`. Permission mismatches use `missing_permission`.
    case policyDenied = "policy_denied"
    /// A matching rule exists, but a requested permission is absent or above the rule's level.
    /// Message names the permission, the requested level and the ceiling (or "not allowed").
    case missingPermission = "missing_permission"
    /// No GitHub App key has been imported. Message points at Gate425 Settings.
    case notConfigured = "not_configured"
    /// The named (or any) GitHub App is not installed on the owner. Message names owner and App.
    case appNotInstalled = "app_not_installed"
    /// No authorizer is available to confirm a grant.
    case noAuthorizer = "no_authorizer"
    /// The Mac has no enrolled biometry, so a key import is refused.
    case noBiometry = "no_biometry"
    /// GitHub answered non-2xx. `message` carries the status and GitHub's `message`.
    case upstreamError = "upstream_error"
    /// MCP `github_token` omitted both `permissions` and `preset`, or sent empty permissions
    /// without a preset. Call `catalog` and pass a non-empty set or a known preset.
    case permissionsRequired = "permissions_required"
    /// MCP `delivery=file` could not write the token files after a successful mint.
    /// Message says the token was minted and carries a non-secret hint; never the token.
    case deliveryFailed = "delivery_failed"
    /// Relay mode: the paired gate could not be resolved or the link dropped mid-call.
    /// Message names the gate and says it is asleep or off the network. Returned within 5 s;
    /// never the 180 s approval wait.
    case gateUnreachable = "gate_unreachable"
}

/// The `error` member of a failed response.
struct AgentWireError: Codable, Sendable, Equatable {
    let code: String
    let message: String

    init(code: AgentErrorCode, message: String) {
        self.code = code.rawValue
        self.message = message
    }

    /// Decoded codes the build does not know stay as their raw string — a newer app may send a
    /// code an older `gate425` has never heard of, and that must still be reported, not dropped.
    var knownCode: AgentErrorCode? { AgentErrorCode(rawValue: code) }
}

struct AgentRequest: Codable, Sendable, Equatable {
    let v: Int
    let id: String
    let op: String
    let args: [String: AgentJSON]?
    /// Free text from the agent. UNTRUSTED: shown to the user verbatim, never interpreted.
    let reason: String?
    /// What the caller called itself. UNTRUSTED and display only: the grant is keyed by the
    /// client identity the app derives from the process chain, never by this.
    let client: String?
    /// `"file"` asks the app to write the minted token to files and answer with paths; absent
    /// means inline. Read by the app on the agent's Mac and never forwarded to a paired gate.
    let delivery: String?

    init(
        id: String = UUID().uuidString,
        op: String,
        args: [String: AgentJSON]? = nil,
        reason: String? = nil,
        client: String? = nil,
        delivery: String? = nil
    ) {
        self.v = AgentProtocol.version
        self.id = id
        self.op = op
        self.args = args
        self.reason = reason
        self.client = client
        self.delivery = delivery
    }

    /// The same request carrying the caller's self-description.
    func withClient(_ client: String?) -> AgentRequest {
        AgentRequest(id: id, op: op, args: args, reason: reason, client: client, delivery: delivery)
    }

    /// The same request with another `delivery`.
    func withDelivery(_ delivery: String?) -> AgentRequest {
        AgentRequest(id: id, op: op, args: args, reason: reason, client: client, delivery: delivery)
    }
}

struct AgentResponse: Codable, Sendable, Equatable {
    let v: Int
    /// `nil` only when the request could not be decoded far enough to read its id.
    let id: String?
    let ok: Bool
    let result: AgentJSON?
    let error: AgentWireError?

    static func success(id: String, result: AgentJSON) -> AgentResponse {
        AgentResponse(v: AgentProtocol.version, id: id, ok: true, result: result, error: nil)
    }

    static func failure(id: String?, code: AgentErrorCode, message: String) -> AgentResponse {
        AgentResponse(
            v: AgentProtocol.version,
            id: id,
            ok: false,
            result: nil,
            error: AgentWireError(code: code, message: message)
        )
    }
}

/// The operations the app answers.
///
///   ping           no args                     → `pingResult`
///   status         no args                     → the caller's grants, no tokens
///   catalog        no args                     → client kind, TTL bounds, normal tier, elevated_when, apps (no keys),
/// kv[{name,uid,keys}] (key names, never values)
///   github_token   owner, repo? XOR repos?, permissions?, ttl_seconds?, app?
///                  `reason` is the request's top-level field, not an arg
///                  → {token, expires_at, repositories, permissions, grant_expires_at}
///                  MCP requires non-empty `permissions` or a known `preset` (expanded before
///                  the channel); CLI may omit `--permission`.
///   infisical_token identity?, ttl_seconds?, reason
///                  → {token, expires_at, grant_expires_at, identity, host}
///   infisical_secrets identity, items[{name,secret_name,project_id,environment,secret_path}]
///                  → {secrets:{name:value}} or {missing:[…]}; not an MCP tool
///   kv_env         source XOR uid, keys[1…100 env names]
///                  → {source, uid, secrets:{KEY:value}, missing:[KEY]}; `missing` is
///                  non-empty only with an empty `secrets`. An MCP tool (inline reply, no file
///                  delivery) and relayed from a paired Mac like `infisical_secrets`.
///   repositories   owner, app?, reason
///                  → {owner, app_id, app_alias?, repositories: [name], truncated}
///                  Live grant only; no approval, never the token.
///
/// `known` lists the wire strings by hand. `Case` is every op: a new case that is not added to
/// `known` fails `knownOpsAreExactlyTheCases`. `AgentOp.ping` (and the other named constants) stay
/// the wire strings, so a request's `op` compares to them directly.
enum AgentOp {
    enum Case: String, CaseIterable, Sendable {
        case ping
        case status
        case catalog
        case githubToken = "github_token"
        case infisicalToken = "infisical_token"
        case infisicalSecrets = "infisical_secrets"
        case kubernetesToken = "kubernetes_token"
        case awsCredential = "aws_credential"
        case kvEnv = "kv_env"
        case repositories
    }

    static let ping = Case.ping.rawValue
    static let status = Case.status.rawValue
    static let catalog = Case.catalog.rawValue
    static let githubToken = Case.githubToken.rawValue
    static let infisicalToken = Case.infisicalToken.rawValue
    static let infisicalSecrets = Case.infisicalSecrets.rawValue
    static let kubernetesToken = Case.kubernetesToken.rawValue
    static let awsCredential = Case.awsCredential.rawValue
    static let kvEnv = Case.kvEnv.rawValue
    static let repositories = Case.repositories.rawValue

    static let known: Set<String> = Set([
        ping, status, catalog, githubToken, infisicalToken, infisicalSecrets, kubernetesToken,
        awsCredential, kvEnv, repositories,
    ])

    /// Success `result` for `ping`: `{"version": <AgentProtocol.version>}`.
    static let pingResult: AgentJSON = .object([
        "version": .number(Double(AgentProtocol.version)),
    ])

    /// `true` for `pingResult`, alone or with the relay's `gate: {reachable, name?}`.
    static func isPingResult(_ result: AgentJSON) -> Bool {
        guard case .object(var root) = result else { return false }
        if let gate = root.removeValue(forKey: "gate") {
            guard case .object(var fields) = gate,
                  case .bool? = fields.removeValue(forKey: "reachable")
            else { return false }
            if let name = fields.removeValue(forKey: "name") {
                guard case .string = name else { return false }
            }
            guard fields.isEmpty else { return false }
        }
        return AgentJSON.object(root) == pingResult
    }

    /// The single owner of the unknown-op rule. The server's request processor calls this once,
    /// after the version check and before the handler. A handler has no `default:` branch for an
    /// unknown op.
    ///
    /// `nil` when `request.op` is in `known`. Otherwise a `bad_request` that echoes the id.
    /// The op name is not copied into the message: the id is enough to match the call, and the
    /// text stays a fixed string.
    static func rejection(for request: AgentRequest) -> AgentResponse? {
        guard known.contains(request.op) else {
            return .failure(id: request.id, code: .badRequest, message: "Unknown op.")
        }
        return nil
    }
}

// MARK: - JSON value

/// An arbitrary JSON value, for `args` and `result`, whose shape depends on the op.
///
/// Numbers are `Double` only: nothing on this channel needs integers above 2^53, and a second
/// numeric case would make `1` and `1.0` decode differently for no benefit.
enum AgentJSON: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([AgentJSON])
    case object([String: AgentJSON])

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        // `Bool` is tried before `Double` so a JSON `true` can never come back as a number,
        // whatever the decoder's coercion rules are. The unit tests pin both directions.
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Double.self) {
            self = .number(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([AgentJSON].self) {
            self = .array(value)
        } else {
            self = .object(try container.decode([String: AgentJSON].self))
        }
    }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let value): try container.encode(value)
        case .number(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        }
    }
}
