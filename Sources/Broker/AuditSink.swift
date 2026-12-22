import Foundation
import os

/// Which provider served the token. GitHub stays the default so existing call
/// sites and history rows from before schema v3 stay GitHub.
enum AuditProvider: String, Sendable, Equatable, CaseIterable {
    case github
    case infisical
    case kubernetes
    case r2
    /// KV source `kv_env`. Rows carry names only, never a value.
    case kv
}

/// One served token request. Never
/// token: only its fingerprint. The reason is the sanitised form. `provider` selects the
/// unified-log verb (`github_token` / `infisical_token` / `kubernetes_token`).
struct AuditRecord: Sendable, Equatable {
    let time: Date
    /// Policy key of the AI product.
    let clientProduct: String
    let clientName: String
    /// From `LOCAL_PEERPID`; informational.
    let agentPID: Int32?
    let processChain: String
    /// `AgentReasonText.sanitize` of the agent's reason; UNTRUSTED text.
    let reason: String?
    let owner: String
    let repositories: [String]
    let permissions: [String: String]
    let grantID: UUID
    /// This request waited on the authorization that created the grant.
    let authorizedNow: Bool
    let tokenExpiresAt: Date
    /// `TokenFingerprint.of(token)`.
    let tokenFingerprint: String
    /// The token was served from the grant's token cache (served before under this grant).
    let cached: Bool
    /// Paired relay's `relayID` (uuid string) when the call was relayed; also the GrantKey
    /// host token. `nil` for local callers. Never taken from a relay-sent frame field.
    let host: String?
    /// Paired relay display name from `paired-relays`. `nil` for local callers.
    let relayName: String?
    /// `github` unless this row is an Infisical or Kubernetes serve.
    let provider: AuditProvider
    /// KV source uid of a `kv_env` row; nil for every other provider.
    let kvUID: String?
    /// Key names requested by a `kv_env` call, in request order. Names only, never a
    /// value. Empty for every other provider.
    let kvKeys: [String]
    /// AWS profile uid of an `aws_credential` row; nil for every other provider.
    let awsUID: String?
    let infisicalLocations: [InfisicalSecretLocation]

    init(
        time: Date,
        clientProduct: String,
        clientName: String,
        agentPID: Int32?,
        processChain: String,
        reason: String?,
        owner: String,
        repositories: [String],
        permissions: [String: String],
        grantID: UUID,
        authorizedNow: Bool,
        tokenExpiresAt: Date,
        tokenFingerprint: String,
        cached: Bool,
        host: String? = nil,
        relayName: String? = nil,
        provider: AuditProvider = .github,
        kvUID: String? = nil,
        kvKeys: [String] = [],
        awsUID: String? = nil,
        infisicalLocations: [InfisicalSecretLocation] = []
    ) {
        self.time = time
        self.clientProduct = clientProduct
        self.clientName = clientName
        self.agentPID = agentPID
        self.processChain = processChain
        self.reason = reason
        self.owner = owner
        self.repositories = repositories
        self.permissions = permissions
        self.grantID = grantID
        self.authorizedNow = authorizedNow
        self.tokenExpiresAt = tokenExpiresAt
        self.tokenFingerprint = tokenFingerprint
        self.cached = cached
        self.host = host
        self.relayName = relayName
        self.provider = provider
        self.kvUID = kvUID
        self.kvKeys = kvKeys
        self.awsUID = awsUID
        self.infisicalLocations = infisicalLocations
    }
}

/// A group-grant insertion, separate from later provider delivery events.
struct SourceGroupGrantAuditEvent: Sendable, Equatable {
    let time: Date
    let groupID: UUID
    let groupLabel: String
    let grantID: UUID
    let sourceID: UUID
    let sourceName: String
    let risk: SourceGroupRisk
    let expiresAt: Date
    let clientProduct: String
    let clientName: String
    let host: String?
    let relayName: String?
}

/// Where served requests are recorded. The unified log today; the external sink replaces it.
protocol AuditSink: Sendable {
    func record(_ record: AuditRecord)
    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent)
}

extension AuditSink {
    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent) {}
}

/// `log show --predicate 'subsystem == "app.gate425" && category == "audit"'`. Every field is
/// public: they are what the audit trail is for, and none is a secret.
struct UnifiedLogAuditSink: AuditSink {
    private static let logger = Logger(subsystem: "app.gate425", category: "audit")

    func record(_ record: AuditRecord) {
        let line = Self.message(for: record)
        Self.logger.notice("\(line, privacy: .public)")
        Self.recordInfisicalLocations(
            record.infisicalLocations, identity: record.owner, grantID: record.grantID, outcome: "served"
        )
    }

    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent) {
        let line = "source_group grant_created: time=\(event.time.formatted(.iso8601)) group=\(event.groupID.uuidString) label=\(Self.quoted(event.groupLabel)) grant=\(event.grantID.uuidString) source=\(event.sourceID.uuidString) source_name=\(Self.quoted(event.sourceName)) risk=\(event.risk.rawValue) expires_at=\(event.expiresAt.formatted(.iso8601)) client=\(event.clientProduct) client_name=\(Self.quoted(event.clientName)) host=\(event.host.map(Self.quoted) ?? "-") relay_name=\(event.relayName.map(Self.quoted) ?? "-")"
        Self.logger.notice("\(line, privacy: .public)")
    }

    static func recordInfisicalLocations(
        _ locations: [InfisicalSecretLocation], identity: String, grantID: UUID?, outcome: String
    ) {
        for line in infisicalLocationMessages(locations, identity: identity, grantID: grantID, outcome: outcome) {
            logger.notice("\(line, privacy: .public)")
        }
    }

    static func infisicalLocationMessages(
        _ locations: [InfisicalSecretLocation], identity: String, grantID: UUID?, outcome: String
    ) -> [String] {
        guard !locations.isEmpty else { return [] }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let requestID = UUID().uuidString
        let prefix = "infisical_secrets location: request=\(requestID) outcome=\(outcome) "
            + "identity=\(quoted(identity)) grant=\(grantID?.uuidString ?? "-") "
        return locations.compactMap { location in
            guard let json = try? encoder.encode(location) else { return nil }
            return prefix + String(decoding: json, as: UTF8.self)
        }
    }

    static func message(for record: AuditRecord) -> String {
        if record.provider == .kv { return kvMessage(for: record) }
        let permissions = record.permissions.keys.sorted()
            .map { "\($0)=\(record.permissions[$0] ?? "")" }
            .joined(separator: ",")
        var fields: [String] = [
            "time=\(record.time.formatted(.iso8601))",
            "client=\(record.clientProduct)",
            "client_name=\(quoted(record.clientName))",
            "agent_pid=\(record.agentPID.map(String.init) ?? "-")",
            "chain=\(quoted(record.processChain))",
            "owner=\(record.owner)",
            "repositories=\(record.repositories.joined(separator: ","))",
            "permissions=\(permissions)",
            "grant=\(record.grantID.uuidString)",
            "authorized_now=\(record.authorizedNow)",
            "token_expires_at=\(record.tokenExpiresAt.formatted(.iso8601))",
            "token_sha256=\(record.tokenFingerprint)",
            "cached=\(record.cached)",
            "reason=\(record.reason.map(quoted) ?? "-")",
            "host=\(record.host.map(quoted) ?? "-")",
            "relay_name=\(record.relayName.map(quoted) ?? "-")",
        ]
        // Profile uid of an AWS row. Never the access key id, secret or session token.
        if record.provider == .r2 { fields.append("uid=\(record.awsUID ?? "-")") }
        let verb: String
        switch record.provider {
        case .infisical: verb = record.infisicalLocations.isEmpty ? "infisical_token" : "infisical_secrets"
        case .kubernetes: verb = "kubernetes_token"
        case .r2: verb = "aws-credential"
        case .kv: verb = "kv_env"
        case .github: verb = "github_token"
        }
        return "\(verb) served: " + fields.joined(separator: " ")
    }

    /// `kv_env served:` line. Source name, uid and key names; no token fields (a KV grant
    /// mints no token) and never a value.
    private static func kvMessage(for record: AuditRecord) -> String {
        let fields: [String] = [
            "time=\(record.time.formatted(.iso8601))",
            "client=\(record.clientProduct)",
            "client_name=\(quoted(record.clientName))",
            "agent_pid=\(record.agentPID.map(String.init) ?? "-")",
            "chain=\(quoted(record.processChain))",
            "source=\(quoted(record.owner))",
            "uid=\(record.kvUID ?? "-")",
            "keys=\(record.kvKeys.joined(separator: ","))",
            "grant=\(record.grantID.uuidString)",
            "authorized_now=\(record.authorizedNow)",
            "grant_expires_at=\(record.tokenExpiresAt.formatted(.iso8601))",
            "reason=\(record.reason.map(quoted) ?? "-")",
            "host=\(record.host.map(quoted) ?? "-")",
            "relay_name=\(record.relayName.map(quoted) ?? "-")",
        ]
        return "kv_env served: " + fields.joined(separator: " ")
    }

    /// Quotes and escapes a free-text field so it cannot fake another `key=value` on the line.
    fileprivate static func quoted(_ text: String) -> String {
        let escaped = text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }
}
