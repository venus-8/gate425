import Foundation

/// Which authorizer leg verified the grant. Derived from `KeyUnlock` at issue time.
enum GrantApprovedVia: String, Sendable, Equatable {
    case touchID
    case iPhone
}

/// A live grant as the UI and `status` show it. No token, no key.
struct GrantSummary: Sendable, Equatable, Identifiable {
    let id: UUID
    /// Policy key of the AI product (`claude`).
    let clientProduct: String
    /// The classifier's display name (`Claude Code`).
    let clientName: String
    let owner: String
    let issuedAt: Date
    /// The later of the approvals that set this grant, or a silent login extension.
    /// A covered request does not move it, except an explicit login `ttl_hours`
    /// that ends later than this.
    let expiresAt: Date
    /// Repositories the owner approved, sorted; `*` is owner-wide. Not the set minted so far.
    let repositories: [String]
    /// Highest level per permission the owner approved.
    let permissions: [String: String]
    // MARK: carried from AuthorizationRequest / KeyUnlock for grant detail (2d)
    /// Process chain shown at approval; display only.
    let processChain: String
    /// Client-supplied reason at approval; unverified.
    let unverifiedReason: String?
    /// Touch ID or iPhone from the verifying `KeyUnlock` case.
    let approvedVia: GrantApprovedVia
    /// TTL hours of the approval that issued the grant. Not recomputed when a later approval
    /// moves `expiresAt`.
    let ttlHours: Int
    // MARK: App and status richness
    /// GitHub App id that serves this grant, once known (named on the request, or resolved at mint).
    let appID: String?
    /// Alias of that App when the vault record has one.
    let appAlias: String?
    /// Expiry of the last installation token served under this grant, when any has been minted.
    let tokenExpiresAt: Date?
    /// Always true for a live grant in `status`: a covered request mints with no sheet.
    let servedWithoutPrompt: Bool
    /// `github` unless this grant is an Infisical identity login.
    let provider: AuditProvider
    /// Paired relay id of the issuing caller; `nil` = this Mac. Provenance only — not in
    /// the grant key (2026-12-07); one login covers every Mac until expiry.
    let host: String?
    /// Infisical identity `displayHost` for Infisical grants; `nil` for GitHub.
    let infisicalHost: String?
    /// Kubernetes grant namespace for the scope row; `nil` unless `provider == .kubernetes`.
    let kubernetesNamespace: String?
    /// Kubernetes grant ServiceAccount for the scope row; `nil` unless `provider == .kubernetes`.
    let kubernetesServiceAccount: String?
    /// Minutes snapshot for an R2 grant; `nil` for hour-based providers.
    let ttlMinutes: Int?

    init(
        id: UUID,
        clientProduct: String,
        clientName: String,
        owner: String,
        issuedAt: Date,
        expiresAt: Date,
        repositories: [String],
        permissions: [String: String],
        processChain: String,
        unverifiedReason: String?,
        approvedVia: GrantApprovedVia,
        ttlHours: Int,
        appID: String? = nil,
        appAlias: String? = nil,
        tokenExpiresAt: Date? = nil,
        servedWithoutPrompt: Bool = true,
        provider: AuditProvider = .github,
        host: String? = nil,
        infisicalHost: String? = nil,
        kubernetesNamespace: String? = nil,
        kubernetesServiceAccount: String? = nil,
        ttlMinutes: Int? = nil
    ) {
        self.id = id
        self.clientProduct = clientProduct
        self.clientName = clientName
        self.owner = owner
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.repositories = repositories
        self.permissions = permissions
        self.processChain = processChain
        self.unverifiedReason = unverifiedReason
        self.approvedVia = approvedVia
        self.ttlHours = ttlHours
        self.appID = appID
        self.appAlias = appAlias
        self.tokenExpiresAt = tokenExpiresAt
        self.servedWithoutPrompt = servedWithoutPrompt
        self.provider = provider
        self.host = host
        self.infisicalHost = infisicalHost
        self.kubernetesNamespace = kubernetesNamespace
        self.kubernetesServiceAccount = kubernetesServiceAccount
        self.ttlMinutes = ttlMinutes
    }
}

/// How a finished token op was served or refused. Distinct from ``RelayCallOutcome``
/// (row badge): this is the detail-view "Served" line.
enum RecentRequestServedHow: Equatable, Sendable {
    /// Person approved the authorization sheet for this request.
    case approvedByPerson
    /// An existing live grant already covered the scope; no sheet.
    case servedUnderExistingGrant
    /// Same grant and token fingerprint reused (cache hit).
    case tokenReusedFromCache
    case denied
    case timedOut
    case failed

    /// Maps broker outcome + audit flags onto the detail-view served-how.
    static func from(
        errorCode: AgentErrorCode?,
        authorizedNow: Bool,
        cached: Bool
    ) -> RecentRequestServedHow {
        if let errorCode {
            switch errorCode {
            case .denied: return .denied
            case .timeout: return .timedOut
            default: return .failed
            }
        }
        // A person's approval is the fact the detail must show, even if the token came from cache.
        if authorizedNow { return .approvedByPerson }
        if cached { return .tokenReusedFromCache }
        return .servedUnderExistingGrant
    }
}

/// One finished `github_token` / `infisical_token` / `kubernetes_token` on this gate this app
/// run. Newest first in the broker ring (cap 20). Reuses ``RelayCallOutcome``;
/// not the relay-mode ``RelayForwardedCall`` row (that one carries waiting state and relay UI
/// labels).
struct RecentGateRequest: Identifiable, Equatable, Sendable {
    let id: UUID
    let time: Date
    /// Paired relay id; `nil` = this Mac.
    let host: String?
    let clientProduct: String
    /// `github_token`, `infisical_token`, or `kubernetes_token`.
    let op: String
    /// Bare repo name(s), `*` for owner-wide, Infisical identity label, or Kubernetes alias.
    let target: String
    let outcome: RelayCallOutcome
    /// GitHub owner, Infisical identity label, or Kubernetes cluster alias.
    let owner: String
    let repositories: [String]
    let permissions: [String: String]
    /// Client-supplied reason after sanitize; unverified.
    let reason: String?
    /// `AgentClientIdentity.detail` (executable / process path line).
    let clientExecutablePath: String?
    /// Paired relay display name; `nil` for local callers.
    let relayName: String?
    /// `AgentErrorCode.rawValue` when the op failed; `nil` on success.
    let errorCode: String?
    let servedHow: RecentRequestServedHow
    /// Login vs elevation for GitHub; Infisical / Kubernetes are always login.
    let tier: GrantTier?
    /// Live grant id when one was resolved; `nil` when the op failed before a grant.
    let grantID: UUID?
}

/// An authorization the broker is waiting on.
struct PendingAuthorizationSummary: Sendable, Equatable, Identifiable {
    var id: UUID { request.id }
    let request: AuthorizationRequest
    let startedAt: Date
    /// When the waiting clients get `timeout`.
    let deadline: Date
    /// Requests (the first one included) waiting on this one authorization.
    let waiters: Int
    /// Scope after approval, including any live GitHub grant this request would extend.
    var githubCoverage: GrantScope? = nil
    var existingGitHubGrantExpiry: Date? = nil
}

/// Everything the UI binds to, stamped with a revision so an older snapshot delivered late never
/// replaces a newer one.
struct BrokerSnapshot: Sendable, Equatable {
    let revision: UInt64
    let grants: [GrantSummary]
    let pendingAuthorizations: [PendingAuthorizationSummary]
    /// Last token ops this app run, newest first, capped at 20. Cleared on restart.
    let recentRequests: [RecentGateRequest]

    static let empty = BrokerSnapshot(
        revision: 0,
        grants: [],
        pendingAuthorizations: [],
        recentRequests: []
    )
}

/// A successful `repositories`. Never carries a token.
struct RepositoriesReply: Sendable, Equatable {
    let owner: String
    let appID: String?
    let appAlias: String?
    let repositories: [String]
    let truncated: Bool

    /// `{owner, app_id?, app_alias?, repositories: [name], truncated}`.
    var json: AgentJSON {
        var object: [String: AgentJSON] = [
            "owner": .string(owner),
            "repositories": .array(repositories.map(AgentJSON.string)),
            "truncated": .bool(truncated),
        ]
        if let appID {
            object["app_id"] = .string(appID)
        }
        if let appAlias {
            object["app_alias"] = .string(appAlias)
        }
        return .object(object)
    }
}

/// A successful `github_token`. The raw token is never in `description`.
struct GitHubTokenReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let token: String
    let expiresAt: Date
    let repositories: [String]
    let permissions: [String: String]
    let grantExpiresAt: Date

    /// `{token, expires_at, repositories, permissions, grant_expires_at}`; dates ISO 8601.
    var json: AgentJSON {
        .object([
            "token": .string(token),
            "expires_at": .string(expiresAt.formatted(.iso8601)),
            "repositories": .array(repositories.map(AgentJSON.string)),
            "permissions": .object(permissions.mapValues(AgentJSON.string)),
            "grant_expires_at": .string(grantExpiresAt.formatted(.iso8601)),
        ])
    }

    var description: String {
        "GitHubTokenReply(redacted, expiresAt: \(expiresAt.timeIntervalSince1970), "
            + "repositories: \(repositories.count), permissions: \(permissions.count))"
    }

    var debugDescription: String { description }
}

/// A successful `infisical_token`. The raw token is never in `description`.
/// `expiresAt` is min(token expiry, grant expiry). `host` is the keychain blob host frozen at
/// issue (`apiHost`, same base secret GET uses), not UserDefaults `displayHost` and not
/// the relay host (that one is in the grant key and the audit record).
struct InfisicalTokenReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let token: String
    let expiresAt: Date
    let grantExpiresAt: Date
    let identityID: UUID
    let displayName: String
    let host: String

    var json: AgentJSON {
        .object([
            "token": .string(token),
            "expires_at": .string(expiresAt.formatted(.iso8601)),
            "grant_expires_at": .string(grantExpiresAt.formatted(.iso8601)),
            "identity": .object([
                "id": .string(identityID.uuidString.lowercased()),
                "display_name": .string(displayName),
            ]),
            "host": .string(host),
        ])
    }

    var description: String {
        "InfisicalTokenReply(redacted, expiresAt: \(expiresAt.timeIntervalSince1970), "
            + "identity: \(identityID.uuidString.lowercased()))"
    }

    var debugDescription: String { description }
}

/// One miss in an `infisical_secrets` reply. Never carries a secret value.
struct InfisicalSecretMiss: Sendable, Equatable {
    let item: InfisicalSecretRequestItem
    let message: String

    var json: AgentJSON {
        var object = item.wireObject
        object["message"] = .string(message)
        return .object(object)
    }
}

/// Channel result for `infisical_secrets`. Either every item's value, or only the misses
/// (successful values are dropped). Secret values never appear in `description`.
struct InfisicalSecretsReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    enum Body: Sendable, Equatable {
        case secrets([String: String])
        case missing([InfisicalSecretMiss])
    }

    let body: Body
    let identityLabel: String
    let hitCount: Int
    let missCount: Int

    var json: AgentJSON {
        switch body {
        case .secrets(let map):
            let object = Dictionary(uniqueKeysWithValues: map.map { ($0.key, AgentJSON.string($0.value)) })
            return .object(["secrets": .object(object)])
        case .missing(let misses):
            return .object(["missing": .array(misses.map(\.json))])
        }
    }

    /// Recent-row / audit target: identity label plus counts; never values.
    var servedSummary: String {
        "\(identityLabel) hits=\(hitCount) misses=\(missCount)"
    }

    var description: String {
        "InfisicalSecretsReply(redacted, hits: \(hitCount), misses: \(missCount))"
    }

    var debugDescription: String { description }
}

/// A successful `aws_credential`. Wire result is the AWS SDK credential_process
/// JSON plus `Profile` and `Uid`; `aws-credential` strips those two so its stdout stays the
/// credential_process object alone (`AwsCredentialWire`). Secret and session token are redacted in
/// `description`.
struct AwsCredentialReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let credential: R2TemporaryCredential
    let grantExpiresAt: Date
    let profileID: UUID
    let alias: String
    let uid: String

    var json: AgentJSON {
        guard case .object(var object) = credential.credentialProcessJSON else {
            return credential.credentialProcessJSON
        }
        object["Profile"] = .string(alias)
        object["Uid"] = .string(uid)
        return .object(object)
    }

    var description: String {
        "AwsCredentialReply(redacted, expiration: \(credential.expiration.timeIntervalSince1970), "
            + "profile: \(profileID.uuidString.lowercased()))"
    }

    var debugDescription: String { description }
}

/// Successful `wallet_address`. Never includes the phrase or private key.
struct WalletAddressReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let address: String
    let alias: String
    let accountIndex: Int
    let grantExpiresAt: Date
    let walletID: UUID

    var json: AgentJSON {
        .object([
            "address": .string(address),
            "alias": .string(alias),
            "account_index": .number(Double(accountIndex)),
        ])
    }

    var description: String {
        "WalletAddressReply(alias: \(alias), address: \(address), account_index: \(accountIndex))"
    }

    var debugDescription: String { description }
}

/// Successful `wallet_send`. Never includes the phrase, key, rpc_url, or raw tx.
struct WalletSendReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let result: WalletSendResult
    let grantExpiresAt: Date
    let walletID: UUID
    let alias: String

    var json: AgentJSON { result.json }

    var description: String {
        "WalletSendReply(alias: \(alias), hash: \(result.hash), from: \(result.from))"
    }

    var debugDescription: String { description }
}

/// A successful `kubernetes_token`. The raw token is never in `description`.
/// `expiresAt` is min(token expiry, grant expiry). `server` is the credential's https URL;
/// `context` is the cluster alias (kubeconfig context name).
struct KubernetesTokenReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let token: String
    let server: String
    let caData: String
    let context: String
    let expiresAt: Date
    let grantExpiresAt: Date
    let clusterID: UUID
    let alias: String

    var json: AgentJSON {
        .object([
            "token": .string(token),
            "server": .string(server),
            "ca_data": .string(caData),
            "context": .string(context),
            "expires_at": .string(expiresAt.formatted(.iso8601)),
            "grant_expires_at": .string(grantExpiresAt.formatted(.iso8601)),
            "cluster": .object([
                "id": .string(clusterID.uuidString.lowercased()),
                "alias": .string(alias),
            ]),
        ])
    }

    var description: String {
        "KubernetesTokenReply(redacted, expiresAt: \(expiresAt.timeIntervalSince1970), "
            + "cluster: \(clusterID.uuidString.lowercased()))"
    }

    var debugDescription: String { description }
}

extension GrantSummary {
    /// The `status` result: per grant `grant_id`, client, owner, App when known,
    /// `issued_at`, `grant_expires_at`, optional token `expires_at` (only when a token is
    /// cached), repos/permissions, `served_without_prompt`. Never a token value.
    /// Optional `server` is the answering process (gate when relayed); omit when empty.
    static func statusJSON(_ grants: [GrantSummary], server: [String: String] = [:]) -> AgentJSON {
        var root: [String: AgentJSON] = [
            "grants": .array(grants.map { grant in
                var object: [String: AgentJSON] = [
                    "grant_id": .string(grant.id.uuidString.lowercased()),
                    "provider": .string(grant.provider.rawValue),
                    "client": .string(grant.clientProduct),
                    "owner": .string(grant.owner),
                    "issued_at": .string(grant.issuedAt.formatted(.iso8601)),
                    "grant_expires_at": .string(grant.expiresAt.formatted(.iso8601)),
                    "repositories": .array(grant.repositories.map(AgentJSON.string)),
                    "permissions": .object(grant.permissions.mapValues(AgentJSON.string)),
                    "served_without_prompt": .bool(grant.servedWithoutPrompt),
                ]
                if let appID = grant.appID {
                    object["app_id"] = .string(appID)
                }
                if let appAlias = grant.appAlias {
                    object["app_alias"] = .string(appAlias)
                }
                if let tokenExpiresAt = grant.tokenExpiresAt {
                    object["expires_at"] = .string(tokenExpiresAt.formatted(.iso8601))
                }
                return .object(object)
            }),
        ]
        if let serverObject = VersionLine.versionObject(server) {
            root["server"] = serverObject
        }
        return .object(root)
    }
}

/// A successful `catalog` reply. No token, no private key, no keychain account.
struct CatalogReply: Sendable, Equatable {
    /// Product key (`claude`) when the peer is a named AI CLI; otherwise the structural kind
    /// wire name (`unattributed`, `agent_cli`, …).
    let client: String
    let ttlHours: CatalogTTLBounds
    let elevationTTLHours: Int
    /// Bundled normal-tier permission ceiling.
    let normal: [String: PolicyPermissionLevel]
    /// Short strings describing when a request is elevated.
    let elevatedWhen: [String]
    let apps: [GitHubAppRecord]
    /// Imported Infisical identities (display only; no secret, no organization slug).
    let identities: [InfisicalIdentityRecord]
    /// Imported Kubernetes clusters (display only; no cert, key, token, or CA).
    let clusters: [KubernetesClusterRecord]
    /// Imported R2 profiles (display only; no access key id or secret).
    let r2Profiles: [R2ProfileRecord]
    /// Imported test wallets (display only; address is public, no phrase).
    let wallets: [WalletRecord]
    /// Imported KV sources (name, uid, key names; never a value).
    let kvSources: [KVSourceRecord]
    /// Answering process (gate when relayed). Empty omitted on the wire.
    let server: [String: String]

    /// `{client, ttl_hours, …, apps, infisical, kubernetes, r2, wallets, kv, server?}`.
    var json: AgentJSON {
        var object: [String: AgentJSON] = [
            "client": .string(client),
            "ttl_hours": ttlHours.json,
            "elevation_ttl_hours": .number(Double(elevationTTLHours)),
            "normal": .object(normal.mapValues { .string($0.rawValue) }),
            "elevated_when": .array(elevatedWhen.map(AgentJSON.string)),
            "apps": .array(apps.map(Self.appJSON)),
            "infisical": .array(identities.map(Self.identityJSON)),
            "kubernetes": .array(clusters.map(Self.clusterJSON)),
            "r2": .array(r2Profiles.map(Self.r2JSON)),
            "wallets": .array(wallets.map(Self.walletJSON)),
            "kv": .array(kvSources.map(Self.kvJSON)),
        ]
        if let serverObject = VersionLine.versionObject(server) {
            object["server"] = serverObject
        }
        return .object(object)
    }

    static func make(
        client: AgentClientIdentity,
        ttlRange: GrantTTLRange,
        policy: PolicyDocument,
        apps: [GitHubAppRecord],
        identities: [InfisicalIdentityRecord] = [],
        clusters: [KubernetesClusterRecord] = [],
        r2Profiles: [R2ProfileRecord] = [],
        wallets: [WalletRecord] = [],
        kvSources: [KVSourceRecord] = [],
        server: [String: String] = VersionLine.processServerFields()
    ) -> CatalogReply {
        let product = ClientProduct.policyKey(for: client)
        let clientKind = product ?? Self.kindWireName(client.kind)
        return CatalogReply(
            client: clientKind,
            ttlHours: ttlRange.catalogBounds(policyMaxHours: policy.grant.maxTTLHours),
            elevationTTLHours: policy.grant.elevationTTLHours,
            normal: policy.normal,
            elevatedWhen: PolicyEvaluator.elevatedWhenDescriptions,
            apps: apps,
            identities: identities,
            clusters: clusters,
            r2Profiles: r2Profiles,
            wallets: wallets,
            kvSources: kvSources,
            server: server
        )
    }

    /// `{name, uid, keys}`. `keys` are the env var names the source holds, sorted; no value and no
    /// keychain account.
    private static func kvJSON(_ record: KVSourceRecord) -> AgentJSON {
        .object([
            "name": .string(record.name),
            "uid": .string(record.uid),
            "keys": .array(record.keyNames.map(AgentJSON.string)),
        ])
    }

    /// `{id, display_name, host}`. `host` is `displayHost`. No keychain read, no organization slug.
    private static func identityJSON(_ record: InfisicalIdentityRecord) -> AgentJSON {
        .object([
            "id": .string(record.id.uuidString.lowercased()),
            "display_name": .string(record.displayName),
            "host": .string(record.displayHost),
        ])
    }

    /// `{id, alias, server_host, namespace, service_account}`. Display only.
    private static func clusterJSON(_ record: KubernetesClusterRecord) -> AgentJSON {
        .object([
            "id": .string(record.id.uuidString.lowercased()),
            "alias": .string(record.alias),
            "server_host": .string(record.serverHost),
            "namespace": .string(record.namespace),
            "service_account": .string(record.serviceAccount),
        ])
    }

    /// `{id, alias, uid, accessKeyId}`. `alias` is the profile name. `accessKeyId` is null for a
    /// profile stored by an older version until its next replace, edit or Check. Never the secret or
    /// session token.
    private static func r2JSON(_ record: R2ProfileRecord) -> AgentJSON {
        .object([
            "id": .string(record.id.uuidString.lowercased()),
            "alias": .string(record.alias),
            "uid": .string(record.uid),
            "accessKeyId": record.accessKeyId.map(AgentJSON.string) ?? .null,
        ])
    }

    /// `{id, alias, address}`. Address is account 0 (public).
    private static func walletJSON(_ record: WalletRecord) -> AgentJSON {
        .object([
            "id": .string(record.id.uuidString.lowercased()),
            "alias": .string(record.alias),
            "address": .string(record.address),
        ])
    }

    private static func appJSON(_ record: GitHubAppRecord) -> AgentJSON {
        var object: [String: AgentJSON] = [
            "app_id": .string(record.appID),
            "key_protection": .string(record.atRestMode.rawValue),
        ]
        if let alias = record.alias {
            object["display_name"] = .string(alias)
        }
        if let fingerprint = record.keyFingerprintSHA256 {
            object["key_fingerprint"] = .string(fingerprint)
        } else {
            object["key_fingerprint"] = .null
        }
        return .object(object)
    }

    private static func kindWireName(_ kind: AgentClientIdentity.Kind) -> String {
        switch kind {
        case .application: "application"
        case .executable: "executable"
        case .agentCLI: "agent_cli"
        case .interpreter: "interpreter"
        case .terminal: "terminal"
        case .unattributed: "unattributed"
        }
    }
}
