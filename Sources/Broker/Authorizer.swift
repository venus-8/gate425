import Foundation

enum AuthorizationOutcome: Sendable {
    /// The owner confirmed this request on this Mac (an `LAContext` evaluated with the policy of the
    /// request's `factor`: Touch ID, or the password); the grant may be issued. Single-use: an
    /// authorization the broker does not consume (the key is already loaded, the request timed
    /// out, another leg won the race) is invalidated, so an evaluated context never lingers.
    case verified(VaultAuthorization)
    /// The owner refused, cancelled, or the check failed.
    case denied
    /// This authorizer cannot ask anyone right now (no enrolled biometry, or password approval off).
    case unavailable
    /// The authorizer's own deadline passed with no answer.
    case timeout

    /// Releases the authorization of a verified outcome that will not be used.
    func discardUnlock() {
        if case .verified(let authorization) = self { authorization.invalidate() }
    }

    var isVerified: Bool {
        if case .verified = self { return true }
        return false
    }
}

struct AuthorizationBatchMember: Sendable, Equatable, Identifiable {
    let subject: GrantSubject
    let sourceID: UUID
    let label: String
    let highRisk: Bool
    let version: String?
    let updatedAt: Date?
    let ttlSeconds: Int?
    let ttlMinutes: Int?
    let ttlHours: Int?
    let attributes: [String]

    init(
        subject: GrantSubject,
        sourceID: UUID,
        label: String,
        highRisk: Bool,
        version: String? = nil,
        updatedAt: Date? = nil,
        ttlSeconds: Int? = nil,
        ttlMinutes: Int? = nil,
        ttlHours: Int? = nil,
        attributes: [String] = []
    ) {
        self.subject = subject
        self.sourceID = sourceID
        self.label = label
        self.highRisk = highRisk
        self.version = version
        self.updatedAt = updatedAt
        self.ttlSeconds = ttlSeconds
        self.ttlMinutes = ttlMinutes
        self.ttlHours = ttlHours
        self.attributes = attributes
    }

    var id: String {
        switch subject {
        case .infisical(let id): "infisical:\(id.uuidString.lowercased())"
        case .kubernetes(let id): "kubernetes:\(id.uuidString.lowercased())"
        case .r2(let id): "r2:\(id.uuidString.lowercased())"
        case .kv(let id): "kv:\(id.uuidString.lowercased())"
        case .github(let owner, let appID): "github:\(owner.lowercased()):\(appID ?? "*")"
        }
    }
}

enum AuthorizationBatchPlanError: Error, Equatable {
    case empty
    case duplicateMember
    case mixedRisk
    case riskChanged
    case tooManyMembers
}

struct AuthorizationBatchPlan: Sendable, Equatable {
    let members: [AuthorizationBatchMember]

    static func make(
        members: [AuthorizationBatchMember],
        triggerSourceID: UUID,
        currentHighRiskSourceIDs: Set<UUID>,
        memberLimit: Int
    ) throws -> AuthorizationBatchPlan {
        guard !members.isEmpty else { throw AuthorizationBatchPlanError.empty }
        guard members.count <= memberLimit else { throw AuthorizationBatchPlanError.tooManyMembers }
        let ids = members.map(\.sourceID)
        guard Set(ids).count == ids.count, !ids.contains(triggerSourceID) else {
            throw AuthorizationBatchPlanError.duplicateMember
        }
        guard Set(members.map(\.highRisk)).count == 1 else { throw AuthorizationBatchPlanError.mixedRisk }
        guard members.allSatisfy({ currentHighRiskSourceIDs.contains($0.sourceID) == $0.highRisk }) else {
            throw AuthorizationBatchPlanError.riskChanged
        }
        return AuthorizationBatchPlan(members: members)
    }
}

/// What the owner is asked to confirm. Everything here is derived by the app (identity from the
/// kernel, permissions resolved against the signed normal tier, TTL clamped), except
/// `unverifiedReason`, which is the agent's own text after `AgentReasonText.sanitize`.
struct AuthorizationRequest: Sendable, Equatable, Identifiable {
    let id: UUID
    /// Policy key of the AI product (`claude`, `grok`, …).
    let clientProduct: String
    /// The classifier's display name (`Claude Code`).
    let clientName: String
    /// One line about the process the classifier attributed the call to (its path, or the
    /// interpreter and script). Display only.
    let processChain: String
    /// From `LOCAL_PEERPID`; informational (racy), never used to decide.
    let agentPID: Int32?
    /// Lowercased GitHub owner the grant is for.
    let owner: String
    /// This request's repositories; `["*"]` is owner-wide.
    let repositories: [String]
    /// This request's effective permissions (name → `read`/`write`/`admin`).
    let permissions: [String: String]
    /// Lifetime of the grant being asked for.
    let ttlSeconds: Int
    var ttlHours: Int {
        guard ttlSeconds > 0 else { return 0 }
        return ttlSeconds / 3_600 + (ttlSeconds % 3_600 == 0 ? 0 : 1)
    }
    /// The agent's `reason`, sanitised. UNTRUSTED: shown as the agent's claim, never interpreted,
    /// and never put into a system authentication sheet.
    let unverifiedReason: String?
    /// GitHub App id when the request named an App before mint. Nil when resolved at mint.
    let appID: String?
    /// Alias of that App when set. Nil when unknown or the request omitted `app`.
    let appAlias: String?
    /// Why this request is broad. Empty → normal screen 7; non-empty → screen 7b.
    let broadReasons: [BroadReason]
    let highRiskSource: Bool
    /// The confirmation asked for (`ApprovalProtection.factor`). `password` only for a request a
    /// `password` source serves on a Mac without biometry; `nil` when password approval is off and
    /// the source opens only with it.
    let factor: VaultAtRestMode?
    /// Paired relay display name when this request arrived over the remote gate. From the
    /// gate's `paired-relays` record, never from a relay-sent field. `nil` for local callers. E3
    /// shows it on the sheet; Equatable includes it.
    let relayHost: String?
    /// Paired relay id for Grant / GrantSummary provenance when issued for a relayed caller.
    /// Not in `GrantKey` (2026-12-07). `nil` locally. Distinct from `relayHost` (display name).
    let host: String?
    /// GitHub owner/App, or one Infisical identity. Default is GitHub from `owner` / `appID`.
    let subject: GrantSubject
    /// Infisical alias captured when the sheet was built. Nil for GitHub and for an identity
    /// imported without an alias. Issue compares this to the keychain blob, not a later read
    /// of UserDefaults.
    let infisicalAlias: String?
    /// Infisical `displayHost` captured when the sheet was built. Nil for GitHub. The sheet shows
    /// it under the label; issue compares it to the blob host.
    let infisicalDisplayHost: String?
    /// Kubernetes alias captured when the sheet was built. Nil for GitHub / Infisical. Issue
    /// compares this (and server host / namespace / SA) to the keychain blob.
    let kubernetesAlias: String?
    /// Display server host from the UserDefaults record at sheet time.
    let kubernetesServerHost: String?
    let kubernetesNamespace: String?
    let kubernetesServiceAccount: String?
    /// R2 alias captured when the sheet was built. Issue compares it to the keychain blob.
    let r2Alias: String?
    /// KV source uid (`kv_7f3a9c`) captured when the sheet was built. Names only: the sheet
    /// and the grant never carry a value.
    let kvUID: String?
    /// Key names the agent asked for in this `kv_env` call, for the sheet.
    let kvRequestedKeys: [String]
    /// Minutes snapshot for an R2 login. Nil for GitHub / Infisical / Kubernetes (hours).
    let ttlMinutes: Int?
    let batchMembers: [AuthorizationBatchMember]
    let batchGroupID: UUID?
    let batchGroupSourceIDs: Set<UUID>
    let batchGroupSnapshots: [SourceGroup]
    let kvUpdatedAt: Date?
    let kvKeyNames: [String]
    let r2ImportedAt: Date?
    let r2KeychainAccount: String?
    let infisicalImportedAt: Date?
    let infisicalKeychainAccount: String?
    let kubernetesImportedAt: Date?
    let kubernetesKeychainAccount: String?

    init(
        id: UUID,
        clientProduct: String,
        clientName: String,
        processChain: String,
        agentPID: Int32?,
        owner: String,
        repositories: [String],
        permissions: [String: String],
        ttlHours: Int,
        ttlSeconds: Int? = nil,
        unverifiedReason: String?,
        appID: String? = nil,
        appAlias: String? = nil,
        broadReasons: [BroadReason] = [],
        relayHost: String? = nil,
        host: String? = nil,
        subject: GrantSubject? = nil,
        infisicalAlias: String? = nil,
        infisicalDisplayHost: String? = nil,
        kubernetesAlias: String? = nil,
        kubernetesServerHost: String? = nil,
        kubernetesNamespace: String? = nil,
        kubernetesServiceAccount: String? = nil,
        r2Alias: String? = nil,
        kvUID: String? = nil,
        kvRequestedKeys: [String] = [],
        ttlMinutes: Int? = nil,
        highRiskSource: Bool = false,
        factor: VaultAtRestMode? = .biometric,
        batchMembers: [AuthorizationBatchMember] = [],
        batchGroupID: UUID? = nil,
        batchGroupSourceIDs: Set<UUID> = [],
        batchGroupSnapshots: [SourceGroup] = [],
        kvUpdatedAt: Date? = nil,
        kvKeyNames: [String] = [],
        r2ImportedAt: Date? = nil,
        r2KeychainAccount: String? = nil,
        infisicalImportedAt: Date? = nil,
        infisicalKeychainAccount: String? = nil,
        kubernetesImportedAt: Date? = nil,
        kubernetesKeychainAccount: String? = nil
    ) {
        self.id = id
        self.clientProduct = clientProduct
        self.clientName = clientName
        self.processChain = processChain
        self.agentPID = agentPID
        self.owner = owner
        self.repositories = repositories
        self.permissions = permissions
        self.ttlSeconds = ttlSeconds ?? ttlHours * 3_600
        self.unverifiedReason = unverifiedReason
        self.appID = appID
        self.appAlias = appAlias
        self.broadReasons = broadReasons
        self.highRiskSource = highRiskSource
        self.factor = factor
        self.relayHost = relayHost
        self.host = host
        self.subject = subject ?? .github(owner: owner, appID: appID)
        self.infisicalAlias = infisicalAlias
        self.infisicalDisplayHost = infisicalDisplayHost
        self.kubernetesAlias = kubernetesAlias
        self.kubernetesServerHost = kubernetesServerHost
        self.kubernetesNamespace = kubernetesNamespace
        self.kubernetesServiceAccount = kubernetesServiceAccount
        self.r2Alias = r2Alias
        self.kvUID = kvUID
        self.kvRequestedKeys = kvRequestedKeys
        self.ttlMinutes = ttlMinutes
        self.batchMembers = batchMembers
        self.batchGroupID = batchGroupID
        self.batchGroupSourceIDs = batchGroupSourceIDs
        self.batchGroupSnapshots = batchGroupSnapshots
        self.kvUpdatedAt = kvUpdatedAt
        self.kvKeyNames = kvKeyNames
        self.r2ImportedAt = r2ImportedAt
        self.r2KeychainAccount = r2KeychainAccount
        self.infisicalImportedAt = infisicalImportedAt
        self.infisicalKeychainAccount = infisicalKeychainAccount
        self.kubernetesImportedAt = kubernetesImportedAt
        self.kubernetesKeychainAccount = kubernetesKeychainAccount
    }

    /// Name of the high-risk source this request would use, for the caution banner. Nil when the request names none (a GitHub request that leaves the App to automatic
    /// selection).
    var highRiskSourceName: String? {
        switch subject {
        case .github:
            if let appAlias, !appAlias.isEmpty { return appAlias }
            return appID.map { "App \($0)" }
        default:
            return owner
        }
    }

    /// Non-empty `broadReasons` → show the broad-grant sheet (Stitch 7b).
    var isBroad: Bool { !broadReasons.isEmpty }

    /// Infisical, Kubernetes, R2 and KV each open their own keychain item; GitHub goes through
    /// the key source.
    var opensOwnCredential: Bool {
        switch subject {
        case .infisical, .kubernetes, .r2, .kv: return true
        case .github: return false
        }
    }

    /// Identity id when this request is an Infisical login; otherwise nil.
    var infisicalIdentityID: UUID? {
        if case .infisical(let identityID) = subject { return identityID }
        return nil
    }

    /// Cluster id when this request is a Kubernetes login; otherwise nil.
    var kubernetesClusterID: UUID? {
        if case .kubernetes(let clusterID) = subject { return clusterID }
        return nil
    }

    /// Profile id when this request is an R2 login; otherwise nil.
    var r2ProfileID: UUID? {
        if case .r2(let profileID) = subject { return profileID }
        return nil
    }

    /// KV source id when this request is a KV login; otherwise nil.
    var kvSourceID: UUID? {
        if case .kv(let sourceID) = subject { return sourceID }
        return nil
    }

    /// Argument of "Log in to %@": GitHub owner, "Infisical · <name>", "Kubernetes · <alias>",
    /// "AWS · <alias>", or "KV · <name>".
    var loginTitleOwner: String {
        switch subject {
        case .github:
            return owner
        case .infisical:
            return "Infisical · \(owner)"
        case .kubernetes:
            return "Kubernetes · \(owner)"
        case .r2:
            return "AWS · \(owner)"
        case .kv:
            return "KV · \(owner)"
        }
    }

    /// One line for a system authentication sheet (macOS prefixes it with "Gate425 is trying to").
    /// Only app-derived facts: owner and repository names passed the argument charset check and
    /// the policy; the agent's reason is left out, so nothing free-form the agent wrote appears
    /// inside a sheet the system draws.
    var summary: String {
        switch subject {
        case .infisical:
            let label = "Infisical · \(owner)"
            return String(
                localized: "let \(clientName) get an Infisical token for \(label) for \(String(ttlSeconds)) s"
            )
        case .kubernetes:
            let label = "Kubernetes · \(owner)"
            return String(
                localized: "let \(clientName) get a Kubernetes token for \(label) for \(String(ttlSeconds)) s"
            )
        case .r2:
            let label = "AWS · \(owner)"
            return String(
                localized: "let \(clientName) get an AWS credential for \(label) for \(String(ttlSeconds)) s"
            )
        case .kv:
            let label = "KV · \(owner)"
            return String(
                localized: "let \(clientName) read environment secrets from \(label) for \(String(ttlSeconds)) s"
            )
        case .github:
            break
        }
        // Owner / repo names and permission keys are data; shell copy is localized.
        let scope = repositories == ["*"]
            ? String(localized: "all repositories")
            : repositories.joined(separator: ", ")
        let access = permissions.keys.sorted().map { "\($0): \(permissions[$0] ?? "")" }.joined(separator: ", ")
        let accessText = access.isEmpty ? String(localized: "default permissions") : access
        return String(
            localized: "let \(clientName) get GitHub tokens for \(owner) for \(String(ttlSeconds)) s (this request: \(scope); \(accessText))"
        )
    }
}

/// Confirms a grant with the owner. A button click is
/// never an authorizer: synthetic clicks are within an agent's reach.
///
/// An implementation should return promptly once its task is cancelled (the broker cancels on its
/// approval deadline). The broker does not wait for that: an authorizer that ignores cancellation
/// cannot hold a client past its deadline.
protocol Authorizer: Sendable {
    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome
}
