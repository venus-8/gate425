import Foundation
import OSLog

/// The request pipeline for `github_token` and `status`, the
/// memory-only grants, and their revocation.
///
/// `github_token`: classify caller → policy tier (normal / elevated) → configured? →
/// grant lookup by `GrantKey` (login or elevation). A live login covers every normal request of
/// its key (approved scope is owner-wide at the `normal` tier). A live elevation covers an
/// elevated request only when its approved scope covers it; anything wider is a new
/// authorization (one sheet per key; in-flight joining as today) → key load → grant or union →
/// mint of the request's own allowance → audit → reply. A login never covers an elevated
/// request (routing by key). A new grant or a wider elevation still needs a `verified`
/// authorizer outcome. A live login's expiry moves to now plus an explicit `ttl_hours`
/// when that instant is later, with no new approval. A grant of a high-risk source is the
/// exception: it lasts the shorter of `HighRiskGrantDuration` and what the same request would
/// get unmarked (a caller's `ttl_seconds` acts through the latter), and its end moves only with a
/// new approval (#512).
///
/// Invariant: the vault's GitHub key is loaded while at least one GitHub grant lives. An
/// Infisical grant does not load or hold that key. Key loads (with the grant insert that
/// follows) and key drops (with the "no GitHub grant left" check that precedes) run one at a
/// time on the key queue, so a grant issued while the last one ends never finds its key dropped.
actor Broker {
    /// `password`: the minter of a password-approved grant, which may use only `password` Apps.
    typealias MinterFactory = @Sendable (VaultAtRestMode) -> any GitHubTokenMinting
    typealias InfisicalMinterFactory = @Sendable (InfisicalCredential) -> any InfisicalGrantMinting
    typealias KubernetesMinterFactory = @Sendable (
        KubernetesCredential,
        UUID,
        Date
    ) -> any KubernetesGrantMinting
    typealias R2MinterFactory = @Sendable (R2Credential, Date) -> any R2GrantMinting
    typealias Observer = @Sendable (BrokerSnapshot) -> Void

    private let policy: PolicyDocument
    private let highRiskSources: HighRiskSourceStore
    private let sourceGroupSettings: SourceGroupSettingsStore
    /// Requests that currently hold a high-risk grant, by grant id. A high-risk grant is
    /// single-use: it ends when its last holder has been served (`releaseHighRisk`). Kept out of
    /// `Grant` so a stale copy of a grant written back after an `await` cannot reset the count.
    private var highRiskHolders: [UUID: Int] = [:]
    private let authorizer: any Authorizer
    private let keySource: any BrokerKeySource
    private let makeMinter: MinterFactory
    private let audit: any AuditSink
    private let clock: any GitHubClock
    private let ttlRange: @Sendable () -> GrantTTLRange
    /// Live App list for `catalog`. Read at call time; never caches.
    private let listApps: @Sendable () -> [GitHubAppRecord]
    /// Display records only. Read at call time; never caches and never reads the keychain.
    private let infisicalIdentities: @Sendable () -> [InfisicalIdentityRecord]
    private let infisicalSecrets: (any InfisicalSecretSource)?
    private let makeInfisicalMinter: InfisicalMinterFactory?
    /// Shared Universal Auth / secret GET client. Nil in tests that never fetch secrets.
    private let infisicalAPI: InfisicalAPIClient?
    /// Display records only. Read at call time; never caches and never reads the keychain.
    private let kubernetesClusters: @Sendable () -> [KubernetesClusterRecord]
    private let kubernetesSecrets: (any KubernetesSecretSource)?
    private let makeKubernetesMinter: KubernetesMinterFactory?
    /// Display records only. Read at call time; never caches and never reads the keychain.
    private let r2Profiles: @Sendable () -> [R2ProfileRecord]
    private let r2Secrets: (any R2SecretSource)?
    private let makeR2Minter: R2MinterFactory?
    /// Settings minutes for R2, read at request time; the grant stores the snapshot.
    private let r2Seconds: @Sendable () -> Int
    /// The high-risk duration setting, read at request time (#512).
    private let highRiskSeconds: @Sendable () -> Int
    /// What this Mac offers and the password switch, read at each decision (D13).
    private let protection: @Sendable () -> ApprovalProtection
    /// Display records only. Read at call time; never caches and never reads the keychain.
    /// Display records only. Read at call time, on every `kv_env` request, so a replaced or
    /// removed source is seen at once; never caches and never reads the keychain.
    private let kvSources: @Sendable () -> [KVSourceRecord]
    private let kvSecrets: (any KVSecretSource)?
    private let approvalTimeout: TimeInterval
    /// Refusal / timeout / failure rows for the 30-day History store. Served rows stay on
    /// the audit fan-out only so nothing is written twice. Nil in tests that do not need it.
    private let historyRefusals: (any HistoryRefusalSink)?

    private var grants: [GrantKey: Grant] = [:]
    private var pending: [GrantKey: Pending] = [:]
    private var expiryTasks: [UUID: Task<Void, Never>] = [:]
    private var keyQueueTail: Task<Void, Never>?
    private var revision: UInt64 = 0
    /// Bumped on leaving mixed mode: a request that entered before it gets no grant.
    private var modeEpoch = 0
    private var observer: Observer?
    /// Finished token ops this app run, newest first. Cap ``recentRequestsCap``.
    private var recentRequests: [RecentGateRequest] = []
    static let recentRequestsCap = 20

    init(
        policy: PolicyDocument,
        authorizer: any Authorizer,
        keySource: any BrokerKeySource,
        makeMinter: @escaping MinterFactory,
        audit: any AuditSink,
        clock: any GitHubClock,
        ttlRange: @escaping @Sendable () -> GrantTTLRange,
        listApps: @escaping @Sendable () -> [GitHubAppRecord] = { VaultConfigStore().apps() },
        infisicalIdentities: @escaping @Sendable () -> [InfisicalIdentityRecord] = {
            InfisicalIdentityStore().identities()
        },
        infisicalSecrets: (any InfisicalSecretSource)? = nil,
        makeInfisicalMinter: InfisicalMinterFactory? = nil,
        infisicalAPI: InfisicalAPIClient? = nil,
        kubernetesClusters: @escaping @Sendable () -> [KubernetesClusterRecord] = {
            KubernetesClusterStore().clusters()
        },
        kubernetesSecrets: (any KubernetesSecretSource)? = nil,
        makeKubernetesMinter: KubernetesMinterFactory? = nil,
        r2Profiles: @escaping @Sendable () -> [R2ProfileRecord] = {
            R2ProfileStore().profiles()
        },
        r2Secrets: (any R2SecretSource)? = nil,
        makeR2Minter: R2MinterFactory? = nil,
        r2Minutes: (@Sendable () -> Int)? = nil,
        r2Seconds: (@Sendable () -> Int)? = nil,
        kvSources: @escaping @Sendable () -> [KVSourceRecord] = {
            KVSourceStore().sources()
        },
        kvSecrets: (any KVSecretSource)? = nil,
        approvalTimeout: TimeInterval = ApprovalWait.defaultSeconds,
        historyRefusals: (any HistoryRefusalSink)? = nil,
        highRiskSources: HighRiskSourceStore = HighRiskSourceStore(),
        sourceGroupSettings: SourceGroupSettingsStore = SourceGroupSettingsStore(),
        highRiskSeconds: @escaping @Sendable () -> Int = { HighRiskGrantDuration.defaultSeconds },
        protection: @escaping @Sendable () -> ApprovalProtection = ApprovalProtection.system
    ) {
        self.policy = policy
        self.highRiskSources = highRiskSources
        self.sourceGroupSettings = sourceGroupSettings
        self.authorizer = authorizer
        self.keySource = keySource
        self.makeMinter = makeMinter
        self.audit = audit
        self.clock = clock
        self.ttlRange = ttlRange
        self.listApps = listApps
        self.infisicalIdentities = infisicalIdentities
        self.infisicalSecrets = infisicalSecrets
        self.makeInfisicalMinter = makeInfisicalMinter
        self.infisicalAPI = infisicalAPI
        self.kubernetesClusters = kubernetesClusters
        self.kubernetesSecrets = kubernetesSecrets
        self.makeKubernetesMinter = makeKubernetesMinter
        self.r2Profiles = r2Profiles
        self.r2Secrets = r2Secrets
        self.makeR2Minter = makeR2Minter
        self.r2Seconds = r2Seconds ?? {
            if let r2Minutes { return r2Minutes() * 60 }
            let policy = PolicyLoader.load(from: .main)
            return R2CredentialMinutes.loadSeconds(from: .standard, policyCeilingSeconds: policy.grant.maxR2TTLSeconds)
        }
        self.kvSources = kvSources
        self.kvSecrets = kvSecrets
        self.approvalTimeout = approvalTimeout
        self.historyRefusals = historyRefusals
        self.highRiskSeconds = highRiskSeconds
        self.protection = protection
    }

    // MARK: - github_token

    /// - Parameters:
    ///   - host: GrantKey host token for a relayed caller: the paired `relayID` uuid string
    ///     from `paired-relays`. Never a relay-sent name. `nil` for local callers.
    ///   - relayName: Paired display name for the sheet and audit. `nil` for local callers.
    func githubToken(
        _ arguments: ValidatedGitHubTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<GitHubTokenReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let owner = arguments.owner.lowercased()
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        let recentTarget = Self.recentRequestTarget(github: arguments)
        var outcomeCode: AgentErrorCode? = .internalError
        let recentOwner = owner
        var recentRepositories: [String] = arguments.requestedRepositories ?? ["*"]
        var recentPermissions = (arguments.permissions ?? [:]).mapValues(\.rawValue)
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        var recentCached = false
        var recentTier: GrantTier?
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.githubToken,
                provider: .github,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: recentRepositories,
                permissions: recentPermissions,
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: recentCached
                ),
                tier: recentTier,
                grantID: recentGrantID
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<GitHubTokenReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        func succeed(_ reply: GitHubTokenReply) -> Result<GitHubTokenReply, BrokerFailure> {
            outcomeCode = nil
            return .success(reply)
        }
        guard await keySource.isConfigured() else {
            return fail(BrokerFailure(
                .notConfigured,
                "No GitHub App key has been imported. Import a GitHub App key in Gate425 Settings."
            ))
        }
        let preferredApp: GitHubAppRecord?
        do {
            preferredApp = try resolvePreferredApp(arguments.app)
        } catch {
            return fail(error)
        }
        await endExpiredGrants()

        let highRisk = isHighRiskGitHubApp(preferredApp)
        // Settings clamp first; the evaluator then applies the policy ceiling (login) or
        // replaces with elevation_ttl_hours (elevated).
        let decision = PolicyEvaluator.evaluate(
            policy: policy,
            owner: owner,
            requestedRepositories: arguments.requestedRepositories,
            requestedPermissions: arguments.permissions,
            requestedTTLSeconds: ttlRange().clampSeconds(requested: arguments.ttlSeconds),
            highRiskSource: highRisk
        )
        guard case .allow(let allowance) = decision else {
            if case .deny(let reason) = decision {
                return fail(BrokerFailure(reason))
            }
            return fail(BrokerFailure(.policyDenied, "The policy does not allow this request; call catalog."))
        }
        let grantTier: GrantTier
        var broadReasons: [BroadReason]
        switch allowance.tier {
        case .normal:
            grantTier = .login
            broadReasons = []
        case .elevated(let reasons):
            grantTier = .elevation
            broadReasons = reasons
        }
        if highRisk { broadReasons.insert(.highRiskSource, at: 0) }
        // `allowance` is what the request gets unmarked, the caller's ttl already applied.
        let ttlSeconds = highRisk
            ? min(allowance.ttlSeconds, highRiskTTLSeconds(ceiling: policy.grant.maxTTLSeconds))
            : allowance.ttlSeconds
        recentTier = grantTier
        recentRepositories = allowance.repositories
        recentPermissions = allowance.permissions.mapValues(\.rawValue)
        // When the request names an App, the grant key includes that App id so a live grant for
        // another App (or an unbound one) never covers it and is never switched.
        // Caller class and relay id are not in the key (2026-12-07); host stays provenance only.
        let key = GrantKey.make(
            for: client,
            githubOwner: owner,
            appID: preferredApp?.appID,
            tier: grantTier,
            host: relayHost,
            highRisk: highRisk
        )
        let reasonText = AgentReasonText.sanitize(reason)
        recentReason = reasonText
        let permissions = allowance.permissions.mapValues(\.rawValue)
        // Coverage scope: login is fixed as owner-wide at the normal tier so any normal request
        // of this key is covered. Elevation uses the request's own effective scope (union on
        // later approvals). Mint still uses the request's repositories and permissions.
        let scope: GrantScope
        switch grantTier {
        case .login:
            scope = GrantScope(repositories: ["*"], permissions: policy.normal)
        case .elevation:
            scope = GrantScope(repositories: allowance.repositories, permissions: allowance.permissions)
        }
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: product,
            clientName: client.displayName,
            processChain: client.detail ?? client.displayName,
            agentPID: peer.pid,
            owner: owner,
            repositories: allowance.repositories,
            permissions: permissions,
            ttlHours: ttlSeconds / 3_600,
            ttlSeconds: ttlSeconds,
            unverifiedReason: reasonText,
            appID: preferredApp?.appID,
            appAlias: preferredApp?.alias,
            broadReasons: broadReasons,
            relayHost: pairedRelayName,
            host: relayHost,
            highRiskSource: highRisk,
            factor: await keySource.approvalFactor(appID: preferredApp?.appID)
        )
        let grantID: UUID
        let authorizedNow: Bool
        switch await resolveGrant(
            key: key,
            scope: scope,
            request: request,
            explicitLoginTTL: grantTier == .login && arguments.ttlSeconds != nil,
            epoch: epoch
        ) {
        case .success(let resolved):
            grantID = resolved.id
            authorizedNow = resolved.authorizedNow
            recentGrantID = grantID
            recentAuthorizedNow = authorizedNow
        case .failure(let failure):
            return fail(failure)
        }
        guard let grant = grants[key], grant.id == grantID, case .github(let minter) = grant.backing else {
            return fail(Self.grantEnded)
        }

        let minted: GitHubInstallationToken
        do {
            minted = try await minter.installationToken(
                owner: owner,
                repositories: allowance.repositories == ["*"] ? nil : allowance.repositories,
                permissions: permissions,
                preferredApp: preferredApp?.id,
                preferredAppLabel: preferredApp.map { $0.alias ?? $0.appID },
                minRemainingMinutes: arguments.minRemainingMinutes
            )
        } catch {
            return fail(await failure(forMintError: error))
        }
        // The grant may have been ended (or expired) while GitHub answered: then nothing is served.
        guard var live = grants[key], live.id == grantID, live.expiresAt > clock.now(),
              case .github(let liveMinter) = live.backing
        else {
            return fail(Self.grantEnded)
        }
        let fingerprint = TokenFingerprint.of(minted.token)
        // Served repos do not widen the approved scope. That moves only in `issueGrant`.
        // `recordServingApp` awaits the minter. A grant ended or expired during that await must
        // stay ended: writing this copy back would resurrect it (pre-existing).
        if live.appID == nil {
            await recordServingApp(on: &live, owner: owner, preferred: preferredApp, minter: liveMinter)
        }
        let filledAppID = live.appID
        let filledAppAlias = live.appAlias
        guard var current = grants[key], current.id == grantID, current.expiresAt > clock.now() else {
            return fail(Self.grantEnded)
        }
        let cached = minted.cached
        recentCached = cached
        current.recordServed(fingerprint: fingerprint, tokenExpiresAt: minted.expiresAt)
        if current.appID == nil {
            current.appID = filledAppID
            current.appAlias = filledAppAlias
        }
        grants[key] = current
        let repositories = minted.repositories.isEmpty ? allowance.repositories : minted.repositories.sorted()
        recentRepositories = repositories
        recentPermissions = minted.permissions
        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: reasonText,
            owner: owner,
            repositories: repositories,
            permissions: minted.permissions,
            grantID: grantID,
            authorizedNow: authorizedNow,
            tokenExpiresAt: minted.expiresAt,
            tokenFingerprint: fingerprint,
            cached: cached,
            host: relayHost,
            relayName: pairedRelayName
        ))
        publish()
        return succeed(GitHubTokenReply(
            token: minted.token,
            expiresAt: minted.expiresAt,
            repositories: repositories,
            permissions: minted.permissions,
            grantExpiresAt: current.expiresAt,
            cached: cached
        ))
    }

    // MARK: - repositories

    /// Lists repository names reachable under the caller's live GitHub grant for `owner` /
    /// optional `app`. No approval sheet. No live grant → `not_found` pointing at `github_token`.
    /// The mint stays inside the grant's approved scope; the reply never carries a token.
    func repositories(
        _ arguments: ValidatedRepositoriesArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<RepositoriesReply, BrokerFailure> {
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let owner = arguments.owner.lowercased()
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        let reasonText = AgentReasonText.sanitize(reason)
        var outcomeCode: AgentErrorCode? = .internalError
        var recentRepositories: [String] = []
        var recentPermissions: [String: String] = [:]
        var recentGrantID: UUID?
        var recentCached = false
        var recentTier: GrantTier?
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.repositories,
                provider: .github,
                target: owner,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: owner,
                repositories: recentRepositories,
                permissions: recentPermissions,
                reason: reasonText,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: false,
                    cached: recentCached
                ),
                tier: recentTier,
                grantID: recentGrantID
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<RepositoriesReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        func succeed(_ reply: RepositoriesReply) -> Result<RepositoriesReply, BrokerFailure> {
            outcomeCode = nil
            return .success(reply)
        }

        let preferredApp: GitHubAppRecord?
        do {
            preferredApp = try resolvePreferredApp(arguments.app)
        } catch {
            return fail(error)
        }
        await endExpiredGrants()

        // Same GrantKey components github_token uses for (owner, app). Prefer login (the usual
        // live grant after a normal request); fall back to elevation when only that exists.
        let highRisk = isHighRiskGitHubApp(preferredApp)
        let loginKey = GrantKey.make(
            for: client,
            githubOwner: owner,
            appID: preferredApp?.appID,
            tier: .login,
            host: relayHost,
            highRisk: highRisk
        )
        let elevationKey = GrantKey.make(
            for: client,
            githubOwner: owner,
            appID: preferredApp?.appID,
            tier: .elevation,
            host: relayHost,
            highRisk: highRisk
        )
        let matched: (key: GrantKey, grant: Grant, tier: GrantTier)?
        if let grant = grants[loginKey], case .github = grant.backing {
            matched = (loginKey, grant, .login)
        } else if let grant = grants[elevationKey], case .github = grant.backing {
            matched = (elevationKey, grant, .elevation)
        } else {
            matched = nil
        }
        guard let matched else {
            return fail(BrokerFailure(
                .notFound,
                "No live grant for owner \(owner); call github_token first."
            ))
        }
        let key = matched.key
        let grant = matched.grant
        recentTier = matched.tier
        recentGrantID = grant.id
        guard case .github(let minter) = grant.backing else {
            return fail(Self.grantEnded)
        }

        let mintRepositories: [String]? =
            grant.approved.repositories.contains("*") ? nil : grant.approved.repositories
        let mintPermissions = grant.approved.permissions.mapValues(\.rawValue)
        recentPermissions = mintPermissions

        let listed: InstallationRepositoriesResult
        do {
            listed = try await minter.listAccessibleRepositories(
                owner: owner,
                repositories: mintRepositories,
                permissions: mintPermissions.isEmpty ? nil : mintPermissions,
                preferredApp: preferredApp?.id,
                preferredAppLabel: preferredApp.map { $0.alias ?? $0.appID },
                limit: GitHubAPIClient.installationRepositoriesCap
            )
        } catch {
            return fail(await failure(forMintError: error))
        }

        guard var live = grants[key], live.id == grant.id, live.expiresAt > clock.now(),
              case .github(let liveMinter) = live.backing
        else {
            return fail(Self.grantEnded)
        }
        if live.appID == nil {
            await recordServingApp(on: &live, owner: owner, preferred: preferredApp, minter: liveMinter)
        }
        let filledAppID = live.appID
        let filledAppAlias = live.appAlias
        guard var current = grants[key], current.id == grant.id, current.expiresAt > clock.now() else {
            return fail(Self.grantEnded)
        }
        recentCached = listed.cached
        current.recordServed(fingerprint: listed.tokenFingerprint, tokenExpiresAt: listed.tokenExpiresAt)
        if current.appID == nil {
            current.appID = filledAppID
            current.appAlias = filledAppAlias
        }
        grants[key] = current
        recentRepositories = listed.names
        recentPermissions = listed.mintedPermissions.isEmpty ? mintPermissions : listed.mintedPermissions

        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: reasonText,
            owner: owner,
            repositories: listed.names,
            permissions: recentPermissions,
            grantID: current.id,
            authorizedNow: false,
            tokenExpiresAt: listed.tokenExpiresAt,
            tokenFingerprint: listed.tokenFingerprint,
            cached: listed.cached,
            host: relayHost,
            relayName: pairedRelayName
        ))
        publish()
        return succeed(RepositoriesReply(
            owner: owner,
            appID: current.appID,
            appAlias: current.appAlias,
            repositories: listed.names,
            truncated: listed.truncated
        ))
    }

    // MARK: - infisical_token

    /// One login per imported identity. TTL is the GitHub login path (Settings clamp, then
    /// the policy ceiling) and never elevation. Touch ID on this Mac is the only unlock.
    ///
    /// - Parameters:
    ///   - host: GrantKey host token for a relayed caller (paired `relayID`). `nil` locally.
    ///   - relayName: Paired display name for the sheet and audit. `nil` locally.
    func infisicalToken(
        _ arguments: ValidatedInfisicalTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<InfisicalTokenReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        var recentTarget = arguments.identity ?? ""
        var outcomeCode: AgentErrorCode? = .internalError
        var recentOwner = recentTarget
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        var recentCached = false
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.infisicalToken,
                provider: .infisical,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: [],
                permissions: [:],
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: recentCached
                ),
                tier: .login,
                grantID: recentGrantID
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<InfisicalTokenReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        func succeed(_ reply: InfisicalTokenReply) -> Result<InfisicalTokenReply, BrokerFailure> {
            outcomeCode = nil
            return .success(reply)
        }
        switch await acquireInfisicalAccess(
            identity: arguments.identity,
            items: nil,
            ttlSeconds: arguments.ttlSeconds,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName,
            epoch: epoch
        ) {
        case .failure(let failure):
            if let label = failure.identityLabel {
                recentTarget = label
                recentOwner = label
            }
            return fail(failure.failure)
        case .success(let access):
            recentTarget = access.record.displayName
            recentOwner = access.record.displayName
            recentReason = access.reasonText
            recentGrantID = access.grantID
            recentAuthorizedNow = access.authorizedNow
            recentCached = access.cached
            audit.record(AuditRecord(
                time: clock.now(),
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                reason: access.reasonText,
                owner: access.record.displayName,
                repositories: [],
                permissions: [:],
                grantID: access.grantID,
                authorizedNow: access.authorizedNow,
                tokenExpiresAt: access.token.expiresAt,
                tokenFingerprint: access.fingerprint,
                cached: access.cached,
                host: relayHost,
                relayName: pairedRelayName,
                provider: .infisical
            ))
            publish()
            return succeed(InfisicalTokenReply(
                token: access.token.token,
                expiresAt: access.servedExpiry,
                grantExpiresAt: access.grantExpiresAt,
                identityID: access.record.id,
                displayName: access.record.displayName,
                // Keychain blob host frozen at issue; never UserDefaults displayHost.
                host: access.apiHost.displayString
            ))
        }
    }

    // MARK: - infisical_secrets

    /// Fetch secrets under a live Infisical identity grant. Same login grant and cached
    /// access token as `infisicalToken`. Touch ID once per identity. Fetches every item; any miss
    /// drops successful values from the reply. Secret values are never audited or put in recent.
    func infisicalSecrets(
        _ arguments: ValidatedInfisicalSecretsArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<InfisicalSecretsReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        var recentTarget = arguments.identity
        let locations = arguments.items.map(\.location)
        var outcomeCode: AgentErrorCode? = .internalError
        var recentOwner = recentTarget
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        var recentCached = false
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.infisicalSecrets,
                provider: .infisical,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: [],
                permissions: [:],
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: recentCached
                ),
                tier: .login,
                grantID: recentGrantID,
                infisicalLocations: locations
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<InfisicalSecretsReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        func succeed(_ reply: InfisicalSecretsReply) -> Result<InfisicalSecretsReply, BrokerFailure> {
            outcomeCode = nil
            recentTarget = reply.servedSummary
            return .success(reply)
        }
        guard let api = infisicalAPI else {
            return fail(BrokerFailure(.internalError, "Infisical API client is not configured."))
        }
        let access: InfisicalLiveAccess
        switch await acquireInfisicalAccess(
            identity: arguments.identity,
            items: arguments.items,
            ttlSeconds: nil,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName,
            epoch: epoch
        ) {
        case .failure(let failure):
            if let label = failure.identityLabel {
                recentTarget = label
                recentOwner = label
            }
            return fail(failure.failure)
        case .success(let acquired):
            access = acquired
            recentTarget = access.record.displayName
            recentOwner = access.record.displayName
            recentReason = access.reasonText
            recentGrantID = access.grantID
            recentAuthorizedNow = access.authorizedNow
            recentCached = access.cached
        }
        // Host from the keychain credential used at login, never the request file.
        var secrets: [String: String] = [:]
        var misses: [InfisicalSecretMiss] = []
        secrets.reserveCapacity(arguments.items.count)
        for item in arguments.items {
            let fetched = await api.fetchSecret(
                secretName: item.secretName,
                projectID: item.projectID,
                environment: item.environment,
                secretPath: item.secretPath,
                host: access.apiHost,
                accessToken: access.token.token,
                exactLocation: access.exactLocation
            )
            guard let grant = grants[access.key], grant.id == access.grantID,
                  grant.expiresAt > clock.now() else {
                return fail(Self.grantEnded)
            }
            switch fetched {
            case .value(let value):
                secrets[item.name] = value
            case .miss(let message):
                misses.append(InfisicalSecretMiss(item: item, message: message))
            }
        }
        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: access.reasonText,
            owner: access.record.displayName,
            repositories: [],
            permissions: [:],
            grantID: access.grantID,
            authorizedNow: access.authorizedNow,
            tokenExpiresAt: access.token.expiresAt,
            tokenFingerprint: access.fingerprint,
            cached: access.cached,
            host: relayHost,
            relayName: pairedRelayName,
            provider: .infisical,
            infisicalLocations: locations
        ))
        publish()
        if misses.isEmpty {
            return succeed(InfisicalSecretsReply(
                body: .secrets(secrets),
                identityLabel: access.record.displayName,
                hitCount: secrets.count,
                missCount: 0
            ))
        }
        return succeed(InfisicalSecretsReply(
            body: .missing(misses),
            identityLabel: access.record.displayName,
            hitCount: secrets.count,
            missCount: misses.count
        ))
    }

    /// Shared Infisical login grant + access token for `infisical_token` and `infisical_secrets`.
    private struct InfisicalLiveAccess: Sendable {
        let record: InfisicalIdentityRecord
        let apiHost: InfisicalHost
        let key: GrantKey
        let exactLocation: Bool
        let grantID: UUID
        let authorizedNow: Bool
        let token: InfisicalAccessToken
        let fingerprint: String
        let cached: Bool
        let servedExpiry: Date
        let grantExpiresAt: Date
        let reasonText: String?
    }

    private struct InfisicalAcquireFailure: Error, Sendable {
        let failure: BrokerFailure
        /// Display label when identity resolved before the failure; else nil.
        let identityLabel: String?
    }

    private func acquireInfisicalAccess(
        identity: String?,
        items: [InfisicalSecretRequestItem]?,
        ttlSeconds requestedTTL: Int?,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?,
        epoch: Int
    ) async -> Result<InfisicalLiveAccess, InfisicalAcquireFailure> {
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        func fail(_ failure: BrokerFailure, label: String? = nil) -> Result<InfisicalLiveAccess, InfisicalAcquireFailure> {
            .failure(InfisicalAcquireFailure(failure: failure, identityLabel: label))
        }
        let record: InfisicalIdentityRecord
        switch InfisicalIdentityStore.resolve(identity, in: infisicalIdentities()) {
        case .found(let found):
            record = found
        case .notConfigured:
            return fail(BrokerFailure(
                .notConfigured,
                "No Infisical identity has been imported. Import one in Gate425 Settings › Sources."
            ))
        case .ambiguous:
            return fail(BrokerFailure(
                .badRequest,
                "Ambiguous Infisical identity; pass identity. Call catalog."
            ))
        case .unknown:
            let selector = identity ?? ""
            return fail(BrokerFailure(
                .badRequest,
                "Unknown identity \(selector); call catalog."
            ))
        }
        await endExpiredGrants()

        let highRisk = highRiskSources.ids.contains(record.id)
        let ttlSeconds: Int
        do {
            ttlSeconds = try loginTTLSeconds(requested: requestedTTL, highRisk: highRisk)
        } catch {
            return fail(error, label: record.displayName)
        }
        let key = GrantKey.make(
            for: client,
            subject: .infisical(identityID: record.id),
            tier: .login,
            host: relayHost,
            highRisk: highRisk
        )
        func checkAccess(_ minter: any InfisicalGrantMinting) -> BrokerFailure? {
            guard let allowed = minter.allowedSecrets else { return nil }
            guard let items else {
                return BrokerFailure(.policyDenied, "This Infisical identity only allows named secret reads.")
            }
            guard items.allSatisfy({ allowed.contains($0.location) }) else {
                return BrokerFailure(.policyDenied, "At least one requested secret is outside this Infisical identity's allowed keys.")
            }
            return nil
        }
        // Check a live grant before resolveGrant can extend its lifetime.
        if let grant = grants[key], grant.expiresAt > clock.now(),
           case .infisical(let minter) = grant.backing,
           let denial = checkAccess(minter) {
            return fail(denial, label: record.displayName)
        }
        let reasonText = AgentReasonText.sanitize(reason)
        let scope = GrantScope(repositories: [], permissions: [:])
        let factor = protection().factor(for: [record.atRestMode])
        let batch = sourceBatchAuthorization(for: .infisical(identityID: record.id), highRisk: highRisk, factor: factor)
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: product,
            clientName: client.displayName,
            processChain: client.detail ?? client.displayName,
            agentPID: peer.pid,
            owner: record.displayName,
            repositories: [],
            permissions: [:],
            ttlHours: ttlSeconds / 3_600,
            ttlSeconds: ttlSeconds,
            unverifiedReason: reasonText,
            broadReasons: [],
            relayHost: pairedRelayName,
            host: relayHost,
            subject: .infisical(identityID: record.id),
            infisicalAlias: record.alias,
            infisicalDisplayHost: record.displayHost,
            highRiskSource: highRisk,
            factor: factor,
            batchMembers: batch.members,
            batchGroupID: batch.groupID,
            batchGroupSourceIDs: batch.sourceIDs,
            batchGroupSnapshots: batch.snapshots,
            infisicalImportedAt: record.importedAt,
            infisicalKeychainAccount: record.keychainAccount
        )
        let grantID: UUID
        let authorizedNow: Bool
        switch await resolveGrant(
            key: key,
            scope: scope,
            request: request,
            explicitLoginTTL: requestedTTL != nil,
            epoch: epoch
        ) {
        case .success(let resolved):
            grantID = resolved.id
            authorizedNow = resolved.authorizedNow
        case .failure(let failure):
            return fail(failure, label: record.displayName)
        }
        guard let grant = grants[key], grant.id == grantID, case .infisical(let minter) = grant.backing else {
            return fail(Self.grantEnded, label: record.displayName)
        }
        if let denial = checkAccess(minter) {
            return fail(denial, label: record.displayName)
        }
        let minted: InfisicalAccessToken
        do {
            minted = try await minter.token()
        } catch {
            return fail(Self.failure(forInfisicalMint: error), label: record.displayName)
        }
        guard var live = grants[key], live.id == grantID, live.expiresAt > clock.now() else {
            return fail(Self.grantEnded, label: record.displayName)
        }
        let fingerprint = TokenFingerprint.of(minted.token)
        let cached = live.fingerprints.contains(fingerprint)
        live.recordServed(
            fingerprint: fingerprint,
            tokenExpiresAt: min(minted.expiresAt, live.expiresAt)
        )
        grants[key] = live
        return .success(InfisicalLiveAccess(
            record: record,
            apiHost: minter.apiHost,
            key: key,
            exactLocation: minter.allowedSecrets != nil,
            grantID: grantID,
            authorizedNow: authorizedNow,
            token: minted,
            fingerprint: fingerprint,
            cached: cached,
            servedExpiry: min(minted.expiresAt, live.expiresAt),
            grantExpiresAt: live.expiresAt,
            reasonText: reasonText
        ))
    }

    // MARK: - kv_env

    /// Static environment secrets of one KV source under a live per-source grant. Touch ID
    /// on this Mac once per source, TTL is the login TTL from Settings, no `ttl_hours`. The grant
    /// holds the loaded credential; every request re-reads the source record first, and a source
    /// that is gone or was replaced since approval ends its grant and asks again. All or nothing:
    /// any requested key the source does not hold returns the missing names and no value. Values
    /// are never audited and never put in the recent-request row.
    func kvEnv(
        _ arguments: ValidatedKVEnvArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<KVEnvReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        var recentTarget = arguments.selector.label
        var outcomeCode: AgentErrorCode? = .internalError
        var recentOwner = recentTarget
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.kvEnv,
                provider: .kv,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: arguments.keys,
                permissions: [:],
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: false
                ),
                tier: .login,
                grantID: recentGrantID
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<KVEnvReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        let access: KVLiveAccess
        switch await acquireKVAccess(
            arguments: arguments,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName,
            epoch: epoch
        ) {
        case .failure(let failure):
            if let label = failure.sourceLabel {
                recentTarget = label
                recentOwner = label
            }
            return fail(failure.failure)
        case .success(let acquired):
            access = acquired
            recentTarget = access.record.name
            recentOwner = access.record.name
            recentReason = access.reasonText
            recentGrantID = access.grantID
            recentAuthorizedNow = access.authorizedNow
        }
        // Names only: the source, its uid and the requested keys. Never a value.
        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: access.reasonText,
            owner: access.record.name,
            repositories: [],
            permissions: [:],
            grantID: access.grantID,
            authorizedNow: access.authorizedNow,
            // A KV grant mints no token. The shape has no nil: the grant's end stands in for the
            // token expiry and the fingerprint is empty.
            tokenExpiresAt: access.grantExpiresAt,
            tokenFingerprint: "",
            cached: false,
            host: relayHost,
            relayName: pairedRelayName,
            provider: .kv,
            kvUID: access.record.uid,
            kvKeys: arguments.keys
        ))
        let missing = arguments.keys.filter { access.credential.fields[$0] == nil }
        var secrets: [String: String] = [:]
        if missing.isEmpty {
            secrets.reserveCapacity(arguments.keys.count)
            for key in arguments.keys {
                secrets[key] = access.credential.fields[key]
            }
        }
        let reply = KVEnvReply(
            sourceName: access.record.name,
            uid: access.record.uid,
            secrets: secrets,
            missing: missing
        )
        publish()
        outcomeCode = nil
        recentTarget = reply.servedSummary
        return .success(reply)
    }

    /// The live KV grant plus the credential it holds, for one request.
    private struct KVLiveAccess: Sendable {
        let record: KVSourceRecord
        let credential: KVCredential
        let grantID: UUID
        let authorizedNow: Bool
        let grantExpiresAt: Date
        let reasonText: String?
    }

    private func sourceBatchAuthorization(
        for trigger: GrantSubject,
        highRisk: Bool,
        factor: VaultAtRestMode?
    ) -> (groupID: UUID?, sourceIDs: Set<UUID>, members: [AuthorizationBatchMember], snapshots: [SourceGroup]) {
        let triggerID: UUID
        switch trigger {
        case .kv(let id), .r2(let id), .infisical(let id), .kubernetes(let id): triggerID = id
        default: return (nil, [], [], [])
        }
        guard sourceGroupSettings.enabled else { return (nil, [], [], []) }
        let matches = sourceGroupSettings.eligibleGroups.filter {
            $0.risk == (highRisk ? .highRisk : .ordinary) && $0.sourceIDs.contains(triggerID)
        }
        guard !matches.isEmpty else { return (nil, [], [], []) }
        let union = matches.reduce(into: Set<UUID>()) { $0.formUnion($1.sourceIDs) }
        guard union.count <= sourceGroupSettings.memberLimit else { return (nil, [], [], []) }
        let group = matches[0]
        let records = kvSources()
        let profiles = r2Profiles()
        let identities = infisicalIdentities()
        let clusters = kubernetesClusters()
        guard union.allSatisfy({ id in
            [records.contains(where: { $0.id == id }), profiles.contains(where: { $0.id == id }),
             identities.contains(where: { $0.id == id }), clusters.contains(where: { $0.id == id })].filter { $0 }.count == 1
        }) else {
            return (nil, [], [], [])
        }
        // One confirmation opens the whole group, or the trigger is asked for alone: a password
        // approval never takes in a Touch ID source.
        let modes = records.filter { union.contains($0.id) }.map(\.atRestMode)
            + profiles.filter { union.contains($0.id) }.map(\.atRestMode)
            + identities.filter { union.contains($0.id) }.map(\.atRestMode)
            + clusters.filter { union.contains($0.id) }.map(\.atRestMode)
        let protection = self.protection()
        guard let factor, modes.allSatisfy({ protection.opens($0, with: factor) }) else {
            return (nil, [], [], [])
        }
        let members = union.subtracting([triggerID]).compactMap { id -> AuthorizationBatchMember? in
            if let record = records.first(where: { $0.id == id }),
               let ttlSeconds = try? loginTTLSeconds(requested: nil, highRisk: highRisk) {
                return AuthorizationBatchMember(
                    subject: .kv(sourceID: record.id), sourceID: record.id, label: record.name,
                    highRisk: highRisk, version: record.updatedAt.ISO8601Format(), updatedAt: record.updatedAt,
                    ttlSeconds: ttlSeconds,
                    attributes: [record.name, record.uid] + record.keyNames.sorted()
                )
            }
            if let profile = profiles.first(where: { $0.id == id }), policy.grant.maxR2TTLSeconds > 0 {
                return AuthorizationBatchMember(
                    subject: .r2(profileID: profile.id), sourceID: profile.id, label: profile.alias,
                    highRisk: highRisk, version: profile.keychainAccount, updatedAt: profile.importedAt,
                    ttlSeconds: awsTTLSeconds(highRisk: highRisk, ceiling: policy.grant.maxR2TTLSeconds),
                    attributes: [profile.uid]
                )
            }
            if let identity = identities.first(where: { $0.id == id }),
               let ttlSeconds = try? loginTTLSeconds(requested: nil, highRisk: highRisk) {
                return AuthorizationBatchMember(
                    subject: .infisical(identityID: identity.id), sourceID: identity.id,
                    label: identity.displayName, highRisk: highRisk,
                    version: identity.keychainAccount, updatedAt: identity.importedAt,
                    ttlSeconds: ttlSeconds, attributes: [identity.displayHost]
                )
            }
            if let cluster = clusters.first(where: { $0.id == id }),
               let ttlSeconds = try? loginTTLSeconds(requested: nil, highRisk: highRisk) {
                return AuthorizationBatchMember(
                    subject: .kubernetes(clusterID: cluster.id), sourceID: cluster.id,
                    label: cluster.alias, highRisk: highRisk,
                    version: cluster.keychainAccount, updatedAt: cluster.importedAt,
                    ttlSeconds: ttlSeconds,
                    attributes: [cluster.serverHost, cluster.namespace, cluster.serviceAccount]
                )
            }
            return nil
        }
        guard members.count == union.count - 1 else { return (nil, [], [], []) }
        return (group.id, union, members, matches)
    }

    private struct KVAcquireFailure: Error, Sendable {
        let failure: BrokerFailure
        /// Source name once the selector resolved; else nil.
        let sourceLabel: String?
    }

    private func acquireKVAccess(
        arguments: ValidatedKVEnvArguments,
        reason: String?,
        peer: AgentPeer,
        host: String?,
        relayName: String?,
        epoch: Int
    ) async -> Result<KVLiveAccess, KVAcquireFailure> {
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        func fail(_ failure: BrokerFailure, label: String? = nil) -> Result<KVLiveAccess, KVAcquireFailure> {
            .failure(KVAcquireFailure(failure: failure, sourceLabel: label))
        }
        await endExpiredGrants()
        await endStaleKVGrants()
        let sources = kvSources()
        let lookup: KVSourceStore.LookupResult
        let selectorText: String
        switch arguments.selector {
        case .source(let name):
            lookup = KVSourceStore.lookup(name: name, in: sources)
            selectorText = "named \"\(name)\""
        case .uid(let uid):
            lookup = KVSourceStore.lookup(uid: uid, in: sources)
            selectorText = "with uid \(uid)"
        }
        let record: KVSourceRecord
        switch lookup {
        case .found(let found):
            record = found
        case .notFound:
            return fail(BrokerFailure(
                .notFound,
                "No KV source \(selectorText). Import one in Gate425 Settings › Sources."
            ))
        case .ambiguous:
            return fail(BrokerFailure(
                .badRequest,
                "More than one KV source \(selectorText); rename one in Gate425 Settings › Sources."
            ))
        }
        let highRisk = highRiskSources.ids.contains(record.id)
        let ttlSeconds: Int
        do {
            ttlSeconds = try loginTTLSeconds(requested: nil, highRisk: highRisk)
        } catch {
            return fail(error, label: record.name)
        }
        let factor = protection().factor(for: [record.atRestMode])
        let batch = sourceBatchAuthorization(for: .kv(sourceID: record.id), highRisk: highRisk, factor: factor)
        let key = GrantKey.make(
            for: client,
            subject: .kv(sourceID: record.id),
            tier: .login,
            host: relayHost,
            highRisk: highRisk
        )
        let reasonText = AgentReasonText.sanitize(reason)
        let scope = GrantScope(repositories: [], permissions: [:])
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: product,
            clientName: client.displayName,
            processChain: client.detail ?? client.displayName,
            agentPID: peer.pid,
            owner: record.name,
            repositories: [],
            permissions: [:],
            ttlHours: ttlSeconds / 3_600,
            ttlSeconds: ttlSeconds,
            unverifiedReason: reasonText,
            broadReasons: [],
            relayHost: pairedRelayName,
            host: relayHost,
            subject: .kv(sourceID: record.id),
            kvUID: record.uid,
            kvRequestedKeys: arguments.keys,
            highRiskSource: highRisk,
            factor: factor,
            batchMembers: batch.members,
            batchGroupID: batch.groupID,
            batchGroupSourceIDs: batch.sourceIDs,
            batchGroupSnapshots: batch.snapshots,
            kvUpdatedAt: record.updatedAt,
            kvKeyNames: record.keyNames
        )
        let grantID: UUID
        let authorizedNow: Bool
        switch await resolveGrant(key: key, scope: scope, request: request, epoch: epoch) {
        case .success(let resolved):
            grantID = resolved.id
            authorizedNow = resolved.authorizedNow
        case .failure(let failure):
            return fail(failure, label: record.name)
        }
        // The reply holds its own copy of the credential, so the grant is done with here.
        guard let live = grants[key], live.id == grantID, live.expiresAt > clock.now(),
              case .kv(let hold) = live.backing,
              let credential = hold.credential()
        else {
            return fail(Self.grantEnded, label: record.name)
        }
        return .success(KVLiveAccess(
            record: record,
            credential: credential,
            grantID: grantID,
            authorizedNow: authorizedNow,
            grantExpiresAt: live.expiresAt,
            reasonText: reasonText
        ))
    }

    /// Ends every KV grant whose source record is gone or carries another `updatedAt` than the
    /// one captured at approval (fields replaced or renamed in Settings). The next request for
    /// that source asks again. A grant on access, not a TTL on the record.
    private func endStaleKVGrants() async {
        let sources = kvSources()
        let stale = grants.compactMap { key, grant -> GrantKey? in
            guard case .kv(let hold) = grant.backing else { return nil }
            guard let current = sources.first(where: { $0.id == hold.sourceID }),
                  current.updatedAt == hold.updatedAt
            else { return key }
            return nil
        }
        guard !stale.isEmpty else { return }
        await end(keys: stale)
    }

    // MARK: - kubernetes_token

    /// One login per imported cluster. TTL is the GitHub login path (Settings clamp, then
    /// the policy ceiling) and never elevation. Touch ID on this Mac is the only unlock.
    ///
    /// - Parameters:
    ///   - host: GrantKey host token for a relayed caller (paired `relayID`). `nil` locally.
    ///   - relayName: Paired display name for the sheet and audit. `nil` locally.
    func kubernetesToken(
        _ arguments: ValidatedKubernetesTokenArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<KubernetesTokenReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        var recentTarget = arguments.cluster ?? ""
        var outcomeCode: AgentErrorCode? = .internalError
        var recentOwner = recentTarget
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        var recentCached = false
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.kubernetesToken,
                provider: .kubernetes,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: [],
                permissions: [:],
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: recentCached
                ),
                tier: .login,
                grantID: recentGrantID
            )
        }
        // #373: which step refused, and the broker's view of the grant at that moment. Read
        // together with the minter's own refusal line (same category) it shows a broker grant
        // end that has moved away from the minter's.
        let kubeLog = Logger(subsystem: "app.gate425", category: "kubernetes")
        var stage = "resolve_cluster"
        var stageKey: GrantKey?
        func fail(_ failure: BrokerFailure) -> Result<KubernetesTokenReply, BrokerFailure> {
            outcomeCode = failure.code
            let grantState: String
            if let stageKey, let grant = grants[stageKey] {
                grantState = "grant=\(grant.id.uuidString) grant_expires_at=\(grant.expiresAt.formatted(.iso8601)) issued_at=\(grant.issuedAt.formatted(.iso8601))"
            } else {
                grantState = "grant=none"
            }
            kubeLog.error(
                "kubernetes_token refused stage=\(stage, privacy: .public) code=\(failure.code.rawValue, privacy: .public) message=\(failure.message, privacy: .public) cluster=\(recentTarget, privacy: .public) relay=\(pairedRelayName ?? "local", privacy: .public) client=\(client.displayName, privacy: .public) pending=\(stageKey.map { self.pending[$0] != nil } ?? false) \(grantState, privacy: .public) now=\(self.clock.now().formatted(.iso8601), privacy: .public)"
            )
            return .failure(failure)
        }
        func succeed(_ reply: KubernetesTokenReply) -> Result<KubernetesTokenReply, BrokerFailure> {
            outcomeCode = nil
            return .success(reply)
        }
        let record: KubernetesClusterRecord
        switch KubernetesClusterStore.resolve(arguments.cluster, in: kubernetesClusters()) {
        case .found(let found):
            record = found
            recentTarget = found.alias
            recentOwner = found.alias
        case .notConfigured:
            return fail(BrokerFailure(
                .notConfigured,
                "No Kubernetes cluster has been imported. Import one in Gate425 Settings › Sources."
            ))
        case .ambiguous:
            return fail(BrokerFailure(
                .badRequest,
                "Ambiguous Kubernetes cluster; pass cluster. Call catalog."
            ))
        case .unknown:
            let selector = arguments.cluster ?? ""
            return fail(BrokerFailure(
                .badRequest,
                "Unknown cluster \(selector); call catalog."
            ))
        }
        await endExpiredGrants()

        let highRisk = highRiskSources.ids.contains(record.id)
        stage = "ttl"
        let ttlSeconds: Int
        do {
            ttlSeconds = try loginTTLSeconds(requested: arguments.ttlSeconds, highRisk: highRisk)
        } catch {
            return fail(error)
        }
        let key = GrantKey.make(
            for: client,
            subject: .kubernetes(clusterID: record.id),
            tier: .login,
            host: relayHost,
            highRisk: highRisk
        )
        stageKey = key
        stage = "resolve_grant"
        let reasonText = AgentReasonText.sanitize(reason)
        recentReason = reasonText
        let scope = GrantScope(repositories: [], permissions: [:])
        let factor = protection().factor(for: [record.atRestMode])
        let batch = sourceBatchAuthorization(for: .kubernetes(clusterID: record.id), highRisk: highRisk, factor: factor)
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: product,
            clientName: client.displayName,
            processChain: client.detail ?? client.displayName,
            agentPID: peer.pid,
            owner: record.alias,
            repositories: [],
            permissions: [:],
            ttlHours: ttlSeconds / 3_600,
            ttlSeconds: ttlSeconds,
            unverifiedReason: reasonText,
            broadReasons: [],
            relayHost: pairedRelayName,
            host: relayHost,
            subject: .kubernetes(clusterID: record.id),
            kubernetesAlias: record.alias,
            kubernetesServerHost: record.serverHost,
            kubernetesNamespace: record.namespace,
            kubernetesServiceAccount: record.serviceAccount,
            highRiskSource: highRisk,
            factor: factor,
            batchMembers: batch.members,
            batchGroupID: batch.groupID,
            batchGroupSourceIDs: batch.sourceIDs,
            batchGroupSnapshots: batch.snapshots,
            kubernetesImportedAt: record.importedAt,
            kubernetesKeychainAccount: record.keychainAccount
        )
        let grantID: UUID
        let authorizedNow: Bool
        switch await resolveGrant(
            key: key,
            scope: scope,
            request: request,
            explicitLoginTTL: arguments.ttlSeconds != nil,
            epoch: epoch
        ) {
        case .success(let resolved):
            grantID = resolved.id
            authorizedNow = resolved.authorizedNow
            recentGrantID = grantID
            recentAuthorizedNow = authorizedNow
        case .failure(let failure):
            return fail(failure)
        }
        stage = "grant_lookup"
        guard let grant = grants[key], grant.id == grantID,
              case .kubernetes(let minter, let server, let caData, _, _) = grant.backing
        else {
            return fail(Self.grantEnded)
        }
        stage = "mint"
        let minted: KubernetesAccessToken
        do {
            minted = try await minter.token(
                expirationSeconds: arguments.expirationSeconds,
                grantEndsAt: grant.expiresAt
            )
        } catch {
            kubeLog.error(
                "kubernetes_token mint error grant=\(grantID.uuidString, privacy: .public) error=\(String(describing: error), privacy: .public)"
            )
            return fail(Self.failure(forKubernetesMint: error))
        }
        stage = "after_mint"
        let now = clock.now()
        guard var live = grants[key], live.id == grantID, live.expiresAt > now else {
            return fail(Self.grantEnded)
        }
        guard !minted.isExpired(at: now) else {
            return fail(Self.failure(forKubernetesMint: KubernetesProviderError.expiredToken))
        }
        let fingerprint = TokenFingerprint.of(minted.token)
        let cached = live.fingerprints.contains(fingerprint)
        recentCached = cached
        live.recordServed(
            fingerprint: fingerprint,
            tokenExpiresAt: min(minted.expiresAt, live.expiresAt)
        )
        grants[key] = live
        let servedExpiry = min(minted.expiresAt, live.expiresAt)
        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: reasonText,
            owner: record.alias,
            repositories: [],
            permissions: [:],
            grantID: grantID,
            authorizedNow: authorizedNow,
            tokenExpiresAt: minted.expiresAt,
            tokenFingerprint: fingerprint,
            cached: cached,
            host: relayHost,
            relayName: pairedRelayName,
            provider: .kubernetes
        ))
        publish()
        kubeLog.notice(
            "kubernetes_token served cluster=\(record.alias, privacy: .public) relay=\(pairedRelayName ?? "local", privacy: .public) grant=\(grantID.uuidString, privacy: .public) authorized_now=\(authorizedNow) cached=\(cached) token_expires_at=\(minted.expiresAt.formatted(.iso8601), privacy: .public) grant_expires_at=\(live.expiresAt.formatted(.iso8601), privacy: .public)"
        )
        return succeed(KubernetesTokenReply(
            token: minted.token,
            server: server,
            caData: caData,
            context: record.alias,
            expiresAt: servedExpiry,
            grantExpiresAt: live.expiresAt,
            clusterID: record.id,
            alias: record.alias
        ))
    }

    /// Temporary R2 credential for AWS SDK `credential_process`. Login once per profile;
    /// minutes snapshot at approval; cached credential reused until grant end.
    func awsCredential(
        _ arguments: ValidatedAwsCredentialArguments,
        reason: String?,
        peer: AgentPeer,
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<AwsCredentialReply, BrokerFailure> {
        let epoch = modeEpoch
        let client = peer.client
        let product = ClientProduct.displayKey(for: client)
        let relayHost = Self.normalizedHost(host)
        let pairedRelayName = Self.normalizedHost(relayName)
        var recentTarget = arguments.label
        var outcomeCode: AgentErrorCode? = .internalError
        var recentOwner = recentTarget
        var recentReason = AgentReasonText.sanitize(reason)
        var recentGrantID: UUID?
        var recentAuthorizedNow = false
        var recentCached = false
        defer {
            noteRecentRequest(
                host: relayHost,
                clientProduct: product,
                clientName: client.displayName,
                agentPID: peer.pid,
                processChain: client.detail ?? client.displayName,
                op: AgentOp.awsCredential,
                provider: .r2,
                target: recentTarget,
                outcome: RelayCallOutcome.from(errorCode: outcomeCode),
                owner: recentOwner,
                repositories: [],
                permissions: [:],
                reason: recentReason,
                clientExecutablePath: client.detail,
                relayName: pairedRelayName,
                errorCode: outcomeCode?.rawValue,
                servedHow: .from(
                    errorCode: outcomeCode,
                    authorizedNow: recentAuthorizedNow,
                    cached: recentCached
                ),
                tier: .login,
                grantID: recentGrantID
            )
        }
        func fail(_ failure: BrokerFailure) -> Result<AwsCredentialReply, BrokerFailure> {
            outcomeCode = failure.code
            return .failure(failure)
        }
        func succeed(_ reply: AwsCredentialReply) -> Result<AwsCredentialReply, BrokerFailure> {
            outcomeCode = nil
            return .success(reply)
        }
        let record: R2ProfileRecord
        switch R2ProfileStore.resolve(arguments, in: r2Profiles()) {
        case .found(let found):
            record = found
            recentTarget = found.alias
            recentOwner = found.alias
        case .notConfigured:
            return fail(BrokerFailure(
                .notConfigured,
                "No AWS profile has been imported. Import one in Gate425 Settings › Sources."
            ))
        case .ambiguous:
            return fail(BrokerFailure(
                .badRequest,
                arguments.uid.map { "More than one AWS profile has uid \($0); rename one in Gate425 Settings › Sources." }
                    ?? "Ambiguous AWS profile; pass profile or uid. Call catalog."
            ))
        case .unknown:
            if let uid = arguments.uid {
                return fail(BrokerFailure(
                    .notFound,
                    "No AWS profile with uid \(uid). Import one in Gate425 Settings › Sources."
                ))
            }
            return fail(BrokerFailure(
                .badRequest,
                "Unknown profile \(arguments.profile ?? ""); call catalog."
            ))
        }
        let ceiling = policy.grant.maxR2TTLSeconds
        guard ceiling > 0 else {
            return fail(BrokerFailure(.ttlUnavailable))
        }
        await endExpiredGrants()

        let highRisk = highRiskSources.ids.contains(record.id)
        let seconds = awsTTLSeconds(highRisk: highRisk, ceiling: ceiling)
        let key = GrantKey.make(
            for: client,
            subject: .r2(profileID: record.id),
            tier: .login,
            host: relayHost,
            highRisk: highRisk
        )
        let reasonText = AgentReasonText.sanitize(reason)
        recentReason = reasonText
        let scope = GrantScope(repositories: [], permissions: [:])
        let factor = protection().factor(for: [record.atRestMode])
        let batch = sourceBatchAuthorization(for: .r2(profileID: record.id), highRisk: highRisk, factor: factor)
        let request = AuthorizationRequest(
            id: UUID(),
            clientProduct: product,
            clientName: client.displayName,
            processChain: client.detail ?? client.displayName,
            agentPID: peer.pid,
            owner: record.alias,
            repositories: [],
            permissions: [:],
            ttlHours: 0,
            ttlSeconds: seconds,
            unverifiedReason: reasonText,
            broadReasons: [],
            relayHost: pairedRelayName,
            host: relayHost,
            subject: .r2(profileID: record.id),
            r2Alias: record.alias,
            highRiskSource: highRisk,
            factor: factor,
            batchMembers: batch.members,
            batchGroupID: batch.groupID,
            batchGroupSourceIDs: batch.sourceIDs,
            batchGroupSnapshots: batch.snapshots,
            r2ImportedAt: record.importedAt,
            r2KeychainAccount: record.keychainAccount
        )
        let grantID: UUID
        let authorizedNow: Bool
        switch await resolveGrant(key: key, scope: scope, request: request, epoch: epoch) {
        case .success(let resolved):
            grantID = resolved.id
            authorizedNow = resolved.authorizedNow
            recentGrantID = grantID
            recentAuthorizedNow = authorizedNow
        case .failure(let failure):
            return fail(failure)
        }
        guard let grant = grants[key], grant.id == grantID, case .r2(let minter) = grant.backing else {
            return fail(Self.grantEnded)
        }
        let minted: R2TemporaryCredential
        do {
            minted = try await minter.temporaryCredential(grantEndsAt: grant.expiresAt)
        } catch {
            return fail(Self.failure(forR2Mint: error))
        }
        guard var live = grants[key], live.id == grantID, live.expiresAt > clock.now() else {
            return fail(Self.grantEnded)
        }
        let fingerprint = TokenFingerprint.of(minted.accessKeyId)
        let cached = live.fingerprints.contains(fingerprint)
        recentCached = cached
        live.recordServed(fingerprint: fingerprint, tokenExpiresAt: live.expiresAt)
        grants[key] = live
        audit.record(AuditRecord(
            time: clock.now(),
            clientProduct: product,
            clientName: client.displayName,
            agentPID: peer.pid,
            processChain: client.detail ?? client.displayName,
            reason: reasonText,
            owner: record.alias,
            repositories: [],
            permissions: [:],
            grantID: grantID,
            authorizedNow: authorizedNow,
            tokenExpiresAt: live.expiresAt,
            tokenFingerprint: fingerprint,
            cached: cached,
            host: relayHost,
            relayName: pairedRelayName,
            provider: .r2,
            awsUID: record.uid
        ))
        publish()
        return succeed(AwsCredentialReply(
            credential: minted,
            grantExpiresAt: live.expiresAt,
            profileID: record.id,
            alias: record.alias,
            uid: record.uid
        ))
    }

    /// The high-risk setting within its minimum and `ceiling`.
    private func highRiskTTLSeconds(ceiling: Int) -> Int {
        HighRiskGrantDuration.storedSeconds(highRiskSeconds(), policyCeilingSeconds: ceiling)
    }

    /// AWS: the AWS window setting; for a high-risk profile the shorter of it and the high-risk
    /// duration. `ceiling` is the policy's AWS ceiling and must be positive.
    private func awsTTLSeconds(highRisk: Bool, ceiling: Int) -> Int {
        let window = min(max(r2Seconds(), 1), ceiling)
        return highRisk ? min(window, highRiskTTLSeconds(ceiling: ceiling)) : window
    }

    /// Login TTL: Settings clamp, then the policy ceiling; for a high-risk source the shorter of
    /// that and the high-risk duration. A zero ceiling or default refuses.
    /// Not `PolicyEvaluator.evaluate`: that path elevates owner-wide repositories.
    private func loginTTLSeconds(requested: Int?, highRisk: Bool) throws(BrokerFailure) -> Int {
        let ceiling = policy.grant.maxTTLSeconds
        let defaultTTL = policy.grant.defaultTTLSeconds
        guard ceiling > 0, defaultTTL > 0 else {
            throw BrokerFailure(.ttlUnavailable)
        }
        let ordinary = min(ttlRange().clampSeconds(requested: requested), ceiling)
        let seconds = highRisk ? min(ordinary, highRiskTTLSeconds(ceiling: ceiling)) : ordinary
        guard seconds > 0 else {
            throw BrokerFailure(.ttlUnavailable)
        }
        return seconds
    }

    /// An explicit selector must match exactly one App by App ID or alias.
    private func resolvePreferredApp(_ selector: String?) throws(BrokerFailure) -> GitHubAppRecord? {
        guard let selector else { return nil }
        let matches = listApps().filter { $0.matches(selector: selector) }
        guard let app = matches.first else {
            throw BrokerFailure(.badRequest, "Unknown app \(selector); call catalog for configured Apps.")
        }
        guard matches.count == 1 else {
            throw BrokerFailure(
                .badRequest,
                "Ambiguous app \(selector). Call catalog for a unique App ID or alias, or rename the conflicting alias in Gate425 Settings."
            )
        }
        return app
    }

    /// Fills `appID` / `appAlias` on a grant once the minter has resolved which App serves
    /// `owner` (named on the request, or first installed in list order).
    private func recordServingApp(
        on grant: inout Grant,
        owner: String,
        preferred: GitHubAppRecord?,
        minter: any GitHubTokenMinting
    ) async {
        if let preferred {
            grant.appID = preferred.appID
            grant.appAlias = preferred.alias
            return
        }
        guard let recordID = await minter.servingApp(for: owner) else { return }
        guard let record = listApps().first(where: { $0.id == recordID }) else {
            grant.appID = recordID.uuidString.lowercased()
            return
        }
        grant.appID = record.appID
        grant.appAlias = record.alias
    }

    // MARK: - catalog, status, snapshot, revocation

    /// Live catalog for the calling client: kind, TTL bounds, normal tier, elevation cues, Apps.
    /// No approval, no token, no key material. Settings and Apps are read at call time.
    /// `host` is accepted for API symmetry with relayed calls; catalog does not key on it.
    func catalog(for client: AgentClientIdentity, host: String? = nil) -> CatalogReply {
        _ = host
        return CatalogReply.make(
            client: client,
            ttlRange: ttlRange(),
            policy: policy,
            apps: listApps(),
            identities: infisicalIdentities(),
            clusters: kubernetesClusters(),
            r2Profiles: r2Profiles(),
            kvSources: kvSources()
        )
    }

    /// The calling client's live grants. No tokens. Both GitHub tiers match their issue-time
    /// subject, including the App ID of a named request and the absent ID of an automatic one.
    func status(for client: AgentClientIdentity, host: String? = nil) async -> [GrantSummary] {
        await endExpiredGrants()
        let relayHost = Self.normalizedHost(host)
        return grants
            .filter { key, grant in
                let login = GrantKey.make(
                    for: client, subject: grant.subject, tier: .login, host: relayHost, highRisk: key.highRisk
                )
                let elevation = GrantKey.make(
                    for: client, subject: grant.subject, tier: .elevation, host: relayHost, highRisk: key.highRisk
                )
                return key == login || key == elevation
            }
            .map(\.value.summary)
            .sorted { $0.owner < $1.owner }
    }

    /// Non-empty host → every live grant (each subject login covers that Mac, 2026-12-07).
    /// Used by the mini's `host_status` so the relay main window can list logins without
    /// inventing a caller identity. No tokens. Empty host → empty list.
    func status(forHost host: String) async -> [GrantSummary] {
        await endExpiredGrants()
        guard Self.normalizedHost(host) != nil else { return [] }
        return grants
            .map(\.value.summary)
            .sorted { $0.owner < $1.owner }
    }

    func snapshot() -> BrokerSnapshot {
        let now = clock.now()
        return BrokerSnapshot(
            revision: revision,
            grants: grants.values.map(\.summary).sorted { $0.expiresAt < $1.expiresAt },
            pendingAuthorizations: pending.map { key, waiting in
                var summary = PendingAuthorizationSummary(
                    request: waiting.request,
                    startedAt: waiting.startedAt,
                    deadline: waiting.deadline,
                    waiters: waiting.waiters
                )
                if case .github = waiting.request.subject {
                    if let grant = grants[key], grant.expiresAt > now {
                        summary.githubCoverage = grant.approved.union(waiting.scope)
                        summary.existingGitHubGrantExpiry = grant.expiresAt
                    } else {
                        summary.githubCoverage = waiting.scope
                    }
                }
                return summary
            }.sorted { $0.startedAt < $1.startedAt },
            recentRequests: recentRequests
        )
    }

    /// Called with the current snapshot now and after every change, from the broker's executor.
    func setObserver(_ observer: Observer?) {
        self.observer = observer
        observer?(snapshot())
    }

    /// Ends one grant. Ending the last one drops the key; the grant's cached tokens are forgotten.
    func endGrant(id: UUID) async {
        guard let key = grants.first(where: { $0.value.id == id })?.key else { return }
        await end(keys: [key])
    }

    /// Ends every grant and drops the key (also when no grant was live). Menu and toolbar
    /// "End all" use this. GitHub import, App removal and `keyNotLoaded` use `endGitHubGrants`.
    func endAll() async {
        await end(keys: Array(grants.keys))
    }

    /// Denies every waiting authorization and ends every grant: used when leaving mixed mode, so
    /// nothing asked for or approved there is served under the next mode.
    func endAllAndDenyPending() async {
        modeEpoch += 1
        let waiting = Array(pending.values)
        for entry in waiting {
            denyAuthorization(id: entry.request.id)
        }
        // Now, so no grant keeps serving under the next mode.
        await endAll()
        // A denial is a no-op on an approval already passed and still loading its secret: let it
        // finish, then end the grant it added.
        for entry in waiting {
            _ = await entry.task.value
        }
        await endAll()
    }

    /// True when a GitHub grant is in the map. An Infisical grant does not keep the GitHub key
    /// loaded, so Settings › Check uses this and not `snapshot().grants.isEmpty`.
    func hasLiveGitHubGrant() -> Bool {
        grants.values.contains { grant in
            if case .github = grant.subject { return true }
            return false
        }
    }

    func highRiskSourceIDs() -> Set<UUID> {
        highRiskSources.ids
    }

    func setSourceHighRisk(_ id: UUID, highRisk: Bool) async -> Set<UUID> {
        let previous = highRiskSources.ids
        var updated = previous
        if highRisk {
            updated.insert(id)
        } else {
            updated.remove(id)
        }
        guard updated != previous else { return previous }
        highRiskSources.save(updated)

        let gitHubAppID = listApps().first { $0.id == id }?.appID
        func matches(_ subject: GrantSubject) -> Bool {
            switch subject {
            case .github(_, let appID): return gitHubAppID != nil && (appID == nil || appID == gitHubAppID)
            case .infisical(let sourceID), .kubernetes(let sourceID), .r2(let sourceID), .kv(let sourceID):
                return sourceID == id
            }
        }
        let pendingIDs = pending.values.filter { matches($0.request.subject) }.map(\.request.id)
        for pendingID in pendingIDs {
            denyAuthorization(id: pendingID)
        }
        await end(keys: grants.compactMap { matches($0.value.subject) ? $0.key : nil })
        return highRiskSources.ids
    }

    private func isHighRiskGitHubApp(_ app: GitHubAppRecord?) -> Bool {
        let ids = highRiskSources.ids
        if let app { return ids.contains(app.id) }
        return listApps().contains { ids.contains($0.id) }
    }

    private func isHighRisk(_ subject: GrantSubject) -> Bool {
        switch subject {
        case .github(_, let appID):
            if let appID {
                guard let app = listApps().first(where: { $0.appID == appID }) else { return false }
                return highRiskSources.ids.contains(app.id)
            }
            return isHighRiskGitHubApp(nil)
        case .infisical(let id), .kubernetes(let id), .r2(let id), .kv(let id):
            return highRiskSources.ids.contains(id)
        }
    }

    /// Ends GitHub grants and drops the GitHub key when none remain. Infisical grants stay.
    func endGitHubGrants() async {
        let keys = grants.compactMap { key, grant -> GrantKey? in
            guard case .github = grant.subject else { return nil }
            return key
        }
        await end(keys: keys)
    }

    /// Ends every Infisical grant for `id` and denies a pending sheet for it. Part C's
    /// Remove deletes the record and the keychain item first, then calls this. An issue already
    /// on the key queue re-reads the identity list immediately before load and refuses when the
    /// record is gone, so it does not insert a grant after that delete.
    func endGrants(forInfisicalIdentity id: UUID) async {
        for entry in pending.values where entry.request.infisicalIdentityID == id {
            denyAuthorization(id: entry.request.id)
        }
        let keys = grants.compactMap { key, grant -> GrantKey? in
            guard case .infisical(let identityID) = grant.subject, identityID == id else { return nil }
            return key
        }
        guard !keys.isEmpty else { return }
        await end(keys: keys)
    }

    /// Ends every Kubernetes grant for `id` and denies a pending sheet for it. Settings
    /// Remove deletes the record and the keychain item first, then calls this. An issue already
    /// on the key queue re-reads the cluster list immediately before load and refuses when the
    /// record is gone, so it does not insert a grant after that delete.
    func endGrants(forKubernetesCluster id: UUID) async {
        for entry in pending.values where entry.request.kubernetesClusterID == id {
            denyAuthorization(id: entry.request.id)
        }
        let keys = grants.compactMap { key, grant -> GrantKey? in
            guard case .kubernetes(let clusterID) = grant.subject, clusterID == id else { return nil }
            return key
        }
        guard !keys.isEmpty else { return }
        await end(keys: keys)
    }

    /// Ends every R2 grant for `id` and denies a pending sheet for it. Settings Remove /
    /// Replace deletes the record and the keychain item first, then calls this.
    func endGrants(forR2Profile id: UUID) async {
        for entry in pending.values where entry.request.r2ProfileID == id {
            denyAuthorization(id: entry.request.id)
        }
        let keys = grants.compactMap { key, grant -> GrantKey? in
            guard case .r2(let profileID) = grant.subject, profileID == id else { return nil }
            return key
        }
        guard !keys.isEmpty else { return }
        await end(keys: keys)
    }

    /// Ends every KV grant for `id` and denies a pending sheet for it. Settings Remove /
    /// Replace may call this; every `kv_env` request also ends a grant whose record is gone or
    /// changed (`endStaleKVGrants`), so a missed call cannot keep serving old fields.
    func endGrants(forKVSource id: UUID) async {
        for entry in pending.values where entry.request.kvSourceID == id {
            denyAuthorization(id: entry.request.id)
        }
        let keys = grants.compactMap { key, grant -> GrantKey? in
            guard case .kv(let sourceID) = grant.subject, sourceID == id else { return nil }
            return key
        }
        guard !keys.isEmpty else { return }
        await end(keys: keys)
    }

    /// Kept for GateRelayCoordinator unpair; ends nothing because `belongsToHost` is always
    /// false (shared login must outlive unpair, 2026-12-07). No-op when `host` is empty.
    func endGrants(forHost host: String) async {
        guard let normalized = Self.normalizedHost(host) else { return }
        let keys = grants.keys.filter { $0.belongsToHost(normalized) }
        guard !keys.isEmpty else { return }
        await end(keys: keys)
    }

    /// Non-empty host string, or `nil` (local caller).
    private static func normalizedHost(_ host: String?) -> String? {
        guard let host, !host.isEmpty else { return nil }
        return host
    }

    /// Bare repo list, or `*` when the request is owner-wide (recent-requests row).
    private static func recentRequestTarget(github arguments: ValidatedGitHubTokenArguments) -> String {
        if let repos = arguments.repos, !repos.isEmpty {
            return repos.joined(separator: ", ")
        }
        if let repo = arguments.repo, !repo.isEmpty {
            return repo
        }
        return "*"
    }

    /// Appends one finished token op and republishes so ``GrantsModel`` sees it.
    /// Non-served outcomes also land in the History store when a refusal sink is wired.
    private func noteRecentRequest(
        host: String?,
        clientProduct: String,
        clientName: String,
        agentPID: Int32?,
        processChain: String,
        op: String,
        provider: AuditProvider,
        target: String,
        outcome: RelayCallOutcome,
        owner: String,
        repositories: [String],
        permissions: [String: String],
        reason: String?,
        clientExecutablePath: String?,
        relayName: String?,
        errorCode: String?,
        servedHow: RecentRequestServedHow,
        tier: GrantTier?,
        grantID: UUID?,
        infisicalLocations: [InfisicalSecretLocation] = []
    ) {
        let entry = RecentGateRequest(
            id: UUID(),
            time: clock.now(),
            host: host,
            clientProduct: clientProduct,
            op: op,
            target: target,
            outcome: outcome,
            owner: owner,
            repositories: repositories,
            permissions: permissions,
            reason: reason,
            clientExecutablePath: clientExecutablePath,
            relayName: relayName,
            errorCode: errorCode,
            servedHow: servedHow,
            tier: tier,
            grantID: grantID,
            infisicalLocations: infisicalLocations
        )
        recentRequests.insert(entry, at: 0)
        if recentRequests.count > Self.recentRequestsCap {
            recentRequests = Array(recentRequests.prefix(Self.recentRequestsCap))
        }
        let historyOutcome = HistoryOutcome.from(servedHow: servedHow)
        if historyOutcome != .served, let historyRefusals {
            historyRefusals.recordRefusal(
                HistoryRefusalRecord(
                    time: entry.time,
                    clientProduct: clientProduct,
                    clientName: clientName,
                    agentPID: agentPID,
                    processChain: processChain,
                    reason: reason,
                    owner: owner,
                    repositories: repositories,
                    permissions: permissions,
                    grantID: grantID,
                    host: host,
                    relayName: relayName,
                    provider: provider,
                    outcome: historyOutcome.rawValue,
                    errorCode: errorCode,
                    infisicalLocations: infisicalLocations
                )
            )
        }
        publish()
    }

    /// Ends every grant whose lifetime has passed on the broker's clock.
    func endExpiredGrants() async {
        let now = clock.now()
        let expired = grants.filter { $0.value.expiresAt <= now }.map(\.key)
        guard !expired.isEmpty else { return }
        await end(keys: expired)
    }

    /// Owner Deny for one pending authorization. Same path as the deadline timer: resolves the
    /// first-outcome gate with `.denied` and cancels the authorizer. Unknown or already-finished
    /// ids are a no-op; a race with `.verified` keeps whichever resolved first (grant stays).
    func denyAuthorization(id: UUID) {
        guard let entry = pending.values.first(where: { $0.request.id == id }) else { return }
        if entry.gate.resolve(.denied) {
            entry.authorization.cancel()
        }
    }

    // MARK: - Authorization

    /// Live covering grant, else one authorization for `key`. A concurrent request joins the
    /// in-flight authorization only when that scope covers it. A wider request waits for the
    /// in-flight one to finish (it does not spin, and it does not open a second sheet) and then
    /// this check runs again. Deny, timeout and owner Deny fail the request that joined; they
    /// do not change a grant that was already live.
    ///
    /// `explicitLoginTTL` is set when the caller passed `ttl_hours` on a login. When now
    /// plus that lifetime is later than the live grant, `expiresAt` moves there and the
    /// extension is logged. No new approval. A shorter ask does not shrink the
    /// grant. Omitting `ttl_hours` never renews. Elevation ignores the request's
    /// `ttl_hours`, so this flag stays false there. A high-risk grant is never
    /// extended this way, whatever the flag says.
    private func resolveGrant(
        key: GrantKey,
        scope: GrantScope,
        request: AuthorizationRequest,
        explicitLoginTTL: Bool = false,
        epoch: Int
    ) async -> Result<(id: UUID, authorizedNow: Bool), BrokerFailure> {
        var authorizedNow = false
        let budget = RelayApprovalBudget.current
        while true {
            guard epoch == modeEpoch else { return .failure(Self.leftMixedMode) }
            guard isHighRisk(request.subject) == key.highRisk else {
                return .failure(Self.grantEnded)
            }
            if let budget, budget.remaining <= 0 {
                return .failure(RelayApprovalBudget.expired)
            }
            // A password approval never covers a request that asks for Touch ID.
            if var grant = grants[key], grant.expiresAt > clock.now(), grant.approved.covers(scope),
               !(grant.approvedVia == .password && request.factor == .biometric) {
                if explicitLoginTTLExtends(grant, request: request, explicit: explicitLoginTTL && !key.highRisk) {
                    extendLiveLogin(&grant, key: key, request: request)
                }
                return .success((id: grant.id, authorizedNow: authorizedNow))
            }
            if var waiting = pending[key] {
                // A later arrival can win the actor after a queue turn. Never extend this
                // caller's budget or cancel the approval another caller already owns.
                if let budget, waiting.deadline.timeIntervalSince(clock.now()) > budget.remaining {
                    return .failure(BrokerFailure(
                        .timeout, "The pending approval can outlast this relay call. Try again after it finishes."
                    ))
                }
                if waiting.scope.covers(scope) {
                    waiting.waiters += 1
                    pending[key] = waiting
                    publish()
                    switch await waiting.task.value {
                    case .success:
                        authorizedNow = true
                        continue
                    case .failure(let failure):
                        return .failure(failure)
                    }
                }
                _ = await waiting.task.value
                continue
            }
            if let (ownerKey, _) = pending.first(where: { candidateKey, waiting in
                candidateKey.highRisk == key.highRisk
                    && waiting.scope.covers(scope)
                    && !waiting.request.batchGroupSourceIDs.isEmpty
                    && (waiting.request.subject == request.subject
                        || waiting.request.batchMembers.contains(where: { $0.subject == request.subject }))
            }), var waiting = pending[ownerKey] {
                if let budget, waiting.deadline.timeIntervalSince(clock.now()) > budget.remaining {
                    return .failure(BrokerFailure(.timeout, "The pending approval can outlast this relay call. Try again after it finishes."))
                }
                waiting.waiters += 1
                pending[ownerKey] = waiting
                publish()
                switch await waiting.task.value {
                case .success:
                    authorizedNow = true
                    continue
                case .failure(let failure):
                    return .failure(failure)
                }
            }
            switch await awaitAuthorization(key: key, request: request, scope: scope) {
            case .success:
                authorizedNow = true
                continue
            case .failure(let failure):
                return .failure(failure)
            }
        }
    }

    /// Starts the one authorization for `key`. The caller has observed `pending[key] == nil`
    /// with no `await` since, so this does not open a second sheet.
    private func awaitAuthorization(key: GrantKey, request: AuthorizationRequest, scope: GrantScope) async -> Result<UUID, BrokerFailure> {
        let now = clock.now()
        let timeout = min(approvalTimeout, RelayApprovalBudget.current?.remaining ?? approvalTimeout)
        if RelayApprovalBudget.current != nil, timeout <= 0 { return .failure(RelayApprovalBudget.expired) }
        let authorizer = self.authorizer
        let gate = FirstOutcome()
        // Detached so a Deny (or the deadline timer) can cancel it through `Pending.authorization`
        // without waiting on the broker actor.
        let authorization = Task.detached { await authorizer.authorize(request) }
        // Starts on this actor only after `pending[key]` is set (the actor is not released before
        // the `await` below). Gate and authorization are reachable for Deny from that moment.
        let task = Task {
            await self.authorizeAndIssue(key: key, request: request, scope: scope, gate: gate, authorization: authorization)
        }
        pending[key] = Pending(
            request: request,
            scope: scope,
            startedAt: now,
            deadline: now.addingTimeInterval(timeout),
            waiters: 1,
            task: task,
            gate: gate,
            authorization: authorization
        )
        publish()
        return await task.value
    }

    /// True when an explicit login `ttl_hours` ends later than the live grant.
    private func explicitLoginTTLExtends(
        _ grant: Grant,
        request: AuthorizationRequest,
        explicit: Bool
    ) -> Bool {
        // No factor: the password switch is off, and a live grant only runs to its end (D13).
        guard explicit, request.factor != nil else { return false }
        let requestedExpiry = clock.now().addingTimeInterval(TimeInterval(request.ttlSeconds))
        return requestedExpiry > grant.expiresAt
    }

    /// Moves a live login's end to now plus the request's `ttl_hours`. The earlier approval
    /// stands: no sheet, `issuedAt` unchanged. The audit category records the move.
    private func extendLiveLogin(_ grant: inout Grant, key: GrantKey, request: AuthorizationRequest) {
        let now = clock.now()
        let requestedExpiry = now.addingTimeInterval(TimeInterval(request.ttlSeconds))
        let previous = grant.expiresAt
        guard requestedExpiry > previous else { return }
        grant.expiresAt = requestedExpiry
        grant.ttlSeconds = request.ttlSeconds
        expiryTasks.removeValue(forKey: grant.id)?.cancel()
        grants[key] = grant
        scheduleExpiry(of: grant)
        publish()
        GrantExtensionLog.record(
            grantID: grant.id,
            previousExpiresAt: previous,
            expiresAt: requestedExpiry,
            ttlSeconds: request.ttlSeconds,
            clientProduct: request.clientProduct,
            owner: request.owner
        )
    }

    private func authorizeAndIssue(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        gate: FirstOutcome,
        authorization: Task<AuthorizationOutcome, Never>
    ) async -> Result<UUID, BrokerFailure> {
        switch await authorizeBeforeDeadline(gate: gate, authorization: authorization) {
        case .verified(let authorization):
            return await onKeyQueue { await self.issueGrant(key: key, request: request, scope: scope, authorization: authorization) }
        case .denied:
            return finishPending(key, .failure(BrokerFailure(.denied, "The owner did not authorize the grant.")))
        case .unavailable:
            if request.factor == nil {
                return finishPending(key, .failure(BrokerFailure(.noAuthorizer, passwordApprovalOffMessage)))
            }
            if request.opensOwnCredential, request.factor == .biometric {
                let message: String
                switch request.subject {
                case .kubernetes:
                    message = "This Mac has no Touch ID, so a Kubernetes cluster cannot be opened."
                case .r2:
                    message = "This Mac has no Touch ID, so an AWS profile cannot be opened."
                case .kv:
                    message = "This Mac has no Touch ID, so a KV source cannot be opened."
                case .infisical, .github:
                    message = "This Mac has no Touch ID, so an Infisical identity cannot be opened."
                }
                return finishPending(key, .failure(BrokerFailure(.noBiometry, message)))
            }
            return finishPending(key, .failure(BrokerFailure(.noAuthorizer, noAuthorizerMessage)))
        case .timeout:
            return finishPending(key, .failure(BrokerFailure(.timeout, "Nobody authorized the grant in time.")))
        }
    }

    /// The authorizer raced against the approval wait (and owner Deny). On the deadline or Deny the
    /// authorizer is cancelled and not waited for; a verification that arrives after the first
    /// resolution is discarded.
    private func authorizeBeforeDeadline(
        gate: FirstOutcome,
        authorization: Task<AuthorizationOutcome, Never>
    ) async -> AuthorizationOutcome {
        let timeout = max(0, min(approvalTimeout, RelayApprovalBudget.current?.remaining ?? approvalTimeout))
        return await withCheckedContinuation { continuation in
            gate.begin(continuation)
            let timer = Task.detached {
                do { try await Task.sleep(for: .seconds(timeout)) } catch { return }
                if gate.resolve(.timeout) { authorization.cancel() }
            }
            Task.detached {
                let outcome = await authorization.value
                timer.cancel()
                if !gate.resolve(outcome) { outcome.discardUnlock() }
            }
        }
    }

    /// On the key queue: load what the grant needs, then insert or extend it. GitHub loads the
    /// App key. Infisical / Kubernetes (`opensOwnCredential`) load that subject's credential
    /// and never the GitHub key. A live grant grows to `scope` (union). A denial
    /// never reaches here.
    private func issueGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        // A verified result can itself wait for another key operation.
        if let budget = RelayApprovalBudget.current, budget.remaining <= 0 {
            authorization.invalidate()
            return finishPending(key, .failure(RelayApprovalBudget.expired))
        }
        if request.opensOwnCredential {
            switch request.subject {
            case .infisical:
                if !request.batchMembers.isEmpty {
                    return await issueSourceGroupGrant(key: key, request: request, scope: scope, authorization: authorization)
                }
                return await issueInfisicalGrant(key: key, request: request, scope: scope, authorization: authorization)
            case .kubernetes:
                if !request.batchMembers.isEmpty {
                    return await issueSourceGroupGrant(key: key, request: request, scope: scope, authorization: authorization)
                }
                return await issueKubernetesGrant(key: key, request: request, scope: scope, authorization: authorization)
            case .r2:
                if !request.batchMembers.isEmpty {
                    return await issueSourceGroupGrant(key: key, request: request, scope: scope, authorization: authorization)
                }
                return await issueR2Grant(key: key, request: request, scope: scope, authorization: authorization)
            case .kv:
                if !request.batchMembers.isEmpty {
                    return await issueSourceGroupGrant(key: key, request: request, scope: scope, authorization: authorization)
                }
                return await issueKVGrant(key: key, request: request, scope: scope, authorization: authorization)
            case .github:
                return finishPending(key, .failure(BrokerFailure(
                    .internalError,
                    "Local-biometry grant subject is missing."
                )))
            }
        }
        let factor = authorization.factor
        let approvedVia = GrantApprovedVia(factor)
        do {
            // A password unlock always reads the keychain: a key another approval left in memory
            // is not one the password was shown to open.
            if factor == .biometric, await keySource.isKeyLoaded {
                authorization.invalidate()
            } else {
                try await keySource.load(authorization: authorization)
            }
        } catch {
            authorization.invalidate()
            return finishPending(key, .failure(Self.failure(forVaultError: error)))
        }
        return await storeIssuedGrant(
            key: key,
            request: request,
            scope: scope,
            approvedVia: approvedVia,
            subject: .github(owner: request.owner, appID: request.appID),
            now: clock.now(),
            makeBacking: { .github(self.makeMinter(factor)) }
        )
    }

    /// Touch ID only. The credential load consumes the authorization; the GitHub key source is not called.
    /// `defer` invalidates the authorization on every exit, including success (`Vault.load`).
    private func issueInfisicalGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        defer { authorization.invalidate() }
        guard case .infisical(let identityID) = request.subject else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "Infisical grant subject is missing."
            )))
        }
        // One read decides both "still live" and the insert. A second read can see the grant
        // expire, revoke its minter, and then insert that same minter as the new grant.
        let now = clock.now()
        if let existing = grants[key], existing.expiresAt > now,
           existing.approvedVia == GrantApprovedVia(authorization.factor) {
            return await storeIssuedGrant(
                key: key,
                request: request,
                scope: scope,
                approvedVia: existing.approvedVia,
                subject: existing.subject,
                now: now,
                makeBacking: { existing.backing }
            )
        }
        guard let secrets = infisicalSecrets, let makeInfisicalMinter else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "Infisical token minting is not configured."
            )))
        }
        // Immediately before load. Remove has already deleted the record; a queued issue
        // must not load a credential for an identity the owner just removed.
        guard case .found(let record) = InfisicalIdentityStore.resolve(
            identityID.uuidString,
            in: infisicalIdentities()
        ), record.id == identityID else {
            return finishPending(key, .failure(BrokerFailure(
                .notConfigured,
                "No Infisical identity has been imported. Import one in Gate425 Settings › Sources."
            )))
        }
        guard protection().opens(record.atRestMode, with: authorization.factor) else {
            return finishPending(key, .failure(Self.failure(forInfisicalLoad: VaultError.authorizationRequired)))
        }
        let credential: InfisicalCredential
        do {
            credential = try secrets.load(for: record, authorization: authorization)
        } catch {
            return finishPending(key, .failure(Self.failure(forInfisicalLoad: error)))
        }
        // The sheet showed `request`'s alias and host, captured before Touch ID. The blob is
        // what import wrote under Touch ID. UserDefaults can be rewritten in between.
        guard credential.alias == request.infisicalAlias,
              credential.host.displayString == request.infisicalDisplayHost
        else {
            credential.wipeSecret()
            InfisicalImportMismatchLog.record(identityID: identityID)
            return finishPending(key, .failure(BrokerFailure(
                .denied,
                "This Infisical identity's record changed since it was imported. Re-import it in Gate425 Settings › Sources."
            )))
        }
        let backing = GrantBacking.infisical(makeInfisicalMinter(credential))
        return await storeIssuedGrant(
            key: key,
            request: request,
            scope: scope,
            approvedVia: GrantApprovedVia(authorization.factor),
            subject: .infisical(identityID: record.id),
            now: now,
            makeBacking: { backing }
        )
    }

    /// Touch ID only. The credential load consumes the authorization; the GitHub key source is not called.
    /// `defer` invalidates the authorization on every exit, including success (`Vault.load`).
    /// Public `server` / `caData` are stashed on the grant for the inline reply.
    private func issueKubernetesGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        defer { authorization.invalidate() }
        guard case .kubernetes(let clusterID) = request.subject else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "Kubernetes grant subject is missing."
            )))
        }
        let now = clock.now()
        if let existing = grants[key], existing.expiresAt > now,
           existing.approvedVia == GrantApprovedVia(authorization.factor) {
            return await storeIssuedGrant(
                key: key,
                request: request,
                scope: scope,
                approvedVia: existing.approvedVia,
                subject: existing.subject,
                now: now,
                makeBacking: { existing.backing }
            )
        }
        guard let secrets = kubernetesSecrets, let makeKubernetesMinter else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "Kubernetes token minting is not configured."
            )))
        }
        guard case .found(let record) = KubernetesClusterStore.resolve(
            clusterID.uuidString,
            in: kubernetesClusters()
        ), record.id == clusterID else {
            return finishPending(key, .failure(BrokerFailure(
                .notConfigured,
                "No Kubernetes cluster has been imported. Import one in Gate425 Settings › Sources."
            )))
        }
        guard protection().opens(record.atRestMode, with: authorization.factor) else {
            return finishPending(key, .failure(Self.failure(forKubernetesLoad: VaultError.authorizationRequired)))
        }
        let credential: KubernetesCredential
        do {
            credential = try secrets.load(for: record, authorization: authorization)
        } catch {
            return finishPending(key, .failure(Self.failure(forKubernetesLoad: error)))
        }
        guard credential.alias == request.kubernetesAlias,
              credential.server.serverHost == request.kubernetesServerHost,
              credential.namespace == request.kubernetesNamespace,
              credential.serviceAccount == request.kubernetesServiceAccount
        else {
            credential.wipeSecret()
            KubernetesImportMismatchLog.record(clusterID: clusterID)
            return finishPending(key, .failure(BrokerFailure(
                .denied,
                "This Kubernetes cluster's record changed since it was imported. Re-import it in Gate425 Settings › Sources."
            )))
        }
        let grantEndsAt = now.addingTimeInterval(TimeInterval(request.ttlSeconds))
        let backing = GrantBacking.kubernetes(
            minter: makeKubernetesMinter(credential, record.id, grantEndsAt),
            server: credential.server.displayString,
            caData: credential.caData,
            namespace: record.namespace,
            serviceAccount: record.serviceAccount
        )
        return await storeIssuedGrant(
            key: key,
            request: request,
            scope: scope,
            approvedVia: GrantApprovedVia(authorization.factor),
            subject: .kubernetes(clusterID: record.id),
            now: now,
            makeBacking: { backing }
        )
    }

    /// Touch ID only. Parent secret stays in the minter until the grant ends.
    private func issueR2Grant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        defer { authorization.invalidate() }
        guard case .r2(let profileID) = request.subject else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "AWS grant subject is missing."
            )))
        }
        let now = clock.now()
        if let existing = grants[key], existing.expiresAt > now,
           existing.approvedVia == GrantApprovedVia(authorization.factor) {
            return await storeIssuedGrant(
                key: key,
                request: request,
                scope: scope,
                approvedVia: existing.approvedVia,
                subject: existing.subject,
                now: now,
                makeBacking: { existing.backing }
            )
        }
        guard let secrets = r2Secrets, let makeR2Minter else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "AWS credential minting is not configured."
            )))
        }
        guard case .found(let record) = R2ProfileStore.resolve(
            profileID.uuidString,
            in: r2Profiles()
        ), record.id == profileID else {
            return finishPending(key, .failure(BrokerFailure(
                .notConfigured,
                "No AWS profile has been imported. Import one in Gate425 Settings › Sources."
            )))
        }
        guard protection().opens(record.atRestMode, with: authorization.factor) else {
            return finishPending(key, .failure(Self.failure(forR2Load: VaultError.authorizationRequired)))
        }
        let credential: R2Credential
        do {
            credential = try secrets.load(for: record, authorization: authorization)
        } catch {
            return finishPending(key, .failure(Self.failure(forR2Load: error)))
        }
        guard credential.alias == request.r2Alias else {
            credential.wipeSecret()
            R2ImportMismatchLog.record(profileID: profileID)
            return finishPending(key, .failure(BrokerFailure(
                .denied,
                "This AWS profile's record changed since it was imported. Re-import it in Gate425 Settings › Sources."
            )))
        }
        let grantEndsAt = now.addingTimeInterval(TimeInterval(request.ttlSeconds))
        let backing = GrantBacking.r2(makeR2Minter(credential, grantEndsAt))
        return await storeIssuedGrant(
            key: key,
            request: request,
            scope: scope,
            approvedVia: GrantApprovedVia(authorization.factor),
            subject: .r2(profileID: record.id),
            now: now,
            makeBacking: { backing }
        )
    }

    /// Touch ID only. The loaded credential stays in the grant's hold until the grant ends.
    /// The record is read before the keychain load, so a replace in between leaves the hold with
    /// the older `updatedAt` and the next request ends the grant: stale in the safe direction.
    private func issueKVGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        guard case .kv(let sourceID) = request.subject else {
            authorization.invalidate()
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "KV grant subject is missing."
            )))
        }
        defer { authorization.invalidate() }
        let now = clock.now()
        if let existing = grants[key], existing.expiresAt > now,
           existing.approvedVia == GrantApprovedVia(authorization.factor) {
            return await storeIssuedGrant(
                key: key,
                request: request,
                scope: scope,
                approvedVia: existing.approvedVia,
                subject: existing.subject,
                now: now,
                makeBacking: { existing.backing }
            )
        }
        guard let secrets = kvSecrets else {
            return finishPending(key, .failure(BrokerFailure(
                .internalError,
                "KV secrets are not configured."
            )))
        }
        // Immediately before load. Remove has already deleted the record; a queued issue must
        // not load a credential for a source the owner just removed.
        guard let record = kvSources().first(where: { $0.id == sourceID }) else {
            return finishPending(key, .failure(BrokerFailure(
                .notFound,
                "The KV source was removed while the approval was open."
            )))
        }
        // The sheet showed this name and uid, captured before Touch ID.
        guard record.name == request.owner, record.uid == request.kvUID else {
            KVImportMismatchLog.record(sourceID: sourceID)
            return finishPending(key, .failure(BrokerFailure(
                .denied,
                "This KV source changed while the approval was open. Ask again."
            )))
        }
        guard protection().opens(record.atRestMode, with: authorization.factor) else {
            return finishPending(key, .failure(Self.failure(forKVLoad: VaultError.authorizationRequired)))
        }
        let credential: KVCredential
        do {
            credential = try secrets.load(for: record, authorization: authorization)
        } catch {
            return finishPending(key, .failure(Self.failure(forKVLoad: error)))
        }
        // The keychain blob is what import wrote under Touch ID; the record is UserDefaults.
        guard credential.keyNames == record.keyNames else {
            KVImportMismatchLog.record(sourceID: sourceID)
            return finishPending(key, .failure(BrokerFailure(
                .denied,
                "This KV source's record changed since it was imported. Re-import it in Gate425 Settings › Sources."
            )))
        }
        let hold = KVGrantHold(sourceID: record.id, updatedAt: record.updatedAt, credential: credential)
        return await storeIssuedGrant(
            key: key,
            request: request,
            scope: scope,
            approvedVia: GrantApprovedVia(authorization.factor),
            subject: .kv(sourceID: record.id),
            now: now,
            makeBacking: { .kv(hold) }
        )
    }

    private struct FrozenKVBatchTarget {
        let record: KVSourceRecord
        let sourceID: UUID
        let expectedName: String
        let expectedUID: String
        let expectedUpdatedAt: Date
        let expectedKeyNames: [String]
        let ttlSeconds: Int
    }

    private enum FrozenGroupTarget {
        case kv(FrozenKVBatchTarget)
        case r2(R2ProfileRecord, expectedImportedAt: Date, expectedKeychainAccount: String, ttlSeconds: Int)
        case infisical(InfisicalIdentityRecord, ttlSeconds: Int)
        case kubernetes(KubernetesClusterRecord, ttlSeconds: Int)

        var atRestMode: VaultAtRestMode {
            switch self {
            case .kv(let target): target.record.atRestMode
            case .r2(let record, _, _, _): record.atRestMode
            case .infisical(let record, _): record.atRestMode
            case .kubernetes(let record, _): record.atRestMode
            }
        }

        var sourceID: UUID {
            switch self {
            case .kv(let target): target.sourceID
            case .r2(let record, _, _, _): record.id
            case .infisical(let record, _): record.id
            case .kubernetes(let record, _): record.id
            }
        }
    }

    private func infisicalRecord(_ id: UUID) -> InfisicalIdentityRecord? {
        guard case .found(let record) = InfisicalIdentityStore.resolve(id.uuidString, in: infisicalIdentities()),
              record.id == id else { return nil }
        return record
    }

    private func kubernetesRecord(_ id: UUID) -> KubernetesClusterRecord? {
        guard case .found(let record) = KubernetesClusterStore.resolve(id.uuidString, in: kubernetesClusters()),
              record.id == id else { return nil }
        return record
    }

    private enum StagedGroupCredential {
        case kv(KVGrantHold)
        case r2(R2Credential)
        case infisical(InfisicalCredential)
        case kubernetes(KubernetesCredential)

        func discard() {
            switch self {
            case .kv(let hold): hold.endGrant()
            case .r2(let credential): credential.wipeSecret()
            case .infisical(let credential): credential.wipeSecret()
            case .kubernetes(let credential): credential.wipeSecret()
            }
        }
    }

    private enum StagedGroupLoadFailure: Error {
        case kv(any Error)
        case r2(any Error)
        case infisical(any Error)
        case kubernetes(any Error)
    }

    private static func endBatchBacking(_ backing: GrantBacking) {
        switch backing {
        case .kv(let hold): hold.endGrant()
        case .r2(let minter): revokeR2(minter)
        case .infisical(let minter): revokeInfisical(minter)
        case .kubernetes(let minter, _, _, _, _): Task { await minter.endGrant() }
        default: break
        }
    }

    private func issueSourceGroupGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        authorization: VaultAuthorization
    ) async -> Result<UUID, BrokerFailure> {
        defer { authorization.invalidate() }
        let sourceID: UUID
        switch request.subject {
        case .kv(let id), .r2(let id), .infisical(let id), .kubernetes(let id): sourceID = id
        default:
            return finishPending(key, .failure(Self.grantEnded))
        }
        guard let groupID = request.batchGroupID,
              let group = request.batchGroupSnapshots.first(where: { $0.id == groupID }),
              sourceGroupSettings.enabled,
              request.batchGroupSnapshots == sourceGroupSettings.eligibleGroups.filter({
                  $0.risk == (key.highRisk ? .highRisk : .ordinary) && $0.sourceIDs.contains(sourceID)
              }),
              request.batchGroupSnapshots.reduce(into: Set<UUID>(), { $0.formUnion($1.sourceIDs) }) == request.batchGroupSourceIDs,
              request.batchGroupSourceIDs.count <= sourceGroupSettings.memberLimit,
              group.sourceIDs.contains(sourceID),
              group.risk == (key.highRisk ? .highRisk : .ordinary),
              let secrets = kvSecrets
        else {
            return finishPending(key, .failure(Self.grantEnded))
        }
        var memberByID: [UUID: AuthorizationBatchMember] = [:]
        for member in request.batchMembers {
            guard memberByID.updateValue(member, forKey: member.sourceID) == nil else {
                return finishPending(key, .failure(Self.grantEnded))
            }
        }
        guard
              Set(memberByID.keys).union([sourceID]) == request.batchGroupSourceIDs,
              request.batchMembers.allSatisfy({ member in
                  switch member.subject {
                  case .kv(let id), .r2(let id), .infisical(let id), .kubernetes(let id): return id == member.sourceID
                  default: return false
                  }
              })
        else {
            return finishPending(key, .failure(Self.grantEnded))
        }
        var records: [UUID: KVSourceRecord] = [:]
        for record in kvSources() {
            guard records.updateValue(record, forKey: record.id) == nil else {
                return finishPending(key, .failure(Self.grantEnded))
            }
        }
        var targets: [FrozenGroupTarget] = []
        for id in request.batchGroupSourceIDs.sorted(by: { $0.uuidString < $1.uuidString }) {
            let highRiskNow = highRiskSources.ids.contains(id)
            guard highRiskNow == key.highRisk else {
                return finishPending(key, .failure(Self.grantEnded))
            }
            if let record = records[id] {
                let expected: (name: String, uid: String, updatedAt: Date?, keyNames: [String])
                let expectedTTLSeconds: Int?
                if id == sourceID {
                    if case .kv = request.subject {
                        expected = (request.owner, request.kvUID ?? "", request.kvUpdatedAt, request.kvKeyNames)
                        expectedTTLSeconds = request.ttlSeconds
                    } else { return finishPending(key, .failure(Self.grantEnded)) }
                } else if let member = memberByID[id], case .kv(let memberID) = member.subject,
                          memberID == id, let updatedAt = member.updatedAt, member.attributes.count >= 2 {
                    expected = (member.attributes[0], member.attributes[1], updatedAt, Array(member.attributes.dropFirst(2)))
                    expectedTTLSeconds = member.ttlSeconds
                } else {
                    return finishPending(key, .failure(Self.grantEnded))
                }
                guard let updatedAt = expected.updatedAt,
                      let ttlSeconds = expectedTTLSeconds, ttlSeconds > 0,
                      record.name == expected.name, record.uid == expected.uid,
                      record.updatedAt == updatedAt, record.keyNames == expected.keyNames
                else {
                    return finishPending(key, .failure(BrokerFailure(.denied, "A grouped KV source changed while approval was open.")))
                }
                targets.append(.kv(FrozenKVBatchTarget(
                    record: record, sourceID: id, expectedName: expected.name, expectedUID: expected.uid,
                    expectedUpdatedAt: updatedAt, expectedKeyNames: expected.keyNames, ttlSeconds: ttlSeconds
                )))
            } else if id == sourceID, case .r2(let profileID) = request.subject,
                      profileID == id, let importedAt = request.r2ImportedAt,
                      let keychainAccount = request.r2KeychainAccount,
                      let profile = r2Profiles().first(where: { $0.id == id }),
                      profile.alias == request.r2Alias, profile.importedAt == importedAt,
                      profile.keychainAccount == keychainAccount {
                guard (1...R2CredentialMinutes.userCeilingSeconds).contains(request.ttlSeconds),
                      request.ttlSeconds <= policy.grant.maxR2TTLSeconds else {
                    return finishPending(key, .failure(Self.grantEnded))
                }
                targets.append(.r2(profile, expectedImportedAt: importedAt, expectedKeychainAccount: keychainAccount, ttlSeconds: request.ttlSeconds))
            } else if id == sourceID, case .infisical(let identityID) = request.subject,
                      identityID == id, let importedAt = request.infisicalImportedAt,
                      let keychainAccount = request.infisicalKeychainAccount,
                      let identity = infisicalRecord(id),
                      identity.displayName == request.owner, identity.alias == request.infisicalAlias,
                      identity.displayHost == request.infisicalDisplayHost,
                      identity.importedAt == importedAt, identity.keychainAccount == keychainAccount {
                guard request.ttlSeconds > 0 else { return finishPending(key, .failure(Self.grantEnded)) }
                targets.append(.infisical(identity, ttlSeconds: request.ttlSeconds))
            } else if let member = memberByID[id], case .infisical(let identityID) = member.subject,
                      identityID == id, let importedAt = member.updatedAt,
                      let keychainAccount = member.version, member.attributes.count == 1,
                      let ttlSeconds = member.ttlSeconds, ttlSeconds > 0,
                      let identity = infisicalRecord(id),
                      identity.displayName == member.label, identity.displayHost == member.attributes[0],
                      identity.importedAt == importedAt, identity.keychainAccount == keychainAccount {
                targets.append(.infisical(identity, ttlSeconds: ttlSeconds))
            } else if id == sourceID, case .kubernetes(let clusterID) = request.subject,
                      clusterID == id, let importedAt = request.kubernetesImportedAt,
                      let keychainAccount = request.kubernetesKeychainAccount, request.ttlSeconds > 0,
                      let cluster = kubernetesRecord(id),
                      cluster.alias == request.kubernetesAlias, cluster.serverHost == request.kubernetesServerHost,
                      cluster.namespace == request.kubernetesNamespace,
                      cluster.serviceAccount == request.kubernetesServiceAccount,
                      cluster.importedAt == importedAt, cluster.keychainAccount == keychainAccount {
                targets.append(.kubernetes(cluster, ttlSeconds: request.ttlSeconds))
            } else if let member = memberByID[id], case .kubernetes(let clusterID) = member.subject,
                      clusterID == id, let importedAt = member.updatedAt,
                      let keychainAccount = member.version, member.attributes.count == 3,
                      let ttlSeconds = member.ttlSeconds, ttlSeconds > 0,
                      let cluster = kubernetesRecord(id),
                      cluster.alias == member.label, cluster.serverHost == member.attributes[0],
                      cluster.namespace == member.attributes[1], cluster.serviceAccount == member.attributes[2],
                      cluster.importedAt == importedAt, cluster.keychainAccount == keychainAccount {
                targets.append(.kubernetes(cluster, ttlSeconds: ttlSeconds))
            } else if let member = memberByID[id], case .r2(let profileID) = member.subject,
                      profileID == id, let importedAt = member.updatedAt,
                      let keychainAccount = member.version, member.attributes.count == 1,
                      let profile = r2Profiles().first(where: { $0.id == id }),
                      profile.alias == member.label, profile.uid == member.attributes[0],
                      profile.importedAt == importedAt, profile.keychainAccount == keychainAccount {
                guard let seconds = member.ttlSeconds, (1...R2CredentialMinutes.userCeilingSeconds).contains(seconds),
                      seconds <= policy.grant.maxR2TTLSeconds else {
                    return finishPending(key, .failure(Self.grantEnded))
                }
                targets.append(.r2(profile, expectedImportedAt: importedAt, expectedKeychainAccount: keychainAccount, ttlSeconds: seconds))
            } else {
                return finishPending(key, .failure(BrokerFailure(.notFound, "A grouped source was removed or changed while approval was open.")))
            }
        }
        let protection = self.protection()
        guard targets.allSatisfy({ protection.opens($0.atRestMode, with: authorization.factor) }) else {
            return finishPending(key, .failure(BrokerFailure(.denied, "The authorization did not open a grouped source.")))
        }
        let approvedVia = GrantApprovedVia(authorization.factor)
        let staged: [StagedGroupCredential]
        do {
            staged = try AuthorizationBatchStager.stage(
                targets,
                load: { target -> StagedGroupCredential in
                    switch target {
                    case .kv(let value):
                        do {
                            return .kv(KVGrantHold(
                                sourceID: value.sourceID, updatedAt: value.expectedUpdatedAt,
                                credential: try secrets.load(for: value.record, authorization: authorization)
                            ))
                        } catch { throw StagedGroupLoadFailure.kv(error) }
                    case .r2(let profile, _, _, _):
                        guard let r2Secrets = r2Secrets else { throw VaultError.notConfigured }
                        do {
                            return .r2(try r2Secrets.load(for: profile, authorization: authorization))
                        } catch { throw StagedGroupLoadFailure.r2(error) }
                    case .infisical(let identity, _):
                        guard let infisicalSecrets else { throw VaultError.notConfigured }
                        do {
                            let credential = try infisicalSecrets.load(for: identity, authorization: authorization)
                            guard credential.alias == identity.alias,
                                  credential.host.displayString == identity.displayHost else {
                                credential.wipeSecret()
                                throw AuthorizationBatchStagingError.mismatch
                            }
                            return .infisical(credential)
                        } catch let error as AuthorizationBatchStagingError { throw error }
                        catch { throw StagedGroupLoadFailure.infisical(error) }
                    case .kubernetes(let cluster, _):
                        guard let kubernetesSecrets else { throw VaultError.notConfigured }
                        do {
                            let credential = try kubernetesSecrets.load(for: cluster, authorization: authorization)
                            guard credential.alias == cluster.alias,
                                  credential.server.serverHost == cluster.serverHost,
                                  credential.namespace == cluster.namespace,
                                  credential.serviceAccount == cluster.serviceAccount else {
                                credential.wipeSecret()
                                throw AuthorizationBatchStagingError.mismatch
                            }
                            return .kubernetes(credential)
                        } catch let error as AuthorizationBatchStagingError { throw error }
                        catch { throw StagedGroupLoadFailure.kubernetes(error) }
                    }
                },
                matches: { target, credential in
                    switch (target, credential) {
                    case (.kv(let value), .kv(let hold)): return value.expectedKeyNames == hold.credential()?.keyNames
                    case (.r2(let profile, _, _, _), .r2(let value)): return profile.alias == value.alias
                    case (.infisical(let identity, _), .infisical(let value)):
                        return identity.alias == value.alias && identity.displayHost == value.host.displayString
                    case (.kubernetes(let cluster, _), .kubernetes(let value)):
                        return value.alias == cluster.alias && value.server.serverHost == cluster.serverHost
                            && value.namespace == cluster.namespace && value.serviceAccount == cluster.serviceAccount
                    default: return false
                    }
                },
                discard: { $0.discard() }
            )
        } catch {
            if error as? AuthorizationBatchStagingError == .mismatch {
                return finishPending(key, .failure(BrokerFailure(.denied, "A grouped source changed while approval was open.")))
            }
            if let error = error as? StagedGroupLoadFailure {
                switch error {
                case .kv(let underlying): return finishPending(key, .failure(Self.failure(forKVLoad: underlying)))
                case .r2(let underlying): return finishPending(key, .failure(Self.failure(forR2Load: underlying)))
                case .infisical(let underlying): return finishPending(key, .failure(Self.failure(forInfisicalLoad: underlying)))
                case .kubernetes(let underlying): return finishPending(key, .failure(Self.failure(forKubernetesLoad: underlying)))
                }
            }
            return finishPending(key, .failure(Self.grantEnded))
        }
        guard RelayApprovalBudget.current?.remaining ?? 1 > 0 else {
            staged.forEach { $0.discard() }
            return finishPending(key, .failure(RelayApprovalBudget.expired))
        }
        guard targets.allSatisfy({
            switch $0 {
            case .r2: return r2Secrets != nil && makeR2Minter != nil && policy.grant.maxR2TTLSeconds > 0
            case .infisical: return infisicalSecrets != nil && makeInfisicalMinter != nil
            case .kubernetes: return kubernetesSecrets != nil && makeKubernetesMinter != nil
            case .kv: return true
            }
        }) else {
            staged.forEach { $0.discard() }
            return finishPending(key, .failure(BrokerFailure(.internalError, "AWS credential minting is not configured.")))
        }
        let now = clock.now()
        let prepared: [(UUID, GrantSubject, String, Date, Int, GrantBacking)] = zip(targets, staged).map { target, credential in
            switch (target, credential) {
            case (.kv(let value), .kv(let hold)):
                return (value.sourceID, GrantSubject.kv(sourceID: value.sourceID), value.record.name,
                        now.addingTimeInterval(TimeInterval(value.ttlSeconds)), value.ttlSeconds,
                        GrantBacking.kv(hold))
            case (.r2(let profile, _, _, let seconds), .r2(let value)):
                let expiry = now.addingTimeInterval(TimeInterval(seconds))
                return (profile.id, GrantSubject.r2(profileID: profile.id), profile.alias, expiry, seconds,
                        GrantBacking.r2(makeR2Minter!(value, expiry)))
            case (.infisical(let identity, let seconds), .infisical(let value)):
                let expiry = now.addingTimeInterval(TimeInterval(seconds))
                return (identity.id, GrantSubject.infisical(identityID: identity.id), identity.displayName, expiry, seconds,
                        GrantBacking.infisical(makeInfisicalMinter!(value)))
            case (.kubernetes(let cluster, let seconds), .kubernetes(let value)):
                let expiry = now.addingTimeInterval(TimeInterval(seconds))
                return (cluster.id, GrantSubject.kubernetes(clusterID: cluster.id), cluster.alias, expiry, seconds,
                        GrantBacking.kubernetes(
                            minter: makeKubernetesMinter!(value, cluster.id, expiry),
                            server: value.server.displayString, caData: value.caData,
                            namespace: cluster.namespace, serviceAccount: cluster.serviceAccount
                        ))
            default: preconditionFailure("staged group credential does not match target")
            }
        }
        let triggerSourceID = sourceID
        var primaryID: UUID?
        for (memberSourceID, subject, owner, expiry, ttlSeconds, backing) in prepared {
            let targetKey = GrantKey.makeBatchKey(for: subject, highRisk: key.highRisk)
            // A live Touch ID grant stays; a password one is replaced by a Touch ID approval, or a
            // Touch ID request would find it and ask again.
            if let existing = grants[targetKey], existing.expiresAt > now,
               !(existing.approvedVia == .password && approvedVia == .touchID) {
                switch backing {
                case .kv(let hold): hold.endGrant()
                case .r2(let minter): Self.revokeR2(minter)
                default: break
                }
                if memberSourceID == triggerSourceID { primaryID = existing.id }
                continue
            }
            if let expired = grants.removeValue(forKey: targetKey) {
                expiryTasks.removeValue(forKey: expired.id)?.cancel()
                Self.endBatchBacking(expired.backing)
            }
            let grant = Grant(
                id: UUID(), key: targetKey, clientProduct: request.clientProduct, clientName: request.clientName,
                owner: owner, issuedAt: now, expiresAt: expiry, subject: subject,
                backing: backing, processChain: request.processChain, unverifiedReason: request.unverifiedReason,
                approvedVia: approvedVia, ttlSeconds: ttlSeconds, approved: scope,
                appID: nil, appAlias: nil, host: request.host, infisicalHost: nil
            )
            grants[targetKey] = grant
            scheduleExpiry(of: grant)
            audit.recordSourceGroupGrant(SourceGroupGrantAuditEvent(
                time: now, groupID: group.id, groupLabel: group.label, grantID: grant.id,
                sourceID: memberSourceID, sourceName: owner, risk: group.risk, expiresAt: expiry,
                clientProduct: request.clientProduct, clientName: request.clientName,
                host: request.host, relayName: request.relayHost
            ))
            if memberSourceID == triggerSourceID { primaryID = grant.id }
        }
        guard let primaryID else { return finishPending(key, .failure(Self.grantEnded)) }
        return finishPending(key, .success(primaryID))
    }

    /// Inserts a grant or extends a live one. `makeBacking` runs only for a new grant, so a wider
    /// approval does not build a minter it will not keep. An expired grant at this key is
    /// replaced: its GitHub cache is cleared, or its Infisical / Kubernetes / R2 minter is ended
    /// without awaiting. `now` is the caller's expiry decision: this function does not read the
    /// clock again, so a minter treated as live is not revoked and then reused.
    private func storeIssuedGrant(
        key: GrantKey,
        request: AuthorizationRequest,
        scope: GrantScope,
        approvedVia: GrantApprovedVia,
        subject: GrantSubject,
        now: Date,
        makeBacking: () -> GrantBacking
    ) async -> Result<UUID, BrokerFailure> {
        guard isHighRisk(subject) == key.highRisk else {
            return finishPending(key, .failure(Self.grantEnded))
        }
        let requestedExpiry: Date
        requestedExpiry = now.addingTimeInterval(TimeInterval(request.ttlSeconds))
        // A grant is never widened across factors: its minter is bound to the one it was approved
        // with, so the new approval replaces it with its own scope only.
        if var existing = grants[key], existing.expiresAt > now, existing.approvedVia == approvedVia {
            if let budget = RelayApprovalBudget.current, budget.remaining <= 0 {
                return finishPending(key, .failure(RelayApprovalBudget.expired))
            }
            existing.approved = existing.approved.union(scope)
            if requestedExpiry > existing.expiresAt {
                existing.expiresAt = requestedExpiry
                existing.ttlSeconds = request.ttlSeconds
                existing.ttlMinutes = request.ttlMinutes
                expiryTasks.removeValue(forKey: existing.id)?.cancel()
                scheduleExpiry(of: existing)
            }
            grants[key] = existing
            return finishPending(key, .success(existing.id))
        }
        if let replaced = grants.removeValue(forKey: key) {
            // Expired while the owner was approving (or approved with another factor): the old
            // tokens go, and this approval issues a new grant.
            expiryTasks.removeValue(forKey: replaced.id)?.cancel()
            switch replaced.backing {
            case .github(let minter):
                // Await drain only; DELETE is fire-and-forget so the key queue stays free.
                let tokens = await minter.drainEndedGrant()
                if !tokens.isEmpty {
                    Task { await minter.revokeInstallationTokens(tokens) }
                }
            case .infisical(let minter):
                Self.revokeInfisical(minter)
            case .kubernetes(let minter, _, _, _, _):
                Self.revokeKubernetes(minter)
            case .r2(let minter):
                Self.revokeR2(minter)
            case .kv(let hold):
                hold.endGrant()
            }
        }
        // A key load or draining an expired grant suspended: the relay's time may be spent, or
        // the source may have been marked or unmarked. Nothing below suspends before the insert.
        // GitHub builds its minter lazily. Other providers already loaded a new credential.
        var refusal: BrokerFailure?
        if isHighRisk(subject) != key.highRisk {
            refusal = Self.grantEnded
        } else if let budget = RelayApprovalBudget.current, budget.remaining <= 0 {
            refusal = RelayApprovalBudget.expired
        }
        if let refusal {
            if case .github = subject {
                await releaseKeyIfIdle(minters: [])
            } else {
                switch makeBacking() {
                case .github: break
                case .infisical(let minter): Self.revokeInfisical(minter)
                case .kubernetes(let minter, _, _, _, _): Self.revokeKubernetes(minter)
                case .r2(let minter): Self.revokeR2(minter)
                case .kv(let hold): hold.endGrant()
                }
            }
            return finishPending(key, .failure(refusal))
        }
        let grant = Grant(
            id: UUID(),
            key: key,
            clientProduct: request.clientProduct,
            clientName: request.clientName,
            owner: request.owner,
            issuedAt: now,
            expiresAt: requestedExpiry,
            subject: subject,
            backing: makeBacking(),
            processChain: request.processChain,
            unverifiedReason: request.unverifiedReason,
            approvedVia: approvedVia,
            ttlSeconds: request.ttlSeconds,
            ttlMinutes: request.ttlMinutes,
            approved: scope,
            appID: request.appID,
            appAlias: request.appAlias,
            host: request.host,
            infisicalHost: request.infisicalDisplayHost
        )
        grants[key] = grant
        scheduleExpiry(of: grant)
        return finishPending(key, .success(grant.id))
    }

    private func finishPending(_ key: GrantKey, _ result: Result<UUID, BrokerFailure>) -> Result<UUID, BrokerFailure> {
        pending[key] = nil
        publish()
        return result
    }

    // MARK: - Ending grants

    private func end(keys: [GrantKey]) async {
        var minters: [any GitHubTokenMinting] = []
        for key in keys {
            guard let grant = grants.removeValue(forKey: key) else { continue }
            expiryTasks.removeValue(forKey: grant.id)?.cancel()
            switch grant.backing {
            case .github(let minter):
                minters.append(minter)
            case .infisical(let minter):
                // Not awaited: revoke + wipe must not block other broker work.
                Self.revokeInfisical(minter)
            case .kubernetes(let minter, _, _, _, _):
                // Not awaited: wipe + drop identity must not block other broker work.
                Self.revokeKubernetes(minter)
            case .r2(let minter):
                // Not awaited: wipe must not block other broker work.
                Self.revokeR2(minter)
            case .kv(let hold):
                // Synchronous: dropping the credential blocks nothing.
                hold.endGrant()
            }
        }
        publish()
        let ended = minters
        await onKeyQueue { await self.releaseKeyIfIdle(minters: ended) }
    }

    /// On the key queue: drain ended GitHub grants' tokens (await), schedule revoke without
    /// awaiting HTTP. Drop the GitHub key when no GitHub grant is left. An Infisical
    /// grant does not keep that key loaded.
    private func releaseKeyIfIdle(minters: [any GitHubTokenMinting]) async {
        for minter in minters {
            let tokens = await minter.drainEndedGrant()
            if !tokens.isEmpty {
                Task { await minter.revokeInstallationTokens(tokens) }
            }
        }
        let githubLeft = grants.values.contains { grant in
            if case .github = grant.subject { return true }
            return false
        }
        if !githubLeft {
            await keySource.drop()
        }
    }

    /// Fire-and-forget revoke + wipe. The minter is an actor; this does not hop the broker.
    private static func revokeInfisical(_ minter: any InfisicalGrantMinting) {
        Task { await minter.endGrant() }
    }

    /// Fire-and-forget wipe + drop client identity. The minter is an actor; this does not hop
    /// the broker.
    private static func revokeKubernetes(_ minter: any KubernetesGrantMinting) {
        Task { await minter.endGrant() }
    }

    /// Fire-and-forget wipe of the parent R2 secret. The minter is an actor.
    private static func revokeR2(_ minter: any R2GrantMinting) {
        Task { await minter.endGrant() }
    }

    /// Ends the grant when `expiresAt` arrives on the continuous clock (which keeps counting
    /// while the Mac sleeps), so the key is dropped even if no request comes. The sleep is the
    /// time left, not the original TTL: a later approval that moves `expiresAt` cancels this
    /// task and schedules again. Requests also check the wall clock (`endExpiredGrants`).
    private func scheduleExpiry(of grant: Grant) {
        let id = grant.id
        let remaining = max(grant.expiresAt.timeIntervalSince(clock.now()), 0)
        expiryTasks[id] = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(remaining), clock: .continuous) } catch { return }
            await self?.endGrant(id: id)
        }
    }

    // MARK: - Key queue

    /// Runs `body` after every earlier key-queue operation has finished.
    private func onKeyQueue<T: Sendable>(_ body: @escaping @Sendable () async -> T) async -> T {
        let previous = keyQueueTail
        let task = Task {
            await previous?.value
            return await body()
        }
        keyQueueTail = Task { _ = await task.value }
        return await task.value
    }

    // MARK: - Errors

    private static let grantEnded = BrokerFailure(.denied, "The grant ended before the token was served.")
    private static let leftMixedMode = BrokerFailure(.denied, "This Mac left mixed mode, so the request was dropped. Ask again.")

    private func failure(forMintError error: any Error) async -> BrokerFailure {
        if let error = error as? GitHubProviderError {
            return BrokerFailure(error.code, error.message)
        }
        if let error = error as? VaultError, error == .keyNotLoaded {
            // The GitHub key left memory under a live grant (a re-import drops it). GitHub
            // grants are stale. Infisical grants do not use that key and stay.
            await endGitHubGrants()
            return BrokerFailure(
                .internalError,
                "The GitHub App key was unloaded; GitHub grants ended. Retry to authorize again."
            )
        }
        if error is VaultError {
            return Self.failure(forVaultError: error)
        }
        return BrokerFailure(.internalError, "GitHub could not be reached.")
    }

    private static func failure(forInfisicalMint error: any Error) -> BrokerFailure {
        if let error = error as? InfisicalProviderError {
            return BrokerFailure(error.code, error.message)
        }
        return BrokerFailure(.internalError, "Infisical could not be reached.")
    }

    private static func failure(forInfisicalLoad error: any Error) -> BrokerFailure {
        failure(forVaultLoad: error, resource: .infisicalIdentity)
    }

    /// Maps a TokenRequest / TLS failure to a wire refusal. Never includes tokens, PEMs, or URLs.
    static func failure(forKubernetesMint error: any Error) -> BrokerFailure {
        if let error = error as? KubernetesProviderError {
            return BrokerFailure(error.code, error.message)
        }
        if let error = error as? KubernetesKeyError {
            return BrokerFailure(.internalError, message(forKubernetesKey: error))
        }
        if let error = error as? URLError {
            return BrokerFailure(.internalError, message(forKubernetesURL: error))
        }
        return BrokerFailure(
            .internalError,
            "Kubernetes could not be reached (\(String(describing: type(of: error))))."
        )
    }

    private static func message(forKubernetesKey error: KubernetesKeyError) -> String {
        switch error {
        case .notPEM:
            return "Kubernetes client key or certificate is not PEM"
        case .encrypted:
            return "Kubernetes client key is encrypted"
        case .unsupported:
            return "Kubernetes client key or certificate type is unsupported"
        case .malformed:
            return "Kubernetes client key or certificate is malformed"
        }
    }

    /// Code name only — `URLError.failingURL` / userInfo must not reach the wire.
    private static func message(forKubernetesURL error: URLError) -> String {
        switch error.code {
        case .timedOut:
            return "Kubernetes timed out."
        case .cannotFindHost, .dnsLookupFailed:
            return "Kubernetes host could not be found."
        case .cannotConnectToHost:
            return "Kubernetes host could not be connected."
        case .notConnectedToInternet:
            return "Kubernetes could not be reached (offline)."
        case .networkConnectionLost:
            return "Kubernetes connection was lost."
        case .secureConnectionFailed:
            return "Kubernetes TLS handshake failed."
        case .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
            return "Kubernetes server certificate was refused."
        case .clientCertificateRejected, .clientCertificateRequired:
            return "Kubernetes client certificate was refused."
        case .cancelled:
            return "Kubernetes request was cancelled."
        default:
            return "Kubernetes could not be reached (\(error.code.rawValue))."
        }
    }

    private static func failure(forKubernetesLoad error: any Error) -> BrokerFailure {
        failure(forVaultLoad: error, resource: .kubernetesCluster)
    }

    /// Shared Infisical / Kubernetes keychain-load refusal. The resource label is the only
    /// difference; GitHub stays separate (unlock mismatch).
    private static func failure(forVaultLoad error: any Error, resource: VaultLoadResource) -> BrokerFailure {
        guard let error = error as? VaultError else {
            return BrokerFailure(.internalError, "The \(resource.noun) could not be opened.")
        }
        switch error {
        case .notConfigured:
            return BrokerFailure(
                .notConfigured,
                "No \(resource.noun) has been imported. Import one in Gate425 Settings › \(resource.settingsTab)."
            )
        case .noBiometry:
            return BrokerFailure(
                .noBiometry,
                "\(resource.pluralNoun) open only with Touch ID on this Mac."
            )
        case .authorizationRequired, .cancelled:
            return BrokerFailure(.denied, "The authorization did not open the \(resource.noun).")
        default:
            return BrokerFailure(error.wireCode, "The \(resource.noun) could not be opened (\(error)).")
        }
    }

    private enum VaultLoadResource {
        case infisicalIdentity
        case kubernetesCluster
        case r2Profile
        case kvSource

        var noun: String {
            switch self {
            case .infisicalIdentity: return "Infisical identity"
            case .kubernetesCluster: return "Kubernetes cluster"
            case .r2Profile: return "AWS profile"
            case .kvSource: return "KV source"
            }
        }

        var pluralNoun: String {
            switch self {
            case .infisicalIdentity: return "Infisical identities"
            case .kubernetesCluster: return "Kubernetes clusters"
            case .r2Profile: return "AWS profiles"
            case .kvSource: return "KV sources"
            }
        }

        var settingsTab: String {
            switch self {
            case .infisicalIdentity, .kubernetesCluster, .r2Profile, .kvSource:
                return "Sources"
            }
        }
    }

    private static func failure(forKVLoad error: any Error) -> BrokerFailure {
        failure(forVaultLoad: error, resource: .kvSource)
    }

    private static func failure(forR2Load error: any Error) -> BrokerFailure {
        failure(forVaultLoad: error, resource: .r2Profile)
    }

    private static func failure(forR2Mint error: any Error) -> BrokerFailure {
        if let error = error as? R2ProviderError {
            switch error {
            case .grantEnded:
                return grantEnded
            case .signingFailed, .malformedResponse:
                return BrokerFailure(.internalError, "AWS credential hand-out failed.")
            }
        }
        return BrokerFailure(.internalError, "AWS credential hand-out failed.")
    }

    private static func failure(forVaultError error: any Error) -> BrokerFailure {
        guard let error = error as? VaultError else {
            return BrokerFailure(.internalError, "The GitHub App key could not be loaded.")
        }
        switch error {
        case .notConfigured:
            return BrokerFailure(
                .notConfigured,
                "No GitHub App key has been imported. Import a GitHub App key in Gate425 Settings."
            )
        case .authorizationRequired, .cancelled:
            return BrokerFailure(.denied, "The authorization did not open the GitHub App key.")
        default:
            return BrokerFailure(error.wireCode, "The GitHub App key could not be loaded (\(error)).")
        }
    }
}

// MARK: - State

extension Broker {
    fileprivate enum GrantBacking: Sendable {
        case github(any GitHubTokenMinting)
        case infisical(any InfisicalGrantMinting)
        /// Server / CA for the inline reply; namespace / ServiceAccount for grant UI.
        case kubernetes(
            minter: any KubernetesGrantMinting,
            server: String,
            caData: String,
            namespace: String,
            serviceAccount: String
        )
        case r2(any R2GrantMinting)
        /// The loaded KV credential and the record version it belongs to.
        case kv(KVGrantHold)
    }

    fileprivate struct Grant {
        let id: UUID
        let key: GrantKey
        let clientProduct: String
        let clientName: String
        let owner: String
        let issuedAt: Date
        /// Moved later when a wider request is approved and its lifetime ends after this,
        /// or when a live login's explicit `ttl_hours` ends later than this.
        var expiresAt: Date
        /// Frozen at issue. The GitHub App ID in the subject stays nil for automatic selection.
        let subject: GrantSubject
        /// This grant's own minter. GitHub caches installation tokens; Infisical / Kubernetes
        /// wipe on end.
        let backing: GrantBacking
        // MARK: read-only provenance from the authorizing request / unlock
        let processChain: String
        let unverifiedReason: String?
        let approvedVia: GrantApprovedVia
        /// TTL hours of the latest approval that set `expiresAt`, or of a silent login extension.
        /// A wider elevation keeps `elevation_ttl_hours`. An explicit longer login
        /// `ttl_hours` replaces it.
        var ttlSeconds: Int
        var ttlHours: Int {
            get {
                guard ttlSeconds > 0 else { return 0 }
                return ttlSeconds / 3_600 + (ttlSeconds % 3_600 == 0 ? 0 : 1)
            }
            set { ttlSeconds = newValue * 3_600 }
        }
        /// Minutes snapshot for an R2 login. Nil for hour-based grants.
        var ttlMinutes: Int?
        /// What the owner approved. Not the repositories a token happened to be minted for.
        var approved: GrantScope
        /// Fingerprints of the tokens served under this grant; a repeat is a cache hit.
        var fingerprints: Set<String> = []
        /// GitHub App id once known: from the request when `app` was given, else after mint.
        var appID: String?
        var appAlias: String?
        /// Expiry of the last token served under this grant.
        var tokenExpiresAt: Date?
        /// Paired relay id of the issuing caller; nil locally. Not in ``GrantKey`` (2026-12-07).
        let host: String?
        /// Infisical `displayHost` captured at issue; nil for GitHub.
        let infisicalHost: String?

        mutating func recordServed(fingerprint: String, tokenExpiresAt: Date) {
            fingerprints.insert(fingerprint)
            self.tokenExpiresAt = tokenExpiresAt
        }

        var summary: GrantSummary {
            let provider: AuditProvider
            let kubernetesNamespace: String?
            let kubernetesServiceAccount: String?
            switch subject {
            case .github:
                provider = .github
                kubernetesNamespace = nil
                kubernetesServiceAccount = nil
            case .infisical:
                provider = .infisical
                kubernetesNamespace = nil
                kubernetesServiceAccount = nil
            case .kubernetes:
                provider = .kubernetes
                if case .kubernetes(_, _, _, let namespace, let serviceAccount) = backing {
                    kubernetesNamespace = namespace
                    kubernetesServiceAccount = serviceAccount
                } else {
                    kubernetesNamespace = nil
                    kubernetesServiceAccount = nil
                }
            case .r2:
                provider = .r2
                kubernetesNamespace = nil
                kubernetesServiceAccount = nil
            case .kv:
                provider = .kv
                kubernetesNamespace = nil
                kubernetesServiceAccount = nil
            }
            return GrantSummary(
                id: id,
                clientProduct: clientProduct,
                clientName: clientName,
                owner: owner,
                issuedAt: issuedAt,
                expiresAt: expiresAt,
                repositories: approved.repositories,
                permissions: approved.permissions.mapValues(\.rawValue),
                processChain: processChain,
                unverifiedReason: unverifiedReason,
                approvedVia: approvedVia,
                ttlHours: ttlHours,
                appID: appID,
                appAlias: appAlias,
                tokenExpiresAt: tokenExpiresAt,
                servedWithoutPrompt: true,
                provider: provider,
                host: host,
                infisicalHost: infisicalHost,
                kubernetesNamespace: kubernetesNamespace,
                kubernetesServiceAccount: kubernetesServiceAccount,
                ttlMinutes: ttlMinutes,
                ttlSeconds: ttlSeconds
            )
        }
    }

    fileprivate struct Pending {
        let request: AuthorizationRequest
        /// Scope the owner is being asked to approve. Joiners must be covered by it.
        let scope: GrantScope
        let startedAt: Date
        let deadline: Date
        var waiters: Int
        let task: Task<Result<UUID, BrokerFailure>, Never>
        /// Shared with the deadline timer and owner Deny: first resolution wins.
        let gate: FirstOutcome
        let authorization: Task<AuthorizationOutcome, Never>
    }

    private func publish() {
        revision += 1
        observer?(snapshot())
    }
}

/// Resolves a continuation with the first outcome offered; later offers are refused.
/// A resolve that arrives before `begin` is stashed and delivered when `begin` runs, so owner Deny
/// (or a deadline) can win even if it races the setup of the waiter.
private final class FirstOutcome: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<AuthorizationOutcome, Never>?
    private var resolved = false
    private var stashed: AuthorizationOutcome?

    func begin(_ continuation: CheckedContinuation<AuthorizationOutcome, Never>) {
        let early: AuthorizationOutcome? = lock.withLock {
            if let stashed {
                self.stashed = nil
                return stashed
            }
            self.continuation = continuation
            return nil
        }
        if let early {
            continuation.resume(returning: early)
        }
    }

    /// `true` when this outcome is the one that settles the gate (delivered now or stashed for `begin`).
    func resolve(_ outcome: AuthorizationOutcome) -> Bool {
        enum Action {
            case resume(CheckedContinuation<AuthorizationOutcome, Never>)
            case stash
            case ignore
        }
        let action: Action = lock.withLock {
            guard !resolved else { return .ignore }
            resolved = true
            if let continuation {
                self.continuation = nil
                return .resume(continuation)
            }
            stashed = outcome
            return .stash
        }
        switch action {
        case .resume(let continuation):
            continuation.resume(returning: outcome)
            return true
        case .stash:
            return true
        case .ignore:
            return false
        }
    }
}

/// One unified-log line when a live login's end moves without a new approval.
/// No token, no key. Category `audit`, same place as a served token.
enum GrantExtensionLog {
    static func line(
        grantID: UUID,
        previousExpiresAt: Date,
        expiresAt: Date,
        ttlSeconds: Int,
        clientProduct: String,
        owner: String
    ) -> String {
        let previous = previousExpiresAt.formatted(.iso8601)
        let next = expiresAt.formatted(.iso8601)
        return "grant extended without a new approval grant=\(grantID.uuidString) previous_expires_at=\(previous) expires_at=\(next) ttl_seconds=\(ttlSeconds) client=\(clientProduct) owner=\(owner)"
    }

    static func record(
        grantID: UUID,
        previousExpiresAt: Date,
        expiresAt: Date,
        ttlSeconds: Int,
        clientProduct: String,
        owner: String
    ) {
        let line = Self.line(
            grantID: grantID,
            previousExpiresAt: previousExpiresAt,
            expiresAt: expiresAt,
            ttlSeconds: ttlSeconds,
            clientProduct: clientProduct,
            owner: owner
        )
        Logger(subsystem: "app.gate425", category: "audit").notice("\(line, privacy: .public)")
    }
}

/// One unified-log line when an Infisical / Kubernetes grant is refused because the keychain
/// blob no longer matches the sheet. Id only — no alias, host, secret, or token.
enum ImportMismatchLog {
    static func line(kind: String, id: UUID) -> String {
        "\(kind) \(id.uuidString.lowercased()) record changed since import"
    }

    static func record(kind: String, category: String, id: UUID) {
        let line = Self.line(kind: kind, id: id)
        Logger(subsystem: "app.gate425", category: category).error("\(line, privacy: .public)")
    }
}

enum InfisicalImportMismatchLog {
    static func line(identityID: UUID) -> String {
        ImportMismatchLog.line(kind: "infisical identity", id: identityID)
    }

    static func record(identityID: UUID) {
        ImportMismatchLog.record(kind: "infisical identity", category: "infisical", id: identityID)
    }
}

enum KubernetesImportMismatchLog {
    static func line(clusterID: UUID) -> String {
        ImportMismatchLog.line(kind: "kubernetes cluster", id: clusterID)
    }

    static func record(clusterID: UUID) {
        ImportMismatchLog.record(kind: "kubernetes cluster", category: "kubernetes", id: clusterID)
    }
}

enum R2ImportMismatchLog {
    static func line(profileID: UUID) -> String {
        ImportMismatchLog.line(kind: "r2 profile", id: profileID)
    }

    static func record(profileID: UUID) {
        ImportMismatchLog.record(kind: "r2 profile", category: "r2", id: profileID)
    }
}

enum KVImportMismatchLog {
    static func line(sourceID: UUID) -> String {
        ImportMismatchLog.line(kind: "kv source", id: sourceID)
    }

    static func record(sourceID: UUID) {
        ImportMismatchLog.record(kind: "kv source", category: "kv", id: sourceID)
    }
}

private let noAuthorizerMessage =
    "No authorizer is available to confirm the grant (no enrolled biometry)."
private let passwordApprovalOffMessage =
    "This source opens with the Mac password, and password approval is off in Gate425 Settings."
