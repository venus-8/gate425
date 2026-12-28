import AppKit
import LocalAuthentication

/// Composition root and launch hook. The agent channel starts in `applicationDidFinishLaunching`,
/// so it serves whether or not a window is open; `ChannelHost` still refuses to serve under a
/// hosted test process.
///
/// The UI binds to `grantsModel` and `importGitHubAppKey`; it never reaches the vault
/// or the broker directly for a key import.
@MainActor
final class Gate425AppDelegate: NSObject, NSApplicationDelegate {
    let vault: Vault
    let broker: Broker
    let grantsModel: GrantsModel
    /// Brings the main window forward for an approval sheet.
    let mainWindowPresenter = MainWindowPresenter()
    /// Remote-gate relay pairing and listener. Session advertises only when a relay is paired.
    let relayHost: GateRelayHost
    /// Mini-side client that pairs with a gate and forwards agent ops.
    let relayClientHost: RelayClientHost
    /// Last Check report per App for this process. Memory only; quit clears it.
    let checkStore = GitHubAppCheckStore()
    private let channelHost: ChannelHost
    /// Local SQLite audit history. Opened at launch; failures do not block grants.
    let historyStore: HistoryStore
    private var historyPurgeTask: Task<Void, Never>?
    private var tokenPurgeTask: Task<Void, Never>?
    /// First-launch token folder window (#552).
    private let tokenFolderPrompt = TokenFolderPromptWindow(folders: TokenFolderStore())

    override init() {
        let keyStore = KeychainKeyStore()
        let vault = Vault(store: keyStore)
        let clock = SystemGitHubClock()
        // Shared by LocalBiometryAuthorizer and GrantsModel.allow.
        let approvalGate = ApprovalStartGate()
        // One ephemeral session (no cookies, no URL cache) shared by every grant's minter; each
        // grant gets its own token cache.
        let session = GitHubAPIClient.makeSession()
        let infisicalAPI = InfisicalAPIClient(session: InfisicalAPIClient.makeSession(), clock: clock)
        // Hosted unit tests never touch the machine's history file.
        let isHostedTest = ChannelHost.isHostedTestProcess(environment: ProcessInfo.processInfo.environment)
        let historyURL = isHostedTest
            ? FileManager.default.temporaryDirectory
                .appendingPathComponent("gate425-history-test-\(ProcessInfo.processInfo.processIdentifier).sqlite")
            : (try? HistoryStore.defaultFileURL())
                ?? FileManager.default.temporaryDirectory.appendingPathComponent("gate425-history-unresolved.sqlite")
        let historyStore = HistoryStore(fileURL: historyURL, clock: SystemHistoryClock())
        // Orphan client-certificate identities left by a crashed process.
        KubernetesIdentityPool.process.sweepStale()
#if DEBUG
        // `-gate425-ui-test-stub` only: no Touch ID and an in-memory KV secret store.
        let localAuthorizer: any Authorizer = UITestStub.authorizer(gate: approvalGate)
            ?? LocalBiometryAuthorizer(gate: approvalGate)
        let kvSecrets: any KVSecretSource = UITestStub.isActive
            ? UITestStub.kvSecrets
            : KeychainKVSecretSource(store: keyStore)
#else
        let localAuthorizer: any Authorizer = LocalBiometryAuthorizer(gate: approvalGate)
        let kvSecrets: any KVSecretSource = KeychainKVSecretSource(store: keyStore)
#endif
        let broker = Broker(
            policy: PolicyLoader.load(from: .main),
            // Touch ID, or the password for a password App. Local biometry waits for Allow on the shared gate before evaluatePolicy.
            authorizer: localAuthorizer,
            keySource: vault,
            makeMinter: { factor in
                let jwtSource: any AppJWTSource = factor == .password ? PasswordAppJWTSource(vault: vault) : vault
                return GitHubProvider(jwtSource: jwtSource, session: session, cache: GitHubTokenCache(clock: clock))
            },
            audit: FanoutAuditSink(sinks: [
                UnifiedLogAuditSink(),
                HistoryAuditSink(store: historyStore),
            ]),
            clock: clock,
            ttlRange: { GrantTTLRange.load(from: .standard) },
            infisicalIdentities: { InfisicalIdentityStore().identities() },
            infisicalSecrets: KeychainInfisicalSecretSource(store: keyStore),
            makeInfisicalMinter: { credential in
                InfisicalTokenMinter(credential: credential, client: infisicalAPI, clock: clock)
            },
            infisicalAPI: infisicalAPI,
            kubernetesClusters: { KubernetesClusterStore().clusters() },
            kubernetesSecrets: KeychainKubernetesSecretSource(store: keyStore),
            makeKubernetesMinter: { credential, recordID, grantEndsAt in
                KubernetesTokenMinter(
                    credential: credential,
                    client: KubernetesAPIClient.make(
                        clock: clock,
                        recordID: recordID,
                        pool: KubernetesIdentityPool.process
                    ),
                    clock: clock,
                    grantEndsAt: grantEndsAt
                )
            },
            r2Profiles: { R2ProfileStore().profiles() },
            r2Secrets: KeychainR2SecretSource(store: keyStore),
            makeR2Minter: { credential, grantEndsAt in
                R2CredentialMinter(credential: credential, clock: clock, grantEndsAt: grantEndsAt)
            },
            r2Minutes: {
                R2CredentialMinutes.load(
                    from: .standard,
                    policyCeiling: PolicyLoader.load(from: .main).grant.maxR2TTLMinutes
                )
            },
            kvSources: { KVSourceStore().sources() },
            kvSecrets: kvSecrets,
            historyRefusals: StoreHistoryRefusalSink(store: historyStore),
            highRiskSeconds: {
                HighRiskGrantDuration.loadSeconds(
                    from: .standard,
                    policyCeilingSeconds: PolicyLoader.load(from: .main).grant.maxTTLSeconds
                )
            }
        )
        let relayClientHost = RelayClientHost.live()
        self.vault = vault
        self.broker = broker
        self.grantsModel = GrantsModel(broker: broker, approvalGate: approvalGate)
        self.relayHost = GateRelayHost.live(broker: broker)
        self.relayClientHost = relayClientHost
        self.channelHost = ChannelHost(handler: TokenFileDeliveryHandler(
            inner: ModeAwareRequestHandler(
                gateHandler: BrokerRequestHandler(broker: broker),
                relayHandler: RelayRequestHandler(
                    gateway: CoordinatorRelayGateway(coordinator: relayClientHost.coordinatorForGateway)
                ),
                mode: { AppModeSetting.load() }
            ),
            folders: TokenFolderStore()
        ))
        self.historyStore = historyStore
        super.init()
    }

    /// Before any window shows: menu-bar-only (`.accessory`) unless the owner opted into the Dock.
    func applicationWillFinishLaunching(_ notification: Notification) {
        applyShowInDock(ShowInDockSetting.load(), persist: false)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let historyStore = self.historyStore
        Task {
            if await historyStore.open() {
                await MainActor.run {
                    self.historyPurgeTask = HistoryPurgeLoop.start(store: historyStore)
                }
            }
        }
        channelHost.startIfNeeded()
        // Hosted unit tests never purge the machine's token folder or ask for one.
        if !ChannelHost.isHostedTestProcess(environment: ProcessInfo.processInfo.environment) {
            tokenPurgeTask = TokenPurgeLoop.start(folders: TokenFolderStore())
            showTokenFolderPrompt()
        }
        applyMode(AppModeSetting.load(), persist: false)
        let grantsModel = self.grantsModel
        let presenter = self.mainWindowPresenter
        grantsModel.onAttentionNeeded = { presenter.show() }
        Task { await grantsModel.start() }
#if DEBUG
        UITestStub.seedPendingHighRiskRequest(broker: broker)
#endif
    }

    /// After this launch pass, so the window lands above the main window.
    private func showTokenFolderPrompt() {
#if DEBUG
        guard !UITestStub.hidesTokenFolderPrompt else { return }
#endif
        Task { tokenFolderPrompt.showIfNeeded() }
    }

    /// Applies Dock visibility via `setActivationPolicy`. Persists unless `persist` is false (launch).
    func applyShowInDock(_ showInDock: Bool, persist: Bool = true) {
        if persist { ShowInDockSetting.save(showInDock) }
        NSApp.setActivationPolicy(ShowInDockSetting.activationPolicy(showInDock: showInDock))
    }

    func applicationWillTerminate(_ notification: Notification) {
        RecoveryKeyPasteboard.clearPending()
        tokenFolderPrompt.applicationWillTerminate()
        historyPurgeTask?.cancel()
        historyPurgeTask = nil
        tokenPurgeTask?.cancel()
        tokenPurgeTask = nil
        let historyStore = self.historyStore
        Task { await historyStore.close() }
        channelHost.stop()
        relayHost.stop()
        relayClientHost.stop()
    }

    /// Switches gate vs relay hosts without relaunch. Stops the host that is
    /// not needed and starts the other; persists the mode unless `persist` is false (launch).
    /// Mixed mode is a relay client and does not listen for relay Macs. Leaving it ends local
    /// grants and denies waiting requests.
    func applyMode(_ mode: AppMode, persist: Bool = true) {
        let previous = AppModeSetting.load()
        if persist { AppModeSetting.save(mode) }
        if AppMode.switchEndsLocalGrants(from: previous, to: mode) {
            let broker = self.broker
            Task { await broker.endAllAndDenyPending() }
        }
        switch mode {
        case .gate:
            relayClientHost.stop()
            relayHost.start()
        case .relay, .mixed:
            relayHost.stop()
            relayClientHost.start()
        }
    }

    /// Imports a GitHub App key from Settings and returns that App's record. `pem` is zeroed on
    /// return. Which App: `replacing` (that App's key and App ID are replaced), else the App
    /// with this App ID (a key rotation), else a new App at the end of the list.
    ///
    /// The owner confirms with Touch ID (fresh context, biometrics only) and the key goes into the
    /// biometric keychain item. A Mac without Touch ID throws `VaultError.noBiometry`, unless
    /// password approval is on: then the password confirms and the item is a `password` one.
    ///
    /// Also throws `VaultError.cancelled` (refused), `GitHubAppListError` (unknown App, App ID of
    /// another App) and the vault's validation errors. GitHub grants
    /// end after a successful import: it dropped the loaded keys. Infisical grants stay.
    @discardableResult
    func importGitHubAppKey(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID? = nil
    ) async throws -> GitHubAppRecord {
        let broker = self.broker
        let importer = GitHubKeyImporter(
            vault: vault,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: { await Self.confirmImportWithTouchID() },
            endAllGrants: { await broker.endGitHubGrants() },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: { await Self.confirmImportWithPassword() }
        )
        let record = try await importer.importKey(pem: pem, appID: appID, alias: alias, replacing: replacing)
        // New or rotated key: drop any Check tied to the previous fingerprint.
        if let replacing {
            checkStore.remove(id: replacing)
        }
        checkStore.remove(id: record.id)
        return record
    }

    /// Removes an App and its keychain item (`Vault.removeApp`), then ends GitHub grants (a grant
    /// may have resolved its owner to this App). Infisical grants stay. Renaming needs no grant change:
    /// `vault.renameApp(id:alias:)`.
    func removeGitHubApp(id: GitHubAppRecord.ID) async throws {
        try await vault.removeApp(id: id)
        checkStore.remove(id: id)
        if let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() {
            GitHubAppAvatarStore(directory: directory).remove(id)
        }
        await broker.endGitHubGrants()
    }

    /// Settings Check: Touch ID, JWT, `GET /app`, installations, mint+revoke a test token.
    /// Keys leave memory afterwards when no GitHub grant holds them. An Infisical grant does not.
    /// Records a Check only while its App and signing key are current.
    func checkGitHubApp(id: GitHubAppRecord.ID) async -> GitHubAppCheckReport? {
        let client = GitHubAPIClient(session: GitHubAPIClient.makeSession())
        let broker = self.broker
        let vault = self.vault
        var factor: VaultAtRestMode? = .biometric
        if let app = await vault.apps().first(where: { $0.id == id }) {
            factor = await vault.approvalFactor(appID: app.appID)
        }
        let confirmed = factor
        guard let report = await GitHubAppCheck.run(
            id: id,
            vault: vault,
            client: client,
            factor: factor,
            // Key lives in GitHubAppCheck; wrap here so the system sheet is localized.
            confirm: {
                guard let confirmed else { return nil }
                return await Self.confirm(reason: String(localized: "Check GitHub App in gate425"), factor: confirmed)
            },
            hasLiveGrant: { await broker.hasLiveGitHubGrant() }
        ) else { return nil }
        return checkStore.record(report, matching: VaultConfigStore().apps())
    }

    private static func confirmImportWithTouchID() async -> VaultAuthorization? {
        await confirm(reason: String(localized: "import the GitHub App key into Gate425"), factor: .biometric)
    }

    private static func confirmImportWithPassword() async -> VaultAuthorization? {
        await confirm(reason: String(localized: "import the GitHub App key into Gate425"), factor: .password)
    }
}
