import AppKit
import LocalAuthentication

/// Composition root and launch hook. The agent channel starts in `applicationDidFinishLaunching`,
/// so it serves whether or not a window is open; `ChannelHost` still refuses to serve under a
/// hosted test process.
///
/// The UI binds to `grantsModel`, `phoneHost` and `importGitHubAppKey`; it never reaches the vault
/// or the broker directly for a key import.
@MainActor
final class Gate425AppDelegate: NSObject, NSApplicationDelegate {
    let vault: Vault
    let broker: Broker
    let grantsModel: GrantsModel
    /// Brings the main window forward for an approval sheet.
    let mainWindowPresenter = MainWindowPresenter()
    /// Pairing with the owner's iPhone and phone approval. Advertises
    /// only once a phone is paired. `phoneHost.bindingCode` is the code to show while a phone
    /// request is out.
    let phoneHost: PhoneApprovalHost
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

    override init() {
        let keyStore = KeychainKeyStore()
        let vault = Vault(store: keyStore)
        let phoneHost = PhoneApprovalHost.live()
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
        KubernetesImportedIdentity.sweepAbandonedFiles()
#if GATE425_STORE
        let walletSecrets: (any WalletSecretSource)? = nil
        let walletMinter: Broker.WalletMinterFactory? = nil
#else
        let walletSecrets: (any WalletSecretSource)? = KeychainWalletSecretSource(store: keyStore)
        let walletMinter: Broker.WalletMinterFactory? = { WalletMinter(credential: $0, grantEndsAt: $1) }
#endif
        let broker = Broker(
            policy: PolicyLoader.load(from: .main),
            // Shipping legs are Touch ID only; phone deferred. Local biometry waits
            // for Allow on the shared gate before evaluatePolicy.
            authorizer: FirstOfAuthorizer(legs: MacAuthorizer.legs(
                local: LocalBiometryAuthorizer(gate: approvalGate),
                phone: PhoneAuthorizer(phone: phoneHost, keys: vault)
            )),
            keySource: vault,
            makeMinter: {
                GitHubProvider(jwtSource: vault, session: session, cache: GitHubTokenCache(clock: clock))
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
            wallets: { WalletBuild.enabled ? WalletStore().wallets() : [] },
            walletSecrets: walletSecrets,
            makeWalletMinter: walletMinter,
            kvSources: { KVSourceStore().sources() },
            kvSecrets: KeychainKVSecretSource(store: keyStore),
            historyRefusals: StoreHistoryRefusalSink(store: historyStore)
        )
        let relayClientHost = RelayClientHost.live()
        self.vault = vault
        self.broker = broker
        self.grantsModel = GrantsModel(broker: broker, approvalGate: approvalGate)
        self.phoneHost = phoneHost
        self.relayHost = GateRelayHost.live(broker: broker)
        self.relayClientHost = relayClientHost
        self.channelHost = ChannelHost(handler: ModeAwareRequestHandler(
            gateHandler: BrokerRequestHandler(broker: broker),
            relayHandler: RelayRequestHandler(
                gateway: CoordinatorRelayGateway(coordinator: relayClientHost.coordinatorForGateway)
            ),
            mode: { AppModeSetting.load() }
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
        if MacAuthorizer.phoneLegEnabled {
            phoneHost.start()
        }
        applyMode(AppModeSetting.load(), persist: false)
        let grantsModel = self.grantsModel
        let presenter = self.mainWindowPresenter
        grantsModel.onAttentionNeeded = { presenter.show() }
        Task { await grantsModel.start() }
    }

    /// Applies Dock visibility via `setActivationPolicy`. Persists unless `persist` is false (launch).
    func applyShowInDock(_ showInDock: Bool, persist: Bool = true) {
        if persist { ShowInDockSetting.save(showInDock) }
        NSApp.setActivationPolicy(ShowInDockSetting.activationPolicy(showInDock: showInDock))
    }

    func applicationWillTerminate(_ notification: Notification) {
        historyPurgeTask?.cancel()
        historyPurgeTask = nil
        let historyStore = self.historyStore
        Task { await historyStore.close() }
        channelHost.stop()
        phoneHost.stop()
        relayHost.stop()
        relayClientHost.stop()
    }

    /// Switches gate vs relay hosts without relaunch. Stops the host that is
    /// not needed and starts the other; persists the mode unless `persist` is false (launch).
    func applyMode(_ mode: AppMode, persist: Bool = true) {
        if persist { AppModeSetting.save(mode) }
        switch mode {
        case .gate:
            relayClientHost.stop()
            relayHost.start()
        case .relay:
            relayHost.stop()
            relayClientHost.start()
        }
    }

    /// Imports a GitHub App key from Settings and returns that App's record. `pem` is zeroed on
    /// return. Which App: `replacing` (that App's key and App ID are replaced), else the App
    /// with this App ID (a key rotation), else a new App at the end of the list.
    ///
    /// - Touch ID available: the owner confirms with Touch ID (fresh context, biometrics only) and
    ///   the key goes into the biometric keychain item.
    /// - Else a paired phone that can hold a seal: the owner confirms on the phone, and the key is
    ///   stored phone-sealed (only that phone, after Face ID, opens it).
    /// - Else `VaultError.noBiometry`: the UI tells the owner to pair an iPhone first.
    ///
    /// Also throws `VaultError.cancelled` (refused), `GitHubKeyImportError` (phone not reachable,
    /// timed out), `PhoneApprovalHost.EnrollError`, `GitHubAppListError` (unknown App, App ID of
    /// another App, a second phone-sealed App) and the vault's validation errors. GitHub grants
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
            phone: phoneHost,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: { await Self.confirmImportWithTouchID() },
            endAllGrants: { await broker.endGitHubGrants() }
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
    /// may have resolved its owner to this App) and, when no App is phone-sealed any more, the
    /// phone's records of the seal K. Infisical grants stay. Renaming needs no grant change:
    /// `vault.renameApp(id:alias:)`.
    func removeGitHubApp(id: GitHubAppRecord.ID) async throws {
        try await vault.removeApp(id: id)
        checkStore.remove(id: id)
        if let directory = try? GitHubAppAvatarStore.applicationSupportDirectory() {
            GitHubAppAvatarStore(directory: directory).remove(id)
        }
        await broker.endGitHubGrants()
        if await !vault.hasPhoneSealedApp {
            phoneHost.removeSecret(id: PhoneSealedSecret.id)
        }
    }

    /// Settings Check: Touch ID, JWT, `GET /app`, installations, mint+revoke a test token.
    /// Keys leave memory afterwards when no GitHub grant holds them. An Infisical grant does not.
    /// Phone-sealed Apps short-circuit.
    /// Records a Check only while its App and signing key are current.
    func checkGitHubApp(id: GitHubAppRecord.ID) async -> GitHubAppCheckReport? {
        let client = GitHubAPIClient(session: GitHubAPIClient.makeSession())
        let broker = self.broker
        guard let report = await GitHubAppCheck.run(
            id: id,
            vault: vault,
            client: client,
            // Key lives in GitHubAppCheck; wrap here so the Touch ID sheet is localized.
            confirm: { await Self.confirmWithTouchID(reason: String(localized: "Check GitHub App in gate425")) },
            hasLiveGrant: { await broker.hasLiveGitHubGrant() }
        ) else { return nil }
        return checkStore.record(report, matching: VaultConfigStore().apps())
    }

    /// A fresh biometrics-only context evaluated for the import; `nil` when refused or unavailable.
    private static func confirmImportWithTouchID() async -> VaultAuthorization? {
        await confirmWithTouchID(reason: String(localized: "import the GitHub App key into Gate425"))
    }

    /// Fresh biometrics-only `LAContext`; `nil` when refused or unavailable.
    private static func confirmWithTouchID(reason: String) async -> VaultAuthorization? {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        let authorization = VaultAuthorization(context: context)
        let approved = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            authorization.context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            ) { success, _ in
                continuation.resume(returning: success)
            }
        }
        guard approved else {
            authorization.invalidate()
            return nil
        }
        return authorization
    }
}
