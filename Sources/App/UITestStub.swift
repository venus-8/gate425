#if DEBUG
import Foundation
import LocalAuthentication

/// DEBUG-only seams for `Gate425UITests`. Active only when the app is launched with
/// `-gate425-ui-test-stub`: the KV source list lives in a throwaway defaults suite, the KV secrets
/// in memory, and Touch ID confirmation is replaced by an unevaluated context, so a UI test can
/// import and edit a KV source without the keychain or a sensor. The Broker gets
/// `GateOnlyAuthorizer` instead of Touch ID, so the real approval panel can be driven (Deny
/// cancels, Allow serves the in-memory secret) on a machine with no biometry, such as the Tart
/// guest. Nothing here exists in Release.
enum UITestStub {
    static let flag = "-gate425-ui-test-stub"
    /// With `flag`: seeds one high-risk KV source and fires one request for it, so the approval
    /// panel with the caution is on screen. Deny works without Touch ID.
    static let pendingHighRiskFlag = "-gate425-ui-test-pending-high-risk"
    static let seededSourceName = "ui-high-risk-kv"
    /// With `flag`: lets the first-launch token folder window show, which the stub hides.
    static let firstLaunchFlag = "-gate425-ui-test-first-launch"

    static var isActive: Bool { ProcessInfo.processInfo.arguments.contains(flag) }

    static var hidesTokenFolderPrompt: Bool {
        isActive && !ProcessInfo.processInfo.arguments.contains(firstLaunchFlag)
    }

    nonisolated(unsafe) static let defaults: UserDefaults = {
        let suite = "app.gate425.ui-test-stub"
        let defaults = UserDefaults(suiteName: suite) ?? .standard
        defaults.removePersistentDomain(forName: suite)
        return defaults
    }()

    /// The secrets of every stubbed source, as the keychain would hold them.
    static let keyStore = InMemoryKeyStore()
    static let kvSecrets = KeychainKVSecretSource(store: keyStore)
    static let vault = Vault(
        store: keyStore, configStore: VaultConfigStore(defaults: defaults), biometryAvailable: { true }
    )

    /// Where the backup panels start, emptied at launch.
    static let backupDirectory: URL = {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-ui-test-backup", isDirectory: true)
        try? FileManager.default.removeItem(at: directory)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }()

    /// Stands in for Touch ID: a context nobody evaluated, which only the in-memory store accepts.
    static func confirmation() -> VaultAuthorization {
        VaultAuthorization(context: LAContext())
    }

    /// The Broker's local authorizer under the stub: `nil` outside it, so the caller keeps Touch ID.
    static func authorizer(gate: ApprovalStartGate) -> (any Authorizer)? {
        isActive ? GateOnlyAuthorizer(gate: gate) : nil
    }

    @MainActor
    static func kvImporter() -> KVSourceImporter {
        KVSourceImporter(
            secretSource: kvSecrets,
            sourceStore: KVSourceStore(defaults: defaults),
            biometryAvailable: { true },
            confirmWithBiometry: { confirmation() }
        )
    }

    /// Seeds the marked KV source and starts one `kv_env` request for it. The request waits on
    /// the approval sheet; the test denies it.
    @MainActor
    static func seedPendingHighRiskRequest(broker: Broker) {
        guard isActive, ProcessInfo.processInfo.arguments.contains(pendingHighRiskFlag) else { return }
        Task {
            guard let record = try? await kvImporter().importSource(
                name: seededSourceName,
                fields: [(key: "UI_SECRET", value: "not-a-real-secret")]
            ) else { return }
            _ = await broker.setSourceHighRisk(record.id, highRisk: true)
            _ = await broker.kvEnv(
                ValidatedKVEnvArguments(selector: .source(seededSourceName), keys: ["UI_SECRET"]),
                reason: "UI test request",
                peer: AgentPeer(pid: ProcessInfo.processInfo.processIdentifier)
            )
        }
    }
}

/// Stands in for `LocalBiometryAuthorizer` under the UI-test stub: the same wait for the panel's
/// Allow on the shared gate, with no `LAContext` evaluation. Deny and the broker deadline cancel
/// the wait and yield `.denied`. Allow returns an unevaluated context, which only the in-memory
/// key store accepts.
struct GateOnlyAuthorizer: Authorizer {
    let gate: ApprovalStartGate

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        guard !Task.isCancelled else { return .denied }
        let allowed = await gate.waitForAllow(request.id)
        guard allowed, !Task.isCancelled else { return .denied }
        return .verified(VaultAuthorization(context: LAContext()))
    }
}

/// The keychain's behaviour that callers depend on: an insert over an existing account needs an
/// authorization, an absent account is `notConfigured`.
final class InMemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization?) throws {
        let data = pkcs1DER.withUnsafeBytes { Data($0) }
        try lock.withLock {
            guard items[account] == nil || authorization != nil else { throw VaultError.authorizationRequired }
            items[account] = data
        }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        guard let data = lock.withLock({ items[account] }) else { throw VaultError.notConfigured }
        return data.withUnsafeBytes { SecretBytes(copying: $0) }
    }

    func delete(account: String) throws {
        lock.withLock { items[account] = nil }
    }

    func exists(account: String) throws -> Bool {
        lock.withLock { items[account] != nil }
    }
}
#endif
