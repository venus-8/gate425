import Foundation

/// Backup surface of Settings › Sources. Builds the service over this Mac's stores and keychain,
/// like the other source extensions. Nothing here is reachable from the agent channel.
extension Gate425AppDelegate {
    func backupService() -> BackupService {
        let broker = self.broker
        var keyStore: any KeyStore = KeychainKeyStore()
        var vault = self.vault
        var defaults = UserDefaults.standard
        var biometryAvailable: () -> Bool = { Biometry.system() }
        var confirm: (String) async -> VaultAuthorization? = { reason in
            await Self.confirmImportWithTouchID(reason: reason)
        }
#if DEBUG
        // `-gate425-ui-test-stub` only: throwaway lists, in-memory keys, no Touch ID.
        if UITestStub.isActive {
            keyStore = UITestStub.keyStore
            vault = UITestStub.vault
            defaults = UITestStub.defaults
            biometryAvailable = { true }
            confirm = { _ in UITestStub.confirmation() }
        }
#endif
        return BackupService(
            keyStore: keyStore,
            vault: vault,
            identityStore: InfisicalIdentityStore(defaults: defaults),
            clusterStore: KubernetesClusterStore(defaults: defaults),
            profileStore: R2ProfileStore(defaults: defaults),
            kvStore: KVSourceStore(defaults: defaults),
            groupStore: SourceGroupSettingsStore(defaults: defaults),
            highRiskIDs: { await broker.highRiskSourceIDs() },
            markHighRisk: { id in _ = await broker.setSourceHighRisk(id, highRisk: true) },
            biometryAvailable: biometryAvailable,
            confirmWithBiometry: confirm,
            endGitHubGrants: { await broker.endGitHubGrants() }
        )
    }
}
