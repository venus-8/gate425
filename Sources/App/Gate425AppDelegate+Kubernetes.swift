import Foundation

/// Kubernetes Settings surface. Builds the cluster store and keychain
/// secret source locally. Removing or replacing a cluster ends that cluster's grants through
/// ``endGrantsForKubernetesCluster(_:)``.
extension Gate425AppDelegate {
    /// Display records for Settings › Kubernetes.
    func kubernetesClusters() -> [KubernetesClusterRecord] {
        KubernetesClusterStore(defaults: .standard).clusters()
    }

    /// Imports (or replaces) a Kubernetes cluster. Confirmed with Touch ID.
    /// Kubeconfig user material is wiped by the importer on every path.
    @discardableResult
    func importKubernetesCluster(
        kubeconfigText: String,
        contextName: String? = nil,
        namespace: String,
        serviceAccount: String,
        alias: String?,
        replacing: KubernetesClusterRecord.ID? = nil
    ) async throws -> KubernetesClusterRecord {
        let clusterStore = KubernetesClusterStore(defaults: .standard)
        let secretSource = KeychainKubernetesSecretSource(store: KeychainKeyStore())
        let importer = KubernetesClusterImporter(
            secretSource: secretSource,
            clusterStore: clusterStore,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: KubernetesClusterImporter.confirmationTitle)
            },
            endClusterGrants: { [weak self] id in
                await self?.endGrantsForKubernetesCluster(id)
            },
            verifyTokenTarget: { credential in
                try await KubernetesImportTargetVerifier.verify(credential)
            },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: KubernetesClusterImporter.confirmationTitle, factor: .password)
            }
        )
        return try await importer.importCluster(
            kubeconfigText: kubeconfigText,
            contextName: contextName,
            namespace: namespace,
            serviceAccount: serviceAccount,
            alias: alias,
            replacing: replacing
        )
    }

    /// Renames a cluster under one Touch ID, keeping its kubeconfig material. Live grants are
    /// not ended.
    @discardableResult
    func renameKubernetesCluster(
        _ id: KubernetesClusterRecord.ID,
        alias: String
    ) async throws -> KubernetesClusterRecord {
        let importer = KubernetesClusterImporter(
            secretSource: KeychainKubernetesSecretSource(store: KeychainKeyStore()),
            clusterStore: KubernetesClusterStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: KubernetesClusterImporter.renameConfirmationTitle)
            },
            endClusterGrants: { _ in },
            verifyTokenTarget: { _ in },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: KubernetesClusterImporter.renameConfirmationTitle, factor: .password)
            }
        )
        return try await importer.rename(id: id, alias: alias)
    }

    /// Removes the display record and the keychain item, then ends that cluster's grants.
    /// Delete runs first (same order as Infisical Remove). No Touch ID — mirrors Infisical.
    func removeKubernetesCluster(_ id: KubernetesClusterRecord.ID) async throws {
        try await Self.removeKubernetesCluster(id, defaults: .standard, store: KeychainKeyStore()) {
            await endGrantsForKubernetesCluster(id)
        }
    }

    static func removeKubernetesCluster(
        _ id: UUID, defaults: UserDefaults, store: any KeyStore, endGrants: () async -> Void
    ) async throws {
        let clusterStore = KubernetesClusterStore(defaults: defaults)
        guard let record = clusterStore.clusters().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let secretSource = KeychainKubernetesSecretSource(store: store)
        do {
            try secretSource.remove(for: record)
            clusterStore.remove(id: id)
        } catch {
            await endGrants()
            throw error
        }
        await endGrants()
    }

    /// Ends live grants for this cluster after Replace or Remove.
    func endGrantsForKubernetesCluster(_ id: UUID) async {
        await broker.endGrants(forKubernetesCluster: id)
    }
}
