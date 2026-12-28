import Foundation

/// Imports a Kubernetes cluster kubeconfig into gate425.
/// Touch ID only, same ACL path as `InfisicalIdentityImporter`. Nothing is written before
/// Touch ID confirms. Before Touch ID, a live TokenRequest proves the named Namespace /
/// ServiceAccount exists and the master can mint for it; failure does not save.
/// User material from the kubeconfig is wiped on every failure path and after a successful
/// store. A replace keeps the record id, overwrites the keychain item, then ends that
/// cluster's grants; a new import ends none. Remove deletes the record and keychain item
/// first, then ends grants.
@MainActor
struct KubernetesClusterImporter {
    let secretSource: any KubernetesSecretSource
    let clusterStore: KubernetesClusterStore
    let biometryAvailable: () -> Bool
    /// Touch ID on this Mac (fresh context, biometrics only); `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    /// Called after a successful replace or remove. AppDelegate wires this to
    /// `broker.endGrants(forKubernetesCluster:)`.
    let endClusterGrants: (UUID) async -> Void
    /// Live TokenRequest for the agent token target before keychain write.
    let verifyTokenTarget: (KubernetesCredential) async throws -> Void
    var now: () -> Date = Date.init
    var readFile: (String) throws -> Data = { try Data(contentsOf: URL(fileURLWithPath: $0)) }
    /// The "Allow password approval" switch, read only when biometry is unavailable.
    var passwordApproval: () -> Bool = { false }
    /// The password sheet; `nil` when cancelled or failed.
    var confirmWithPassword: () async -> VaultAuthorization? = { nil }

    private var confirmation: SettingsConfirmation {
        SettingsConfirmation(
            protection: ApprovalProtection(biometry: biometryAvailable(), passwordApproval: passwordApproval()),
            confirmWithBiometry: confirmWithBiometry,
            confirmWithPassword: confirmWithPassword
        )
    }

    static var confirmationTitle: String {
        String(localized: "Import Kubernetes cluster into gate425")
    }

    /// Parses the kubeconfig (optional context override), resolves alias / namespace /
    /// ServiceAccount, verifies TokenRequest against the cluster, confirms with Touch ID,
    /// stores the credential blob, upserts the display record. `replacing` keeps that id;
    /// otherwise a new UUID.
    @discardableResult
    func importCluster(
        kubeconfigText: String,
        contextName: String? = nil,
        namespace: String,
        serviceAccount: String,
        alias: String?,
        replacing: KubernetesClusterRecord.ID? = nil
    ) async throws -> KubernetesClusterRecord {
        let parsed = try KubernetesKubeconfig.parse(
            kubeconfigText,
            contextName: contextName,
            readFile: readFile
        )

        let credential: KubernetesCredential
        do {
            let resolvedAlias = try Self.resolveAlias(alias, contextName: parsed.contextName)
            let master: KubernetesCredential.Master
            switch parsed.user {
            case .clientCertificate(let certificatePEM, let keyPEM):
                master = .clientCertificate(certificatePEM: certificatePEM, keyPEM: keyPEM)
            case .bearer(let token):
                master = .bearer(token)
            }
            credential = try KubernetesCredential(
                server: parsed.server,
                caPEM: parsed.caPEM,
                namespace: namespace,
                serviceAccount: serviceAccount,
                alias: resolvedAlias,
                master: master
            )
        } catch {
            Self.wipeUser(parsed.user)
            throw error
        }

        let id: UUID
        if let replacing {
            guard clusterStore.clusters().contains(where: { $0.id == replacing }) else {
                credential.wipeSecret()
                throw VaultError.notConfigured
            }
            id = replacing
        } else {
            id = UUID()
        }

        do {
            try await verifyTokenTarget(credential)
        } catch {
            credential.wipeSecret()
            throw error
        }

        let previous = clusterStore.clusters().first { $0.id == id }
        let mode: VaultAtRestMode
        let authorization: VaultAuthorization
        do {
            (mode, authorization) = try await confirmation.forImport(replacing: previous?.atRestMode)
        } catch {
            credential.wipeSecret()
            throw error
        }

        let record = KubernetesClusterRecord(
            id: id,
            alias: credential.alias,
            serverHost: credential.server.serverHost,
            namespace: credential.namespace,
            serviceAccount: credential.serviceAccount,
            keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
            importedAt: now(),
            atRestMode: mode
        )

        do {
            defer { authorization.invalidate() }
            if replacing == nil {
                try confirmation.storeNew(mode) {
                    try secretSource.store(credential, for: record, authorization: nil)
                } readBack: {
                    try secretSource.load(for: record, authorization: authorization).wipeSecret()
                } remove: {
                    try secretSource.remove(for: record)
                }
            } else {
                try secretSource.store(credential, for: record, authorization: authorization)
            }
        } catch {
            credential.wipeSecret()
            throw error
        }
        credential.wipeSecret()
        clusterStore.upsert(record)

        if replacing != nil {
            await endClusterGrants(id)
        }
        return record
    }

    /// Deletes the display record and the keychain item, then ends that cluster's grants.
    /// Delete runs first: an issue already past Touch ID and waiting on the key queue re-reads
    /// the cluster list immediately before load and inserts nothing once the record is gone.
    /// `endClusterGrants` still runs when keychain removal throws, so a minter already built is revoked.
    func remove(id: UUID) async throws {
        guard let record = clusterStore.clusters().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        do {
            try secretSource.remove(for: record)
            clusterStore.remove(id: id)
        } catch {
            await endClusterGrants(id)
            throw error
        }
        await endClusterGrants(id)
    }

    static var renameConfirmationTitle: String {
        String(localized: "Rename Kubernetes cluster in gate425")
    }

    /// Changes the cluster's alias under one Touch ID, keeping the stored kubeconfig material
    /// Order: normalize and check, Touch ID, read the blob with that context, write the
    /// blob back with the new alias, then the display record (only after the blob). The broker
    /// compares the blob's alias to the one the sheet showed, so both must move together. The
    /// alias is required, as at import. The same alias as now is a no-op without Touch ID.
    /// Live grants stay.
    @discardableResult
    func rename(id: KubernetesClusterRecord.ID, alias: String) async throws -> KubernetesClusterRecord {
        guard let normalized = try VaultConfig.normalizedAlias(alias) else {
            throw KubernetesCredential.ValidationError.emptyAlias
        }
        let first = try renameCheck(id: id, alias: normalized)
        if !first.changes { return first.record }
        let authorization = try await confirmation.forItem(first.record.atRestMode)
        defer { authorization.invalidate() }
        // The list may have changed while the sheet was up; check again against the current one.
        let (current, changes) = try renameCheck(id: id, alias: normalized)
        if !changes { return current }

        let loaded = try secretSource.load(for: current, authorization: authorization)
        defer { loaded.wipeSecret() }
        let renamed = try loaded.withAlias(normalized)
        try secretSource.store(renamed, for: current, authorization: authorization)

        var updated = current
        updated.alias = normalized
        clusterStore.upsert(updated)
        return updated
    }

    /// The record to rename and whether `normalized` differs from its alias. Refuses an unknown
    /// id and a name another cluster already answers to.
    private func renameCheck(
        id: KubernetesClusterRecord.ID,
        alias normalized: String
    ) throws -> (record: KubernetesClusterRecord, changes: Bool) {
        let list = clusterStore.clusters()
        guard let record = list.first(where: { $0.id == id }) else { throw VaultError.notConfigured }
        if normalized == record.alias { return (record, false) }
        let others = list.filter { $0.id != id }.map { (id: $0.id, displayName: $0.displayName) }
        guard !CredentialRenameError.collides(normalized, with: others) else {
            throw CredentialRenameError.aliasInUse
        }
        return (record, true)
    }

    /// Default alias is the kubeconfig context name through `VaultConfig.normalizedAlias`.
    /// When that fails or the field is empty, the owner must type a valid alias.
    static func resolveAlias(_ raw: String?, contextName: String) throws -> String {
        if let explicit = try VaultConfig.normalizedAlias(raw) {
            return explicit
        }
        if let fromContext = try VaultConfig.normalizedAlias(contextName) {
            return fromContext
        }
        throw KubernetesCredential.ValidationError.emptyAlias
    }

    /// Suggested alias for the import sheet after a context is chosen.
    static func suggestedAlias(for contextName: String) -> String {
        (try? VaultConfig.normalizedAlias(contextName)) ?? ""
    }

    /// Wipes key/token material from a parsed user. Used by Settings after a probe parse.
    nonisolated static func wipeUser(_ user: KubernetesKubeconfigImport.UserMaterial) {
        switch user {
        case .clientCertificate(_, let keyPEM): keyPEM.wipe()
        case .bearer(let token): token.wipe()
        }
    }
}
