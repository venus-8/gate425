import Foundation

/// Keychain-backed storage for cluster credential blobs. Same `KeyStore` service, biometric
/// ACL and data-protection keychain as an Infisical identity.
/// Account = `record.keychainAccount` (`kubernetes-cluster.<uuid>`).
protocol KubernetesSecretSource: Sendable {
    func store(_ credential: KubernetesCredential, for record: KubernetesClusterRecord, authorization: VaultAuthorization?) throws
    /// Reads with `authorization`'s already-evaluated `LAContext` (`interactionNotAllowed`),
    /// exactly like a GitHub key load.
    func load(for record: KubernetesClusterRecord, authorization: VaultAuthorization) throws -> KubernetesCredential
    func remove(for record: KubernetesClusterRecord) throws
}

/// Live store over `KeyStore` / `KeychainKeyStore`. The blob is arbitrary `SecretBytes`; the
/// `pkcs1DER` parameter name on `KeyStore` is historical for GitHub keys.
struct KeychainKubernetesSecretSource: KubernetesSecretSource {
    let store: any KeyStore

    init(store: any KeyStore) {
        self.store = store
    }

    func store(_ credential: KubernetesCredential, for record: KubernetesClusterRecord, authorization: VaultAuthorization? = nil) throws {
        let blob = try credential.serialize()
        defer { blob.wipe() }
        try store.write(
            blob, account: record.keychainAccount, protection: record.atRestMode, authorization: authorization
        )
    }

    func load(
        for record: KubernetesClusterRecord,
        authorization: VaultAuthorization
    ) throws -> KubernetesCredential {
        let blob = try store.load(account: record.keychainAccount, authorization: authorization)
        defer { blob.wipe() }
        return try KubernetesCredential.deserialize(blob)
    }

    func remove(for record: KubernetesClusterRecord) throws {
        try store.delete(account: record.keychainAccount)
    }
}
