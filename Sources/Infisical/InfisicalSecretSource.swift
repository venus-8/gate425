import Foundation

/// Keychain-backed storage for Infisical credential blobs. Same `KeyStore` service, biometric ACL
/// and data-protection keychain as GitHub App keys. Account =
/// `record.keychainAccount` (`infisical-identity.<uuid>`).
protocol InfisicalSecretSource: Sendable {
    func store(_ credential: InfisicalCredential, for record: InfisicalIdentityRecord, authorization: VaultAuthorization?) throws
    /// Reads with `authorization`'s already-evaluated `LAContext` (`interactionNotAllowed`),
    /// exactly like a GitHub key load.
    func load(for record: InfisicalIdentityRecord, authorization: VaultAuthorization) throws -> InfisicalCredential
    func remove(for record: InfisicalIdentityRecord) throws
}

/// Live store over `KeyStore` / `KeychainKeyStore`. The blob is arbitrary `SecretBytes`; the
/// `pkcs1DER` parameter name on `KeyStore` is historical for GitHub keys.
struct KeychainInfisicalSecretSource: InfisicalSecretSource {
    let store: any KeyStore

    init(store: any KeyStore) {
        self.store = store
    }

    func store(_ credential: InfisicalCredential, for record: InfisicalIdentityRecord, authorization: VaultAuthorization? = nil) throws {
        let blob = try credential.serialize()
        defer { blob.wipe() }
        try store.write(
            blob, account: record.keychainAccount, protection: record.atRestMode, authorization: authorization
        )
    }

    func load(for record: InfisicalIdentityRecord, authorization: VaultAuthorization) throws -> InfisicalCredential {
        let blob = try store.load(account: record.keychainAccount, authorization: authorization)
        defer { blob.wipe() }
        return try InfisicalCredential.deserialize(blob)
    }

    func remove(for record: InfisicalIdentityRecord) throws {
        try store.delete(account: record.keychainAccount)
    }
}
