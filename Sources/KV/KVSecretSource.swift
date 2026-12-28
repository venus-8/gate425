import Foundation

/// Keychain-backed storage for KV credential blobs. Same `KeyStore` service
/// (`app.gate425.vault`), biometric ACL and data-protection keychain as GitHub App keys and
/// Infisical credentials; account = `record.keychainAccount` (`kv-source.<uuid>`).
protocol KVSecretSource: Sendable {
    func store(_ credential: KVCredential, for record: KVSourceRecord, authorization: VaultAuthorization?) throws
    /// Reads with `authorization`'s already-evaluated `LAContext` (`authorizationRequired` when it
    /// does not satisfy the item's ACL), exactly like a GitHub key load.
    func load(for record: KVSourceRecord, authorization: VaultAuthorization) throws -> KVCredential
    /// Succeeds when nothing is stored.
    func remove(for record: KVSourceRecord) throws
}

/// Live store over `KeyStore` / `KeychainKeyStore`. The blob is arbitrary `SecretBytes`; the
/// `pkcs1DER` parameter name on `KeyStore` is historical for GitHub keys.
struct KeychainKVSecretSource: KVSecretSource {
    let store: any KeyStore

    init(store: any KeyStore) {
        self.store = store
    }

    func store(_ credential: KVCredential, for record: KVSourceRecord, authorization: VaultAuthorization? = nil) throws {
        let blob = try credential.serialize()
        defer { blob.wipe() }
        try store.write(
            blob, account: record.keychainAccount, protection: record.atRestMode, authorization: authorization
        )
    }

    func load(for record: KVSourceRecord, authorization: VaultAuthorization) throws -> KVCredential {
        let blob = try store.load(account: record.keychainAccount, authorization: authorization)
        defer { blob.wipe() }
        return try KVCredential.deserialize(blob)
    }

    func remove(for record: KVSourceRecord) throws {
        try store.delete(account: record.keychainAccount)
    }
}
