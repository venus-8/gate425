import Foundation

/// Keychain-backed storage for R2 credential blobs. Same `KeyStore` service, biometric ACL and
/// data-protection keychain as an Infisical identity. Account =
/// `record.keychainAccount` (`r2-profile.<uuid>`).
protocol R2SecretSource: Sendable {
    func store(_ credential: R2Credential, for record: R2ProfileRecord, authorization: VaultAuthorization?) throws
    /// Reads with `authorization`'s already-evaluated `LAContext` (`interactionNotAllowed`).
    func load(for record: R2ProfileRecord, authorization: VaultAuthorization) throws -> R2Credential
    func remove(for record: R2ProfileRecord) throws
}

/// Live store over `KeyStore` / `KeychainKeyStore`. The blob is arbitrary `SecretBytes`; the
/// `pkcs1DER` parameter name on `KeyStore` is historical for GitHub keys.
struct KeychainR2SecretSource: R2SecretSource {
    let store: any KeyStore

    init(store: any KeyStore) {
        self.store = store
    }

    func store(_ credential: R2Credential, for record: R2ProfileRecord, authorization: VaultAuthorization? = nil) throws {
        let blob = try credential.serialize()
        defer { blob.wipe() }
        try store.write(
            blob, account: record.keychainAccount, protection: record.atRestMode, authorization: authorization
        )
    }

    func load(for record: R2ProfileRecord, authorization: VaultAuthorization) throws -> R2Credential {
        let blob = try store.load(account: record.keychainAccount, authorization: authorization)
        defer { blob.wipe() }
        return try R2Credential.deserialize(blob)
    }

    func remove(for record: R2ProfileRecord) throws {
        try store.delete(account: record.keychainAccount)
    }
}
