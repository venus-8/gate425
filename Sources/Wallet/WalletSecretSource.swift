import Foundation

/// Keychain-backed storage for wallet mnemonic blobs. Same biometric ACL as R2.
protocol WalletSecretSource: Sendable {
    func store(_ credential: WalletCredential, for record: WalletRecord, authorization: VaultAuthorization?) throws
    func load(for record: WalletRecord, authorization: VaultAuthorization) throws -> WalletCredential
    func remove(for record: WalletRecord) throws
}

struct KeychainWalletSecretSource: WalletSecretSource {
    let store: any KeyStore

    init(store: any KeyStore) {
        self.store = store
    }

    func store(_ credential: WalletCredential, for record: WalletRecord, authorization: VaultAuthorization? = nil) throws {
        let blob = try credential.serialize()
        defer { blob.wipe() }
        try store.store(pkcs1DER: blob, account: record.keychainAccount, authorization: authorization)
    }

    func load(for record: WalletRecord, authorization: VaultAuthorization) throws -> WalletCredential {
        let blob = try store.load(account: record.keychainAccount, authorization: authorization)
        defer { blob.wipe() }
        return try WalletCredential.deserialize(blob)
    }

    func remove(for record: WalletRecord) throws {
        try store.delete(account: record.keychainAccount)
    }
}
