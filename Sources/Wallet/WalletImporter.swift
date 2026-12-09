import Foundation
import P256K

/// Imports a BIP-39 test wallet (12 or 24 English words). Touch ID only. Nothing written before
/// confirmation. Phrase wiped on every exit path. No MCP import.
@MainActor
struct WalletImporter {
    let secretSource: any WalletSecretSource
    let walletStore: WalletStore
    let biometryAvailable: () -> Bool
    let confirmWithBiometry: () async -> VaultAuthorization?
    let endWalletGrants: () async -> Void
    var now: () -> Date = Date.init

    static var confirmationTitle: String {
        String(localized: "Import test wallet into gate425")
    }

    static var renameConfirmationTitle: String {
        String(localized: "Rename test wallet in gate425")
    }

    /// Validates 12 or 24 English BIP-39 words, derives account 0, stores under Touch ID.
    @discardableResult
    func importWallet(
        alias: String,
        phrase: String,
        replacing: WalletRecord.ID? = nil
    ) async throws -> WalletRecord {
        let words = BIP39.normalize(phrase)
        guard words.count == 12 || words.count == 24 else {
            throw WalletCredential.ValidationError.invalidMnemonic
        }
        let seed: SecretBytes
        do {
            seed = try BIP39.seed(phrase: words.joined(separator: " "))
        } catch {
            throw WalletCredential.ValidationError.invalidMnemonic
        }
        let address: String
        do {
            let key = try BIP32.ethereumAccount(seed: seed, index: 0)
            address = try EthereumAddress.from(privateKey: key)
        } catch {
            seed.wipe()
            throw error
        }
        seed.wipe()

        var phraseData = Data(words.joined(separator: " ").utf8)
        let mnemonic = SecretBytes.consuming(&phraseData)
        let credential: WalletCredential
        do {
            credential = try WalletCredential(mnemonic: mnemonic, alias: alias, address: address)
        } catch {
            mnemonic.wipe()
            throw error
        }

        let id: UUID
        if let replacing {
            guard walletStore.wallets().contains(where: { $0.id == replacing }) else {
                credential.wipeSecret()
                throw VaultError.notConfigured
            }
            id = replacing
        } else {
            id = UUID()
        }

        try ensureAliasAvailable(credential.alias, except: id)

        guard biometryAvailable() else {
            credential.wipeSecret()
            throw VaultError.noBiometry
        }
        guard let authorization = await confirmWithBiometry() else {
            credential.wipeSecret()
            throw VaultError.cancelled
        }
        authorization.invalidate()

        let record = WalletRecord(
            id: id,
            alias: credential.alias,
            address: credential.address,
            keychainAccount: WalletRecord.keychainAccount(for: id),
            importedAt: now()
        )

        do {
            try secretSource.store(credential, for: record)
        } catch {
            credential.wipeSecret()
            throw error
        }
        credential.wipeSecret()
        walletStore.upsert(record)

        if replacing != nil {
            await endWalletGrants()
        }
        return record
    }

    @discardableResult
    func renameWallet(id: WalletRecord.ID, alias: String) async throws -> WalletRecord {
        let normalized: String
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else {
                throw WalletCredential.ValidationError.emptyAlias
            }
            normalized = value
        } catch {
            throw error
        }
        guard var record = walletStore.wallets().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        if record.alias == normalized { return record }
        try ensureAliasAvailable(normalized, except: id)

        guard biometryAvailable() else { throw VaultError.noBiometry }
        guard let authorization = await confirmWithBiometry() else { throw VaultError.cancelled }
        let loaded: WalletCredential
        do {
            loaded = try secretSource.load(for: record, authorization: authorization)
        } catch {
            authorization.invalidate()
            throw error
        }
        authorization.invalidate()
        let updated: WalletCredential
        do {
            updated = try loaded.withAlias(normalized)
        } catch {
            loaded.wipeSecret()
            throw error
        }
        do {
            try secretSource.store(updated, for: record)
        } catch {
            updated.wipeSecret()
            throw error
        }
        updated.wipeSecret()
        record.alias = normalized
        walletStore.upsert(record)
        return record
    }

    private func ensureAliasAvailable(_ alias: String, except id: UUID) throws {
        let needle = alias.lowercased()
        for other in walletStore.wallets() where other.id != id {
            if other.alias.lowercased() == needle || other.id.uuidString.lowercased() == needle {
                throw VaultError.invalidConfig
            }
        }
    }
}
