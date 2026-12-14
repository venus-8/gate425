import Foundation

/// Test-wallet Settings surface. Removing or replacing a wallet ends only that wallet's grants.
extension Gate425AppDelegate {
    func wallets() -> [WalletRecord] {
        WalletBuild.enabled ? WalletStore(defaults: .standard).wallets() : []
    }

#if !GATE425_STORE
    @discardableResult
    func importWallet(
        alias: String,
        phrase: String,
        replacing: WalletRecord.ID? = nil
    ) async throws -> WalletRecord {
        let walletStore = WalletStore(defaults: .standard)
        let secretSource = KeychainWalletSecretSource(store: KeychainKeyStore())
        let broker = self.broker
        let importer = WalletImporter(
            secretSource: secretSource,
            walletStore: walletStore,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: WalletImporter.confirmationTitle)
            },
            endWalletGrants: {
                if let replacing {
                    await broker.endGrants(forWallet: replacing)
                }
            }
        )
        return try await importer.importWallet(
            alias: alias,
            phrase: phrase,
            replacing: replacing
        )
    }

    @discardableResult
    func renameWallet(_ id: WalletRecord.ID, alias: String) async throws -> WalletRecord {
        let importer = WalletImporter(
            secretSource: KeychainWalletSecretSource(store: KeychainKeyStore()),
            walletStore: WalletStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: WalletImporter.renameConfirmationTitle)
            },
            endWalletGrants: {}
        )
        return try await importer.renameWallet(id: id, alias: alias)
    }

    func removeWallet(_ id: WalletRecord.ID) async throws {
        try await Self.removeWallet(id, defaults: .standard, store: KeychainKeyStore()) {
            await broker.endGrants(forWallet: id)
        }
    }

    static func removeWallet(
        _ id: UUID, defaults: UserDefaults, store: any KeyStore, endGrants: () async -> Void
    ) async throws {
        let walletStore = WalletStore(defaults: defaults)
        guard let record = walletStore.wallets().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let secretSource = KeychainWalletSecretSource(store: store)
        do {
            try secretSource.remove(for: record)
            walletStore.remove(id: id)
        } catch {
            await endGrants()
            throw error
        }
        await endGrants()
    }
#endif
}
