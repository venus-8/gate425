import Foundation

/// Infisical Settings surface. Builds the identity store and keychain secret source
/// locally. Removing or replacing an identity ends only that identity's grants.
extension Gate425AppDelegate {
    /// Display records for Settings › Infisical.
    func infisicalIdentities() -> [InfisicalIdentityRecord] {
        InfisicalIdentityStore(defaults: .standard).identities()
    }

    /// Reads the saved client secret only after an explicit Touch ID confirmation.
    func revealInfisicalClientSecret(_ id: InfisicalIdentityRecord.ID) async throws -> String {
        let importer = InfisicalIdentityImporter(
            secretSource: KeychainInfisicalSecretSource(store: KeychainKeyStore()),
            identityStore: InfisicalIdentityStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: InfisicalIdentityImporter.revealConfirmationTitle)
            },
            endIdentityGrants: {},
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: InfisicalIdentityImporter.revealConfirmationTitle, factor: .password)
            }
        )
        return try await importer.revealClientSecret(id: id)
    }

    /// Imports (or replaces) an Infisical machine identity. Confirmed with Touch ID.
    /// `clientSecret` is wiped by the importer on every path.
    @discardableResult
    func importInfisicalIdentity(
        host: String,
        clientId: String,
        clientSecret: SecretBytes,
        organizationSlug: String?,
        alias: String?,
        allowedSecretsJSON: String = "",
        replacing: InfisicalIdentityRecord.ID? = nil
    ) async throws -> InfisicalIdentityRecord {
        let identityStore = InfisicalIdentityStore(defaults: .standard)
        let secretSource = KeychainInfisicalSecretSource(store: KeychainKeyStore())
        let broker = self.broker
        let importer = InfisicalIdentityImporter(
            secretSource: secretSource,
            identityStore: identityStore,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: InfisicalIdentityImporter.confirmationTitle)
            },
            endIdentityGrants: {
                if let replacing {
                    await broker.endGrants(forInfisicalIdentity: replacing)
                }
            },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: InfisicalIdentityImporter.confirmationTitle, factor: .password)
            }
        )
        return try await importer.importIdentity(
            host: host,
            clientId: clientId,
            clientSecret: clientSecret,
            organizationSlug: organizationSlug,
            alias: alias,
            allowedSecretsJSON: allowedSecretsJSON,
            replacing: replacing
        )
    }

    /// Renames an identity under one Touch ID, keeping its secret. Live grants are not ended.
    @discardableResult
    func renameInfisicalIdentity(
        _ id: InfisicalIdentityRecord.ID,
        alias: String?
    ) async throws -> InfisicalIdentityRecord {
        let importer = InfisicalIdentityImporter(
            secretSource: KeychainInfisicalSecretSource(store: KeychainKeyStore()),
            identityStore: InfisicalIdentityStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: InfisicalIdentityImporter.renameConfirmationTitle)
            },
            endIdentityGrants: {},
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: InfisicalIdentityImporter.renameConfirmationTitle, factor: .password)
            }
        )
        return try await importer.renameIdentity(id: id, alias: alias)
    }

    /// Removes the display record and the keychain item, then ends that identity's grants.
    /// Delete runs first: an issue already past Touch ID and waiting on the key queue re-reads
    /// the identity list immediately before load and inserts nothing once the record is gone.
    /// `endGrants` still runs when keychain removal throws, so a minter already built is revoked.
    func removeInfisicalIdentity(_ id: InfisicalIdentityRecord.ID) async throws {
        try await Self.removeInfisicalIdentity(id, defaults: .standard, store: KeychainKeyStore()) {
            await broker.endGrants(forInfisicalIdentity: id)
        }
    }

    static func removeInfisicalIdentity(
        _ id: UUID, defaults: UserDefaults, store: any KeyStore, endGrants: () async -> Void
    ) async throws {
        let identityStore = InfisicalIdentityStore(defaults: defaults)
        guard let record = identityStore.identities().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let secretSource = KeychainInfisicalSecretSource(store: store)
        do {
            try secretSource.remove(for: record)
            identityStore.remove(id: id)
        } catch {
            await endGrants()
            throw error
        }
        await endGrants()
    }

}
