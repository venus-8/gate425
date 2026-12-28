import Foundation

/// R2 Settings surface. Builds the profile store and keychain secret source locally.
/// Removing or replacing a profile ends only that profile's grants.
extension Gate425AppDelegate {
    /// Display records for Settings › Sources (AWS).
    func r2Profiles() -> [R2ProfileRecord] {
        R2ProfileStore(defaults: .standard).profiles()
    }

    /// Imports (or replaces) an R2 profile. Confirmed with Touch ID. `secretAccessKey` is wiped
    /// by the importer on every path.
    @discardableResult
    func importR2Profile(
        alias: String,
        accessKeyId: String,
        secretAccessKey: SecretBytes,
        sessionToken: String? = nil,
        replacing: R2ProfileRecord.ID? = nil
    ) async throws -> R2ProfileRecord {
        let profileStore = R2ProfileStore(defaults: .standard)
        let secretSource = KeychainR2SecretSource(store: KeychainKeyStore())
        let broker = self.broker
        let importer = R2ProfileImporter(
            secretSource: secretSource,
            profileStore: profileStore,
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: R2ProfileImporter.confirmationTitle)
            },
            endProfileGrants: {
                if let replacing {
                    await broker.endGrants(forR2Profile: replacing)
                }
            },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: R2ProfileImporter.confirmationTitle, factor: .password)
            }
        )
        return try await importer.importProfile(
            alias: alias,
            accessKeyId: accessKeyId,
            secretAccessKey: secretAccessKey,
            sessionToken: sessionToken,
            replacing: replacing
        )
    }

    /// Settings → Check: Touch ID, reads the sealed item, returns the access key id. The secret
    /// and the session token never leave the importer.
    func checkR2Profile(_ id: R2ProfileRecord.ID) async throws -> String {
        try await r2Importer(confirmationReason: R2ProfileImporter.checkConfirmationTitle)
            .check(id: id)
    }

    /// Edit sheet open: one Touch ID reads the sealed credential. The caller ends the session
    /// (`R2EditSession.end()`) when the sheet goes away.
    func beginR2Edit(_ id: R2ProfileRecord.ID) async throws -> R2EditSession {
        try await r2Importer(confirmationReason: R2ProfileImporter.editConfirmationTitle)
            .beginEdit(id: id)
    }

    /// Edit sheet Save: name, access key id, secret and session token in one step; the session's
    /// Touch ID covers the write. `nil` access key id / secret keep the stored value. A changed
    /// credential ends that profile's grants; a rename alone does not.
    @discardableResult
    func saveR2Edit(
        _ id: R2ProfileRecord.ID,
        alias: String,
        accessKeyId: String?,
        secretAccessKey: SecretBytes?,
        sessionToken: R2ProfileImporter.SessionTokenEdit = .keep,
        session: R2EditSession?
    ) async throws -> R2ProfileRecord {
        try await r2Importer(confirmationReason: R2ProfileImporter.replaceConfirmationTitle, endingGrantsOf: id)
            .saveEdit(
                id: id,
                alias: alias,
                accessKeyId: accessKeyId,
                secretAccessKey: secretAccessKey,
                sessionToken: sessionToken,
                session: session
            )
    }

    private func r2Importer(
        confirmationReason: String,
        endingGrantsOf profileID: R2ProfileRecord.ID? = nil
    ) -> R2ProfileImporter {
        let broker = self.broker
        return R2ProfileImporter(
            secretSource: KeychainR2SecretSource(store: KeychainKeyStore()),
            profileStore: R2ProfileStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: confirmationReason)
            },
            endProfileGrants: {
                if let profileID { await broker.endGrants(forR2Profile: profileID) }
            },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: confirmationReason, factor: .password)
            }
        )
    }

    /// Renames a profile under one Touch ID, keeping its secret. Live grants are not ended.
    @discardableResult
    func renameR2Profile(_ id: R2ProfileRecord.ID, alias: String) async throws -> R2ProfileRecord {
        let importer = R2ProfileImporter(
            secretSource: KeychainR2SecretSource(store: KeychainKeyStore()),
            profileStore: R2ProfileStore(defaults: .standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: R2ProfileImporter.renameConfirmationTitle)
            },
            endProfileGrants: {},
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: R2ProfileImporter.renameConfirmationTitle, factor: .password)
            }
        )
        return try await importer.renameProfile(id: id, alias: alias)
    }

    /// Removes the display record and the keychain item, then ends that profile's grants.
    func removeR2Profile(_ id: R2ProfileRecord.ID) async throws {
        try await Self.removeR2Profile(id, defaults: .standard, store: KeychainKeyStore()) {
            await broker.endGrants(forR2Profile: id)
        }
    }

    static func removeR2Profile(
        _ id: UUID, defaults: UserDefaults, store: any KeyStore, endGrants: () async -> Void
    ) async throws {
        let profileStore = R2ProfileStore(defaults: defaults)
        guard let record = profileStore.profiles().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let secretSource = KeychainR2SecretSource(store: store)
        do {
            try secretSource.remove(for: record)
            profileStore.remove(id: id)
        } catch {
            await endGrants()
            throw error
        }
        await endGrants()
    }
}
