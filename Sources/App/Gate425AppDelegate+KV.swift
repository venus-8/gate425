import Foundation

/// KV source Settings surface. Builds the source store and keychain secret source locally,
/// like the Infisical and R2 extensions; the broker is wired separately. Values passed in are
/// plain `String`s and are not wiped.
extension Gate425AppDelegate {
    /// Display records for Settings › Sources (KV).
    func kvSources() -> [KVSourceRecord] {
        KVSourceStore(defaults: AppDefaults.standard).sources()
    }

    /// "Seal & Import": validates, confirms with Touch ID, seals the fields, appends the record.
    @discardableResult
    func importKVSource(
        name: String,
        fields: [(key: String, value: String)]
    ) async throws -> KVSourceRecord {
        try await kvImporter(confirmationReason: KVSourceImporter.confirmationTitle)
            .importSource(name: name, fields: fields)
    }

    /// Replaces the whole field set of a source under one Touch ID.
    @discardableResult
    func replaceKVSourceFields(
        _ id: KVSourceRecord.ID,
        fields: [(key: String, value: String)]
    ) async throws -> KVSourceRecord {
        try await kvImporter(confirmationReason: KVSourceImporter.replaceConfirmationTitle)
            .replaceFields(id: id, fields: fields)
    }

    /// Renames a source. Display record only: no Touch ID, the secret is not touched.
    @discardableResult
    func renameKVSource(_ id: KVSourceRecord.ID, to name: String) throws -> KVSourceRecord {
        try kvImporter()
            .rename(id: id, to: name)
    }

    /// Deletes the keychain item, then the display record.
    func removeKVSource(_ id: KVSourceRecord.ID) throws {
        try kvImporter()
            .remove(id: id)
    }

    /// Settings → Check: Touch ID, reads the sealed item, returns the number of keys. No value
    /// leaves the importer.
    func checkKVSource(_ id: KVSourceRecord.ID) async throws -> Int {
        try await kvImporter(confirmationReason: KVSourceImporter.checkConfirmationTitle)
            .check(id: id)
    }

    /// Edit sheet open: one Touch ID reads the sealed fields. The caller ends the session
    /// (`KVEditSession.end()`) when the sheet goes away.
    func beginKVEdit(_ id: KVSourceRecord.ID) async throws -> KVEditSession {
        try await kvImporter(confirmationReason: KVSourceImporter.editConfirmationTitle)
            .beginEdit(id: id)
    }

    /// Edit sheet Save: name and fields in one step; the session's Touch ID covers the write.
    @discardableResult
    func saveKVEdit(
        _ id: KVSourceRecord.ID,
        name: String,
        fields: [(key: String, value: String)]?,
        session: KVEditSession?
    ) async throws -> KVSourceRecord {
        try await kvImporter(confirmationReason: KVSourceImporter.replaceConfirmationTitle)
            .saveEdit(id: id, name: name, fields: fields, session: session)
    }

    private func kvImporter(confirmationReason: String = KVSourceImporter.confirmationTitle) -> KVSourceImporter {
#if DEBUG
        if UITestStub.isActive { return UITestStub.kvImporter() }
#endif
        return KVSourceImporter(
            secretSource: KeychainKVSecretSource(store: KeychainKeyStore()),
            sourceStore: KVSourceStore(defaults: AppDefaults.standard),
            biometryAvailable: { Biometry.system() },
            confirmWithBiometry: {
                await Self.confirmImportWithTouchID(reason: confirmationReason)
            },
            passwordApproval: { PasswordApprovalSetting.load() },
            confirmWithPassword: {
                await Self.confirm(reason: confirmationReason, factor: .password)
            }
        )
    }
}
