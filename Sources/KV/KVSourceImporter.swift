import Foundation

/// Import, replace, rename and remove for KV sources. Touch ID only, like
/// `InfisicalIdentityImporter`; the injected seams let unit tests cover every route without a
/// keychain or biometry.
///
/// Nothing is written before Touch ID confirms. Values are plain `String`s (not wipeable); the
/// serialized blob is wiped by the secret source after the keychain write. The record itself has
/// no TTL (KV values are static). An agent read goes through a broker grant on access: one Touch
/// ID per source per grant. The Settings reads here (`check`, `beginEdit`) are their own
/// Touch ID and hand nothing to an agent.
@MainActor
struct KVSourceImporter {
    let secretSource: any KVSecretSource
    let sourceStore: KVSourceStore
    let biometryAvailable: () -> Bool
    /// Touch ID on this Mac (fresh context, biometrics only); `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    var now: () -> Date = Date.init
    /// New record ids; a test injects colliding ones.
    var makeID: () -> UUID = UUID.init
    /// The "Allow password approval" switch, read only when biometry is unavailable.
    var passwordApproval: () -> Bool = { false }
    /// The password sheet; `nil` when cancelled or failed.
    var confirmWithPassword: () async -> VaultAuthorization? = { nil }

    private var confirmation: SettingsConfirmation {
        SettingsConfirmation(
            protection: ApprovalProtection(biometry: biometryAvailable(), passwordApproval: passwordApproval()),
            confirmWithBiometry: confirmWithBiometry,
            confirmWithPassword: confirmWithPassword
        )
    }

    static var confirmationTitle: String {
        String(localized: "Seal KV secrets into gate425")
    }

    static var replaceConfirmationTitle: String {
        String(localized: "Replace KV secrets in gate425")
    }

    /// Validates the name and the fields, confirms with Touch ID, seals the fields in the
    /// keychain, then appends the display record. Returns the record (new id and uid).
    /// Throws `KVSourceError`, `KVCredential.ValidationError`, `VaultError.noBiometry` /
    /// `.cancelled`, or the keychain error.
    @discardableResult
    func importSource(
        name: String,
        fields: [(key: String, value: String)]
    ) async throws -> KVSourceRecord {
        let normalizedName = try KVSourceRecord.normalizedName(name)
        let credential = try KVCredential(pairs: fields)
        guard !sourceStore.isNameTaken(normalizedName) else { throw KVSourceError.nameInUse }

        // Store writes its own ACL; the evaluated context confirms, and reads a password item back.
        let (mode, authorization) = try await confirmation.forImport(replacing: nil)
        defer { authorization.invalidate() }

        // The list may have changed while the sheet was up; check again against the current one.
        let list = sourceStore.sources()
        guard !KVSourceStore.isNameTaken(normalizedName, in: list) else { throw KVSourceError.nameInUse }

        // Six hex digits (24 bits) are not unique by themselves: derive a fresh id until the uid
        // is free among KV sources, so a lookup by uid never matches two.
        var id = makeID()
        while list.contains(where: { $0.uid == KVSourceRecord.uid(for: id) || $0.id == id }) {
            id = makeID()
        }
        let timestamp = now()
        let record = KVSourceRecord(
            id: id,
            name: normalizedName,
            keyNames: credential.keyNames,
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: timestamp,
            updatedAt: timestamp,
            atRestMode: mode
        )
        try confirmation.storeNew(mode) {
            try secretSource.store(credential, for: record, authorization: nil)
        } readBack: {
            _ = try secretSource.load(for: record, authorization: authorization)
        } remove: {
            try secretSource.remove(for: record)
        }
        sourceStore.upsert(record)
        return record
    }

    /// Replaces the whole field set of an existing source (not a merge), under one Touch ID.
    /// The id, uid, name and `createdAt` stay; `keyNames` and `updatedAt` change. The keychain
    /// item is written before the record, so a failed write leaves the old pair intact.
    @discardableResult
    func replaceFields(
        id: KVSourceRecord.ID,
        fields: [(key: String, value: String)]
    ) async throws -> KVSourceRecord {
        let credential = try KVCredential(pairs: fields)
        guard let existing = sourceStore.sources().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }

        let authorization = try await confirmation.forItem(existing.atRestMode)
        defer { authorization.invalidate() }

        // Re-read: the source may have been removed while the sheet was up.
        guard var record = sourceStore.sources().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        try secretSource.store(credential, for: record, authorization: authorization)
        record.keyNames = credential.keyNames
        record.updatedAt = now()
        sourceStore.upsert(record)
        return record
    }

    /// Changes the name. The name lives only in the display record, not in the sealed blob, so
    /// this needs no Touch ID and does not read the secret. Same name rules as an Infisical
    /// alias; refuses a name another KV source answers to (`KVSourceError.nameInUse`). The same
    /// name as now is a no-op.
    @discardableResult
    func rename(id: KVSourceRecord.ID, to name: String) throws -> KVSourceRecord {
        let normalizedName = try KVSourceRecord.normalizedName(name)
        let list = sourceStore.sources()
        guard var record = list.first(where: { $0.id == id }) else { throw VaultError.notConfigured }
        if record.name == normalizedName { return record }
        guard !KVSourceStore.isNameTaken(normalizedName, excluding: id, in: list) else {
            throw KVSourceError.nameInUse
        }
        record.name = normalizedName
        record.updatedAt = now()
        sourceStore.upsert(record)
        return record
    }

    // MARK: - Settings reads (Check, Edit)

    static var checkConfirmationTitle: String {
        String(localized: "Check KV secrets in gate425")
    }

    static var editConfirmationTitle: String {
        String(localized: "Open KV secrets for editing in gate425")
    }

    /// How long the Touch ID of `beginEdit` also authorizes the write of `saveEdit`.
    static let editSessionLifetime: TimeInterval = 300

    /// The Edit sheet's one Touch ID: reads the sealed fields with the evaluated context of its
    /// own confirmation (the same context shape `LocalBiometryAuthorizer` hands the vault). The
    /// caller keeps the session while the sheet is up and calls `end()` when it goes away.
    /// Throws `VaultError.notConfigured` / `.noBiometry` / `.cancelled`, or the keychain error.
    func beginEdit(id: KVSourceRecord.ID) async throws -> KVEditSession {
        guard let record = sourceStore.sources().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let authorization = try await confirmation.forItem(record.atRestMode)
        do {
            let credential = try secretSource.load(for: record, authorization: authorization)
            return KVEditSession(
                recordID: id,
                credential: credential,
                authorization: authorization,
                openedAt: now()
            )
        } catch {
            authorization.invalidate()
            throw error
        }
    }

    /// Settings → Check: Touch ID, read the sealed item, return how many keys it holds. No value
    /// leaves this method. Errors as `beginEdit`, plus `KVCredential.ValidationError.malformedBlob`.
    func check(id: KVSourceRecord.ID) async throws -> Int {
        let session = try await beginEdit(id: id)
        defer { session.end() }
        return session.credential.fields.count
    }

    /// The Edit sheet's Save: renames and/or replaces the fields in one step.
    ///
    /// Everything is validated before anything is written, so a bad name or field leaves the old
    /// pair intact. `fields == nil` keeps the sealed fields (the sheet could not read them): only
    /// the name changes, with no Touch ID. Fields equal to the session's are not rewritten. A
    /// changed field set is written under `session`'s Touch ID while it is still valid (same
    /// record, not ended, within `editSessionLifetime`), otherwise under a fresh confirmation.
    @discardableResult
    func saveEdit(
        id: KVSourceRecord.ID,
        name: String,
        fields: [(key: String, value: String)]?,
        session: KVEditSession?
    ) async throws -> KVSourceRecord {
        let normalizedName = try KVSourceRecord.normalizedName(name)
        let newCredential = try fields.map { try KVCredential(pairs: $0) }
        let changed = newCredential.flatMap { $0 == session?.credential ? nil : $0 }
        let existing = try currentRecord(id: id, nameToUse: normalizedName)

        var fresh: VaultAuthorization?
        defer { fresh?.invalidate() }
        if changed != nil, !isUsable(session, for: existing) {
            fresh = try await confirmation.forItem(existing.atRestMode)
        }

        // The list may have changed while a prompt or the sheet was up.
        var record = try currentRecord(id: id, nameToUse: normalizedName)
        guard changed != nil || record.name != normalizedName else { return record }
        if let changed {
            try secretSource.store(changed, for: record, authorization: fresh ?? session?.authorization)
            record.keyNames = changed.keyNames
        }
        record.name = normalizedName
        record.updatedAt = now()
        sourceStore.upsert(record)
        return record
    }

    private func currentRecord(id: KVSourceRecord.ID, nameToUse name: String) throws -> KVSourceRecord {
        let list = sourceStore.sources()
        guard let record = list.first(where: { $0.id == id }) else { throw VaultError.notConfigured }
        guard !KVSourceStore.isNameTaken(name, excluding: id, in: list) else { throw KVSourceError.nameInUse }
        return record
    }

    private func isUsable(_ session: KVEditSession?, for record: KVSourceRecord) -> Bool {
        guard let session, session.recordID == record.id, !session.authorization.isInvalidated,
              confirmation.protection.opens(record.atRestMode, with: session.authorization.factor)
        else { return false }
        return now().timeIntervalSince(session.openedAt) <= Self.editSessionLifetime
    }

    /// Deletes the keychain item first, then the record: when the keychain delete fails the
    /// record stays and Remove can be retried, so a sealed secret is never left without a row to
    /// remove it from.
    func remove(id: KVSourceRecord.ID) throws {
        guard let record = sourceStore.sources().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        try secretSource.remove(for: record)
        sourceStore.remove(id: id)
    }
}

/// One open Edit sheet's read of a KV source: the sealed fields and the Touch ID that read them.
/// `credential` holds plain `String` values (not wiped), like the sheet's own fields.
struct KVEditSession: Sendable {
    let recordID: KVSourceRecord.ID
    let credential: KVCredential
    let authorization: VaultAuthorization
    let openedAt: Date

    /// Invalidates the Touch ID context; call when the sheet goes away.
    func end() {
        authorization.invalidate()
    }
}
