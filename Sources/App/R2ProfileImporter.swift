import Foundation

/// Imports an R2 profile into gate425. Touch ID only. Nothing is written before
/// Touch ID confirms. `secretAccessKey` is wiped on every failure path and after a successful
/// store. A replace keeps the record id, overwrites the keychain item, then ends that profile's
/// grants; a new import ends none. Alias is required.
@MainActor
struct R2ProfileImporter {
    let secretSource: any R2SecretSource
    let profileStore: R2ProfileStore
    let biometryAvailable: () -> Bool
    let confirmWithBiometry: () async -> VaultAuthorization?
    let endProfileGrants: () async -> Void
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
        String(localized: "Import AWS profile into gate425")
    }

    static var renameConfirmationTitle: String {
        String(localized: "Rename AWS profile in gate425")
    }

    static var checkConfirmationTitle: String {
        String(localized: "Check AWS profile in gate425")
    }

    static var editConfirmationTitle: String {
        String(localized: "Open AWS profile for editing in gate425")
    }

    static var replaceConfirmationTitle: String {
        String(localized: "Replace AWS profile in gate425")
    }

    /// Validates fields, confirms with Touch ID, stores the blob, upserts the display record.
    /// A new profile gets an id whose uid (`aws_` + six hex digits) no other profile has.
    @discardableResult
    func importProfile(
        alias: String,
        accessKeyId: String,
        secretAccessKey: SecretBytes,
        sessionToken: String? = nil,
        replacing: R2ProfileRecord.ID? = nil
    ) async throws -> R2ProfileRecord {
        let credential: R2Credential
        do {
            credential = try R2Credential(
                accessKeyId: accessKeyId,
                secretAccessKey: secretAccessKey,
                alias: alias,
                sessionToken: sessionToken
            )
        } catch {
            secretAccessKey.wipe()
            throw error
        }

        if let replacing {
            guard profileStore.profiles().contains(where: { $0.id == replacing }) else {
                credential.wipeSecret()
                throw VaultError.notConfigured
            }
        }
        do {
            try ensureAliasAvailable(credential.alias, except: replacing)
        } catch {
            credential.wipeSecret()
            throw error
        }

        let previous = profileStore.profiles().first { $0.id == replacing }
        let mode: VaultAtRestMode
        let authorization: VaultAuthorization
        do {
            (mode, authorization) = try await confirmation.forImport(replacing: previous?.atRestMode)
        } catch {
            credential.wipeSecret()
            throw error
        }

        // The list may have changed while the sheet was up. Six hex digits (24 bits) are not
        // unique by themselves: draw ids until the uid is free, so a lookup by uid never matches
        // two profiles.
        let list = profileStore.profiles()
        var id: UUID
        if let replacing {
            id = replacing
        } else {
            id = makeID()
            while list.contains(where: { $0.uid == R2ProfileRecord.uid(for: id) || $0.id == id }) {
                id = makeID()
            }
        }
        let record = R2ProfileRecord(
            id: id,
            alias: credential.alias,
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: now(),
            accessKeyId: credential.accessKeyId,
            atRestMode: mode
        )

        do {
            defer { authorization.invalidate() }
            if replacing == nil {
                try confirmation.storeNew(mode) {
                    try secretSource.store(credential, for: record, authorization: nil)
                } readBack: {
                    try secretSource.load(for: record, authorization: authorization).wipeSecret()
                } remove: {
                    try secretSource.remove(for: record)
                }
            } else {
                try secretSource.store(credential, for: record, authorization: authorization)
            }
        } catch {
            credential.wipeSecret()
            throw error
        }
        credential.wipeSecret()
        profileStore.upsert(record)

        if replacing != nil {
            await endProfileGrants()
        }
        return record
    }

    /// Changes the profile's alias under one Touch ID, keeping the stored secret. Live grants stay.
    @discardableResult
    func renameProfile(id: R2ProfileRecord.ID, alias: String) async throws -> R2ProfileRecord {
        let normalized: String
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else {
                throw R2Credential.ValidationError.emptyAlias
            }
            normalized = value
        } catch {
            throw error
        }
        guard var record = profileStore.profiles().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        if record.alias == normalized { return record }
        try ensureAliasAvailable(normalized, except: id)

        let authorization = try await confirmation.forItem(record.atRestMode)
        defer { authorization.invalidate() }
        let loaded = try secretSource.load(for: record, authorization: authorization)
        let updated: R2Credential
        do {
            updated = try loaded.withAlias(normalized)
        } catch {
            loaded.wipeSecret()
            throw error
        }
        do {
            try secretSource.store(updated, for: record, authorization: authorization)
        } catch {
            updated.wipeSecret()
            throw error
        }
        record.accessKeyId = updated.accessKeyId
        updated.wipeSecret()
        record.alias = normalized
        profileStore.upsert(record)
        return record
    }

    // MARK: - Settings reads (Check, Edit)

    /// How long the Touch ID of `beginEdit` also authorizes the write of `saveEdit`.
    static let editSessionLifetime: TimeInterval = 300

    /// The Edit sheet's one Touch ID: reads the sealed credential with the evaluated context of
    /// its own confirmation. The caller keeps the session while the sheet is up and calls `end()`
    /// when it goes away (that wipes the secret and invalidates the context). Also fills in the
    /// record's access key id when an older record lacks it.
    /// Throws `VaultError.notConfigured` / `.noBiometry` / `.cancelled`, or the keychain error.
    func beginEdit(id: R2ProfileRecord.ID) async throws -> R2EditSession {
        guard let record = profileStore.profiles().first(where: { $0.id == id }) else {
            throw VaultError.notConfigured
        }
        let authorization = try await confirmation.forItem(record.atRestMode)
        do {
            let credential = try secretSource.load(for: record, authorization: authorization)
            if record.accessKeyId != credential.accessKeyId {
                var updated = record
                updated.accessKeyId = credential.accessKeyId
                profileStore.upsert(updated)
            }
            return R2EditSession(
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

    /// Settings → Check: Touch ID, read the sealed item, return its access key id (not secret).
    /// The secret and the session token never leave this method; they are wiped before it
    /// returns. Errors as `beginEdit`.
    func check(id: R2ProfileRecord.ID) async throws -> String {
        let session = try await beginEdit(id: id)
        defer { session.end() }
        return session.credential.accessKeyId
    }

    /// New value of the session token in `saveEdit`.
    enum SessionTokenEdit: Equatable, Sendable {
        case keep
        case clear
        case set(String)
    }

    /// The Edit sheet's Save: renames and/or replaces the access key id, secret and session token.
    ///
    /// `accessKeyId` / `secretAccessKey` of nil keep the stored value; `sessionToken` says what
    /// happens to the token. Everything is validated before anything is written. A change that
    /// reaches the keychain (anything but the name) needs the stored credential: it is read from
    /// `session` while that is still valid (same record, not ended, within
    /// `editSessionLifetime`), otherwise under a fresh Touch ID. The keychain item is written
    /// before the record, and a changed credential ends that profile's grants (`endProfileGrants`)
    /// like a replace; a rename alone leaves them. A `secretAccessKey` passed in is wiped here on
    /// every path.
    @discardableResult
    func saveEdit(
        id: R2ProfileRecord.ID,
        alias: String,
        accessKeyId: String?,
        secretAccessKey: SecretBytes?,
        sessionToken: SessionTokenEdit = .keep,
        session: R2EditSession?
    ) async throws -> R2ProfileRecord {
        func fail(_ error: any Error) -> any Error {
            secretAccessKey?.wipe()
            return error
        }
        let normalized: String
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else {
                throw R2Credential.ValidationError.emptyAlias
            }
            normalized = value
        } catch {
            throw fail(error)
        }
        let before = profileStore.profiles()
        guard let record = before.first(where: { $0.id == id }) else { throw fail(VaultError.notConfigured) }
        if R2ProfileStore.isNameTaken(normalized, excluding: id, in: before) {
            throw fail(VaultError.invalidConfig)
        }

        let touchesCredential = accessKeyId != nil || secretAccessKey != nil || sessionToken != .keep
        let usable = isUsable(session, for: record)
        // Credential-less rename: the alias is also inside the blob, so it is rewritten too.
        let needsBlobWrite = touchesCredential || record.alias != normalized
        guard needsBlobWrite else { return record }

        let base: R2Credential
        let authorization: VaultAuthorization
        var ownsBase = false
        if usable, let session {
            base = session.credential
            authorization = session.authorization
        } else {
            do {
                authorization = try await confirmation.forItem(record.atRestMode)
            } catch {
                throw fail(error)
            }
            do {
                base = try secretSource.load(for: record, authorization: authorization)
                ownsBase = true
            } catch {
                authorization.invalidate()
                throw fail(error)
            }
        }
        defer { if ownsBase { authorization.invalidate() } }

        let newToken: String?
        switch sessionToken {
        case .keep: newToken = base.sessionToken
        case .clear: newToken = nil
        case .set(let token): newToken = token
        }
        let updated: R2Credential
        do {
            updated = try R2Credential(
                accessKeyId: accessKeyId ?? base.accessKeyId,
                secretAccessKey: secretAccessKey ?? base.secretAccessKey,
                alias: normalized,
                sessionToken: newToken
            )
        } catch {
            if ownsBase { base.wipeSecret() }
            throw fail(error)
        }

        // The list may have changed while a prompt or the sheet was up.
        guard var current = profileStore.profiles().first(where: { $0.id == id }) else {
            if ownsBase { base.wipeSecret() }
            throw fail(VaultError.notConfigured)
        }
        do {
            try secretSource.store(updated, for: current, authorization: authorization)
        } catch {
            if ownsBase { base.wipeSecret() }
            throw fail(error)
        }
        // A replaced secret is wiped; a kept one is the session's (or `base`'s) and is wiped by
        // `end()` / here.
        secretAccessKey?.wipe()
        if ownsBase { base.wipeSecret() }
        current.alias = normalized
        current.accessKeyId = updated.accessKeyId
        profileStore.upsert(current)
        if touchesCredential { await endProfileGrants() }
        return current
    }

    private func isUsable(_ session: R2EditSession?, for record: R2ProfileRecord) -> Bool {
        guard let session, session.recordID == record.id, !session.authorization.isInvalidated,
              confirmation.protection.opens(record.atRestMode, with: session.authorization.factor)
        else { return false }
        return now().timeIntervalSince(session.openedAt) <= Self.editSessionLifetime
    }

    /// A name another profile answers to (alias, uid or id, case-insensitive) is refused.
    private func ensureAliasAvailable(_ alias: String, except id: UUID?) throws {
        guard !R2ProfileStore.isNameTaken(alias, excluding: id, in: profileStore.profiles()) else {
            throw VaultError.invalidConfig
        }
    }
}

/// One open Edit sheet's read of an AWS profile: the sealed credential and the Touch ID that read
/// it. `end()` wipes the secret and invalidates the context.
struct R2EditSession: Sendable {
    let recordID: R2ProfileRecord.ID
    let credential: R2Credential
    let authorization: VaultAuthorization
    let openedAt: Date

    func end() {
        credential.wipeSecret()
        authorization.invalidate()
    }
}
