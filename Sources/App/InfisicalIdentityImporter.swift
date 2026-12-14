import Foundation

/// Imports an Infisical machine identity (Universal Auth) into gate425.
/// Touch ID only (design decision 5): no phone-sealed path. Injected seams match
/// `GitHubKeyImporter` so unit tests cover the route without a keychain or biometry.
///
/// Nothing is written before Touch ID confirms. `clientSecret` is wiped on every failure path
/// and after a successful store. A replace keeps the record id, overwrites the keychain item,
/// then ends that identity's grants; a new import ends none.
@MainActor
struct InfisicalIdentityImporter {
    let secretSource: any InfisicalSecretSource
    let identityStore: InfisicalIdentityStore
    let biometryAvailable: () -> Bool
    /// Touch ID on this Mac (fresh context, biometrics only); `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    /// Called after a successful replace. Part B will narrow this to one identity's grants.
    let endIdentityGrants: () async -> Void
    var now: () -> Date = Date.init

    static var confirmationTitle: String {
        String(localized: "Import Infisical identity into gate425")
    }

    static let defaultHost = "https://app.infisical.com"

    /// Validates host / client ID / secret / optional alias, confirms with Touch ID, stores the
    /// credential blob, upserts the display record. `replacing` keeps that id; otherwise a new UUID.
    @discardableResult
    func importIdentity(
        host: String,
        clientId: String,
        clientSecret: SecretBytes,
        organizationSlug: String?,
        alias: String?,
        replacing: InfisicalIdentityRecord.ID? = nil
    ) async throws -> InfisicalIdentityRecord {
        let parsedHost: InfisicalHost
        let credential: InfisicalCredential
        let normalizedAlias: String?
        do {
            let hostString = host.trimmingCharacters(in: .whitespacesAndNewlines)
            parsedHost = try InfisicalHost.parse(hostString.isEmpty ? Self.defaultHost : hostString)
            normalizedAlias = try VaultConfig.normalizedAlias(alias)
            // The blob keeps the alias Touch ID just confirmed. Issue compares it to the sheet,
            // so a later UserDefaults edit cannot rename which identity the owner approved.
            credential = try InfisicalCredential(
                host: parsedHost,
                clientId: clientId,
                clientSecret: clientSecret,
                organizationSlug: organizationSlug,
                alias: normalizedAlias
            )
        } catch {
            clientSecret.wipe()
            throw error
        }

        let id: UUID
        if let replacing {
            guard identityStore.identities().contains(where: { $0.id == replacing }) else {
                credential.wipeSecret()
                throw VaultError.notConfigured
            }
            id = replacing
        } else {
            id = UUID()
        }

        guard biometryAvailable() else {
            credential.wipeSecret()
            throw VaultError.noBiometry
        }
        guard let authorization = await confirmWithBiometry() else {
            credential.wipeSecret()
            throw VaultError.cancelled
        }

        let record = InfisicalIdentityRecord(
            id: id,
            alias: normalizedAlias,
            displayHost: parsedHost.displayString,
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: now()
        )

        do {
            defer { authorization.invalidate() }
            try secretSource.store(credential, for: record, authorization: replacing == nil ? nil : authorization)
        } catch {
            credential.wipeSecret()
            throw error
        }
        credential.wipeSecret()
        identityStore.upsert(record)

        if replacing != nil {
            await endIdentityGrants()
        }
        return record
    }

    static var renameConfirmationTitle: String {
        String(localized: "Rename Infisical identity in gate425")
    }

    /// Changes the identity's alias under one Touch ID, keeping the stored secret.
    /// Order: normalize and check, Touch ID, read the blob with that context, write the blob
    /// back with the new alias, then the display record. The record is written only after the
    /// blob. The broker compares the blob's alias to the one the sheet showed, so both must
    /// move together. The same alias as now is a no-op without Touch ID. Live grants stay.
    @discardableResult
    func renameIdentity(
        id: InfisicalIdentityRecord.ID,
        alias: String?
    ) async throws -> InfisicalIdentityRecord {
        let normalized = try VaultConfig.normalizedAlias(alias)
        let first = try renameCheck(id: id, alias: normalized)
        if !first.changes { return first.record }
        guard biometryAvailable() else { throw VaultError.noBiometry }
        guard let authorization = await confirmWithBiometry() else { throw VaultError.cancelled }
        defer { authorization.invalidate() }
        // The list may have changed while the sheet was up; check again against the current one.
        let (current, changes) = try renameCheck(id: id, alias: normalized)
        if !changes { return current }

        let loaded = try secretSource.load(for: current, authorization: authorization)
        defer { loaded.wipeSecret() }
        let renamed = try loaded.withAlias(normalized)
        try secretSource.store(renamed, for: current, authorization: authorization)

        var updated = current
        updated.alias = normalized
        identityStore.upsert(updated)
        return updated
    }

    /// The record to rename and whether `normalized` differs from its alias. Refuses an unknown
    /// id and a name another identity already answers to.
    private func renameCheck(
        id: InfisicalIdentityRecord.ID,
        alias normalized: String?
    ) throws -> (record: InfisicalIdentityRecord, changes: Bool) {
        let list = identityStore.identities()
        guard let record = list.first(where: { $0.id == id }) else { throw VaultError.notConfigured }
        if normalized == record.alias { return (record, false) }
        let others = list.filter { $0.id != id }.map { (id: $0.id, displayName: $0.displayName) }
        guard !CredentialRenameError.collides(normalized ?? record.displayHost, with: others) else {
            throw CredentialRenameError.aliasInUse
        }
        return (record, true)
    }
}
