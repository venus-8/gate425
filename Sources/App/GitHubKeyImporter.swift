import Foundation

/// Which at-rest mode a key import uses on this Mac.
enum KeyImportRoute: Equatable {
    /// Touch ID can be evaluated: the biometric keychain item, confirmed with Touch ID.
    case biometric
    /// No biometry, and a paired phone can hold the seal K: phone-sealed, confirmed on the phone.
    case phone
    /// Neither: refused with `VaultError.noBiometry` (the UI says to pair an iPhone first).
    case unavailable

    /// Touch ID wins when both exist: the key then needs no phone at all on this Mac.
    static func choose(biometryAvailable: Bool, phoneCanHoldSecret: Bool) -> KeyImportRoute {
        if biometryAvailable { return .biometric }
        return phoneCanHoldSecret ? .phone : .unavailable
    }
}

/// Why a phone-confirmed import did not start. Shown in Settings; never on the wire.
enum GitHubKeyImportError: Error, Equatable {
    /// A phone can hold the seal, but none is connected to confirm the import.
    case phoneNotReachable
    /// The phone did not show or answer the confirmation in time.
    case phoneTimedOut
}

/// The key import behind `Gate425AppDelegate.importGitHubAppKey`, with its dependencies injected so
/// the route choice and the phone path are tested without Touch ID, a phone or a keychain.
///
/// Nothing is written before the owner confirms: Touch ID for the biometric route, a signed phone
/// approval for the phone route (a click in Settings is never the confirmation). `pem` is zeroed on
/// every path. Every grant ends after a successful import, and after a failed one that already
/// dropped the loaded key (grants live only while the key is in memory).
@MainActor
struct GitHubKeyImporter {
    let vault: Vault
    let phone: any PhoneApproving
    let biometryAvailable: () -> Bool
    /// Touch ID on this Mac (fresh context, biometrics only); `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    let endAllGrants: () async -> Void
    var secretID: String = PhoneSealedSecret.id

    static var confirmationTitle: String { String(localized: "Import GitHub App key into gate425") }

    /// Imports `pem` for one App (`Vault.importKey` says which: `replacing`, else the App with
    /// this App ID, else a new App) and returns its record.
    @discardableResult
    func importKey(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID? = nil
    ) async throws -> GitHubAppRecord {
        switch KeyImportRoute.choose(biometryAvailable: biometryAvailable(), phoneCanHoldSecret: phone.canHoldSecret) {
        case .biometric:
            return try await importBiometric(pem: pem, appID: appID, alias: alias, replacing: replacing)
        case .phone:
            return try await importPhoneSealed(pem: pem, appID: appID, alias: alias, replacing: replacing)
        case .unavailable:
            pem.wipe()
            throw VaultError.noBiometry
        }
    }

    private func importBiometric(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID?
    ) async throws -> GitHubAppRecord {
        do {
            try await vault.checkImportTarget(appID: appID, alias: alias, replacing: replacing, mode: .biometric)
        } catch {
            pem.wipe()
            throw error
        }
        guard let authorization = await confirmWithBiometry() else {
            pem.wipe()
            throw VaultError.cancelled
        }
        let record: GitHubAppRecord
        do {
            record = try await vault.importKey(
                pem: pem, appID: appID, alias: alias, replacing: replacing, authorization: authorization
            )
        } catch {
            await endGrantsIfKeyDropped()
            throw error
        }
        // When this import replaced the one phone-sealed App, its seal opens nothing now; drop its
        // records. Another App still phone-sealed keeps them.
        if await !vault.hasPhoneSealedApp { phone.removeSecret(id: secretID) }
        await endAllGrants()
        return record
    }

    private func importPhoneSealed(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID?
    ) async throws -> GitHubAppRecord {
        do {
            try await vault.checkImportTarget(appID: appID, alias: alias, replacing: replacing, mode: .phoneSealed)
        } catch {
            pem.wipe()
            throw error
        }
        let trimmedAppID = appID.trimmingCharacters(in: .whitespacesAndNewlines)
        let context = PhoneApprovalRequestContext(
            title: Self.confirmationTitle,
            requester: String(localized: "gate425 Settings"),
            // App ID value is data; the surrounding sentence is localized.
            reason: String(
                localized: "Store the GitHub App key (App ID \(trimmedAppID)) sealed so that only a paired iPhone opens it, after Face ID."
            ),
            ttlMinutes: 0
        )
        switch await phone.requestGrant(context) {
        case .approved:
            break
        case .denied:
            pem.wipe()
            throw VaultError.cancelled
        case .unavailable:
            pem.wipe()
            throw GitHubKeyImportError.phoneNotReachable
        case .timeout:
            pem.wipe()
            throw GitHubKeyImportError.phoneTimedOut
        }
        // Validates everything and seals; stores nothing.
        let prepared = try await vault.preparePhoneSealedImport(pem: pem, appID: appID, alias: alias, replacing: replacing)
        do {
            // The `SecureBytes` copy of K lives for this call only and zeroes itself after it.
            // `noCapablePhone` / `limitReached` leave earlier records untouched, so a key imported
            // before keeps working; the vault has not been touched yet.
            try phone.enrollSecret(SecureBytes(copying: prepared.key), id: secretID)
        } catch {
            prepared.discard()
            throw error
        }
        let record: GitHubAppRecord
        do {
            record = try await vault.commitPhoneSealedImport(prepared)
        } catch {
            // The enrollment replaced the earlier records with ones for a K whose box was not
            // stored: they open nothing, so they go.
            phone.removeSecret(id: secretID)
            await endGrantsIfKeyDropped()
            throw error
        }
        await endAllGrants()
        return record
    }

    /// A failed import ends the grants only when it got as far as dropping the loaded key (a bad
    /// PEM or App ID leaves both alone).
    private func endGrantsIfKeyDropped() async {
        if await !vault.isKeyLoaded { await endAllGrants() }
    }
}
