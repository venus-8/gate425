import Foundation

/// The key import behind `Gate425AppDelegate.importGitHubAppKey`, with its dependencies injected so
/// the import is tested without Touch ID or a keychain.
///
/// Nothing is written before the owner confirms with Touch ID, or with the password on a Mac
/// without biometry while password approval is on (a click in Settings is never the
/// confirmation). `pem` is zeroed on every path. Every grant ends after a successful import, and
/// after a failed one that already dropped the loaded key (grants live only while the key is in
/// memory).
@MainActor
struct GitHubKeyImporter {
    let vault: Vault
    let biometryAvailable: () -> Bool
    /// Touch ID on this Mac (fresh context, biometrics only); `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    let endAllGrants: () async -> Void
    /// The "Allow password approval" switch, read only when biometry is unavailable.
    var passwordApproval: () -> Bool = { false }
    /// The password sheet; `nil` when cancelled or failed.
    var confirmWithPassword: () async -> VaultAuthorization? = { nil }

    static var confirmationTitle: String { String(localized: "Import GitHub App key into gate425") }

    /// Imports `pem` for one App (`Vault.importKey` says which: `replacing`, else the App with
    /// this App ID, else a new App) and returns its record. A Mac without Touch ID is refused with
    /// `VaultError.noBiometry` unless password approval is on.
    @discardableResult
    func importKey(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID? = nil
    ) async throws -> GitHubAppRecord {
        let biometric = biometryAvailable()
        guard biometric || passwordApproval() else {
            pem.wipe()
            throw VaultError.noBiometry
        }
        do {
            try await vault.checkImportTarget(appID: appID, alias: alias, replacing: replacing)
        } catch {
            pem.wipe()
            throw error
        }
        guard let authorization = await (biometric ? confirmWithBiometry() : confirmWithPassword()) else {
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
        await endAllGrants()
        return record
    }

    /// A failed import ends the grants only when it got as far as dropping the loaded key (a bad
    /// PEM or App ID leaves both alone).
    private func endGrantsIfKeyDropped() async {
        if await !vault.isKeyLoaded { await endAllGrants() }
    }
}
