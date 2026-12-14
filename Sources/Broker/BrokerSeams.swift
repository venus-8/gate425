import Foundation

/// What the broker needs from the vault: whether a key is imported, whether it is in memory, load
/// it with an authorizer's unlock, drop it. A protocol so the broker is tested without a keychain.
/// `Vault` conforms as it is.
protocol BrokerKeySource: Sendable {
    func isConfigured() async -> Bool
    var isKeyLoaded: Bool { get async }
    /// Consumes `authorization` (the vault invalidates it on return).
    func load(authorization: VaultAuthorization) async throws
    /// Consumes `phoneKey`, the K a phone released (the vault zeroes it on return).
    func load(phoneKey: SecretBytes) async throws
    func drop() async
}

extension Vault: BrokerKeySource {}

/// Result of listing installation repositories under a live grant. Never carries the
/// raw token: only the fingerprint and expiry needed for the audit trail.
struct InstallationRepositoriesResult: Sendable, Equatable {
    let names: [String]
    let truncated: Bool
    let tokenExpiresAt: Date
    let tokenFingerprint: String
    let cached: Bool
    let mintedRepositories: [String]
    let mintedPermissions: [String: String]
}

/// Mints installation tokens and owns their cache. The broker gives every grant its own minter
/// (and so its own token cache): a token is never handed to two grants, so its fingerprint in
/// the audit trail names one client. Ending a grant revokes the tokens that minter still holds,
/// then forgets them. One minter per grant stays.
protocol GitHubTokenMinting: Sendable {
    /// - Parameter preferredApp: when set, only that App is tried for `owner`; not installed
    ///   there fails without falling back to another App. When nil, list-order first installed wins.
    func installationToken(
        owner: String,
        repositories: [String]?,
        permissions: [String: String]?,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?
    ) async throws -> GitHubInstallationToken
    /// Mint (or reuse cache) inside the given scope, then `GET /installation/repositories`
    /// Never returns the raw token.
    func listAccessibleRepositories(
        owner: String,
        repositories: [String]?,
        permissions: [String: String]?,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?,
        limit: Int
    ) async throws -> InstallationRepositoriesResult
    /// The vault record id of the App that serves `owner` for this minter, once resolved.
    func servingApp(for owner: String) async -> GitHubAppRecord.ID?
    /// In-memory drain: mark ended, return still-unexpired token strings, forget every cache entry.
    func drainEndedGrant() async -> [String]
    /// Best-effort `DELETE /installation/token` for each string. Empty list returns immediately.
    func revokeInstallationTokens(_ tokens: [String]) async
}

extension GitHubTokenMinting {
    /// Drain then revoke each returned string (awaited). Provider tests use this path.
    func endGrant() async {
        let tokens = await drainEndedGrant()
        await revokeInstallationTokens(tokens)
    }
}

/// Per-grant Infisical access token. `InfisicalTokenMinter` conforms; the broker ends the grant
/// by calling `endGrant` (revoke + wipe) and does not await that from a path that blocks other
/// broker work. `apiHost` is the keychain blob's host for secret GET, never the
/// UserDefaults `displayHost`.
protocol InfisicalGrantMinting: Sendable {
    var apiHost: InfisicalHost { get }
    func token() async throws -> InfisicalAccessToken
    func endGrant() async
}

extension InfisicalTokenMinter: InfisicalGrantMinting {}

/// Per-grant Kubernetes ServiceAccount token. `KubernetesTokenMinter` conforms; the broker ends
/// the grant by calling `endGrant` (wipe + drop identity) without awaiting from a path that
/// blocks other broker work.
protocol KubernetesGrantMinting: Sendable {
    /// `grantEndsAt` is the broker's current grant end at call time. The minter follows it
    /// when the broker has moved it later (live-login extension).
    func token(expirationSeconds: Int?, grantEndsAt: Date) async throws -> KubernetesAccessToken
    func endGrant() async
}

extension KubernetesTokenMinter: KubernetesGrantMinting {}

/// Per-grant R2 credential hand-out. `R2CredentialMinter` conforms; the broker ends the grant
/// by calling `endGrant` (wipe) without awaiting from a path that blocks other broker work.
protocol R2GrantMinting: Sendable {
    /// `grantEndsAt` is the broker's current grant end at call time. The minter follows it
    /// when the broker has moved it later (live-login extension).
    func temporaryCredential(grantEndsAt: Date) async throws -> R2TemporaryCredential
    func endGrant() async
}

extension R2CredentialMinter: R2GrantMinting {}

/// Per-grant EVM wallet operations. Phrase wiped on `endGrant`.
protocol WalletGrantMinting: Sendable {
    func address(accountIndex: Int) async throws -> String
    func send(
        to: String,
        valueWei: String,
        rpcURL: String,
        accountIndex: Int,
        queue: WalletSendQueue,
        submit: WalletSubmit
    ) async throws -> WalletSendResult
    func endGrant() async
}

#if !GATE425_STORE
extension WalletMinter: WalletGrantMinting {}
#endif

extension GitHubProvider: GitHubTokenMinting {
    func listAccessibleRepositories(
        owner: String,
        repositories: [String]?,
        permissions: [String: String]?,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?,
        limit: Int
    ) async throws -> InstallationRepositoriesResult {
        let installation = try await resolveInstallation(
            owner: owner,
            preferredApp: preferredApp,
            preferredAppLabel: preferredAppLabel
        )
        let key = GitHubTokenCache.TokenKey(
            installationID: installation.installationID,
            repositories: repositories,
            permissions: permissions
        )
        let cachedBefore = await cache.token(for: key) != nil
        let minted = try await installationToken(
            owner: owner,
            repositories: repositories,
            permissions: permissions,
            preferredApp: preferredApp,
            preferredAppLabel: preferredAppLabel
        )
        let listed = try await client.listInstallationRepositories(token: minted.token, limit: limit)
        return InstallationRepositoriesResult(
            names: listed.names,
            truncated: listed.truncated,
            tokenExpiresAt: minted.expiresAt,
            tokenFingerprint: TokenFingerprint.of(minted.token),
            cached: cachedBefore,
            mintedRepositories: minted.repositories,
            mintedPermissions: minted.permissions
        )
    }

    func servingApp(for owner: String) async -> GitHubAppRecord.ID? {
        await cache.installation(for: owner)?.app
    }

    func drainEndedGrant() async -> [String] {
        await cache.drainEndedGrant()
    }

    func revokeInstallationTokens(_ tokens: [String]) async {
        guard !tokens.isEmpty else { return }
        for token in tokens {
            await revokeBestEffort(token)
        }
    }
}
