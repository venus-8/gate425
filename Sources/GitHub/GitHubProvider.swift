import Foundation
import OSLog

/// Mints a GitHub App installation access token for `(owner, repositories?, permissions?)`.
///
/// Pipeline step 6: the App installed at the owner (first in list
/// order, or the one `preferredApp` names, cached per owner) → JWT of that App
/// `AppJWTSource` → scoped `POST …/access_tokens` → in-memory token cache while the
/// request's minimum remaining lifetime is met. Ending the grant drains live tokens for revoke.
struct GitHubProvider: Sendable {
    private static let logger = Logger(subsystem: "app.gate425", category: "github")

    let jwtSource: any AppJWTSource
    let client: GitHubAPIClient
    let cache: GitHubTokenCache

    init(
        jwtSource: any AppJWTSource,
        session: URLSession,
        cache: GitHubTokenCache,
        baseURL: URL = GitHubAPIClient.githubAPI
    ) {
        self.jwtSource = jwtSource
        self.client = GitHubAPIClient(session: session, baseURL: baseURL)
        self.cache = cache
    }

    init(jwtSource: any AppJWTSource, client: GitHubAPIClient, cache: GitHubTokenCache) {
        self.jwtSource = jwtSource
        self.client = client
        self.cache = cache
    }

    /// Returns a scoped installation token, reusing a still-fresh cache entry when present.
    ///
    /// - Parameters:
    ///   - owner: GitHub user or org login.
    ///   - repositories: repo names to narrow to; `nil` → owner-wide token (field omitted).
    ///   - permissions: permission map to request; `nil` or empty → field omitted.
    ///   - preferredApp: when set, only this App is used; not installed → `notInstalled`
    ///     naming `preferredAppLabel` (or the App id), with no fallback to another App.
    ///   - preferredAppLabel: display label for the not-installed message (alias or App id).
    ///   - minRemainingMinutes: inclusive minimum lifetime; omitted uses the strict 45-minute default.
    func installationToken(
        owner: String,
        repositories: [String]? = nil,
        permissions: [String: String]? = nil,
        preferredApp: GitHubAppRecord.ID? = nil,
        preferredAppLabel: String? = nil,
        minRemainingMinutes: Int? = nil
    ) async throws -> GitHubInstallationToken {
        if await cache.hasEnded() {
            throw GitHubProviderError.grantEnded
        }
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
        if let hit = await cache.token(for: key, minimumRemainingMinutes: minRemainingMinutes) {
            return hit
        }
        let jwt = try await jwtSource.appJWT(for: installation.app)
        let minted = try await client.createAccessToken(
            installationID: installation.installationID,
            jwt: jwt,
            repositories: repositories,
            permissions: permissions
        )
        if let minRemainingMinutes,
           !(await cache.meetsMinimumRemainingLifetime(minted, minutes: minRemainingMinutes)) {
            await revokeBestEffort(minted.token)
            throw GitHubProviderError.minimumRemainingLifetimeNotMet(minutes: minRemainingMinutes)
        }
        // Do not cancel the URLSession task: cancelling can drop the token before revoke.
        let stored = await cache.store(minted, for: key)
        if stored == .ended {
            await revokeBestEffort(minted.token)
            throw GitHubProviderError.grantEnded
        }
        return minted
    }

    /// Which App serves `owner`: with `preferredApp`, only that App is tried; without
    /// it, Apps are tried in list order and the first one installed at `owner` wins. The
    /// (App, installation) pair is cached for this cache's grant. Only `notInstalled` moves on to
    /// the next App (when no preferred App): any other failure ends the lookup. No App →
    /// `VaultError.notConfigured`; none installed → `notInstalled(owner:)`.
    func resolveInstallation(
        owner: String,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?
    ) async throws -> GitHubTokenCache.Installation {
        if let preferredApp {
            if let cached = await cache.installation(for: owner), cached.app == preferredApp {
                return cached
            }
            let jwt = try await jwtSource.appJWT(for: preferredApp)
            let id: Int
            do {
                id = try await client.installationID(owner: owner, jwt: jwt)
            } catch GitHubProviderError.notInstalled {
                throw GitHubProviderError.notInstalled(owner: owner, app: preferredAppLabel)
            }
            let installation = GitHubTokenCache.Installation(app: preferredApp, installationID: id)
            await cache.storeInstallation(installation, for: owner)
            return installation
        }

        if let cached = await cache.installation(for: owner) {
            return cached
        }
        let apps = await jwtSource.appsInOrder()
        guard !apps.isEmpty else { throw VaultError.notConfigured }
        for app in apps {
            let jwt = try await jwtSource.appJWT(for: app)
            let id: Int
            do {
                id = try await client.installationID(owner: owner, jwt: jwt)
            } catch GitHubProviderError.notInstalled {
                continue
            }
            let installation = GitHubTokenCache.Installation(app: app, installationID: id)
            await cache.storeInstallation(installation, for: owner)
            return installation
        }
        throw GitHubProviderError.notInstalled(owner: owner)
    }

    /// Best-effort `DELETE /installation/token`. Logs the fingerprint only; never throws.
    func revokeBestEffort(_ token: String) async {
        do {
            try await client.revokeInstallationToken(token)
        } catch {
            Self.logger.error(
                "github revoke failed for token \(TokenFingerprint.of(token), privacy: .public): \(String(describing: error), privacy: .public)"
            )
        }
    }
}
