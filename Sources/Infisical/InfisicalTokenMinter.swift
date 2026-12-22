import Foundation
import OSLog

/// Per-grant Infisical access-token minter. Caches one token and reuses
/// it while `now < expiresAt − min(15 min, lifetime/4)`. Concurrent `token()` callers share one
/// in-flight login (Infisical locks an identity out after 3 failed logins in 30 s). Remembers
/// every issued token; `endGrant` revokes each still-live one best-effort, wipes the credential
/// secret, and makes later `token()` throw.
///
/// After every `await` in `token()`, `ended` is re-checked: a login that finishes after
/// `endGrant()` started is revoked best-effort and never returned (actor re-entrancy).
actor InfisicalTokenMinter {
    static let maxReuseSkew: TimeInterval = 15 * 60

    private static let logger = Logger(subsystem: "app.gate425", category: "infisical")

    private var credential: InfisicalCredential
    private let client: InfisicalAPIClient
    private let clock: any GitHubClock

    private var cached: InfisicalAccessToken?
    private var issued: [InfisicalAccessToken] = []
    private var loginTask: Task<InfisicalAccessToken, Error>?
    private var ended = false

    /// Host from the keychain credential (login and secret GET). Survives `endGrant` wipe.
    nonisolated let apiHost: InfisicalHost
    nonisolated let allowedSecrets: Set<InfisicalSecretLocation>?

    init(credential: InfisicalCredential, client: InfisicalAPIClient, clock: any GitHubClock) {
        self.credential = credential
        self.apiHost = credential.host
        self.allowedSecrets = credential.allowedSecrets.map { Set($0) }
        self.client = client
        self.clock = clock
    }

    /// Returns a still-fresh cached token, or logs in again. Single-flight across concurrent calls.
    func token() async throws -> InfisicalAccessToken {
        guard !ended else { throw InfisicalProviderError.grantEnded }
        if let cached, isReusable(cached) {
            return cached
        }
        if let loginTask {
            let minted = try await loginTask.value
            try await discardIfEnded(minted)
            return minted
        }
        let credential = self.credential
        let client = self.client
        let task = Task {
            try await client.login(credential)
        }
        loginTask = task
        do {
            let minted = try await task.value
            loginTask = nil
            try await discardIfEnded(minted)
            cached = minted
            issued.append(minted)
            return minted
        } catch {
            loginTask = nil
            throw error
        }
    }

    /// Revokes every issued token that is not yet expired (best effort), wipes the client secret,
    /// and ends the grant. A revoke failure is logged with the token fingerprint and never thrown.
    /// In-flight login is not cancelled: it must finish so `token()` can revoke the minted value
    /// after `ended` is set (URLSession login is cancellation-aware and would drop the token).
    func endGrant() async {
        ended = true
        loginTask = nil
        cached = nil
        let now = clock.now()
        let live = issued.filter { !$0.isExpired(at: now) }
        issued.removeAll()
        for token in live {
            await revokeBestEffort(token)
        }
        credential.wipeSecret()
    }

    /// Reuse while remaining life is greater than `min(15 min, lifetime/4)`.
    private func isReusable(_ token: InfisicalAccessToken) -> Bool {
        let now = clock.now()
        let lifetime = token.expiresAt.timeIntervalSince(token.issuedAt)
        guard lifetime > 0 else { return false }
        let skew = min(Self.maxReuseSkew, lifetime / 4)
        return token.expiresAt.timeIntervalSince(now) > skew
    }

    /// If `endGrant` ran during the login await, revoke the mint and throw — never cache or return it.
    private func discardIfEnded(_ token: InfisicalAccessToken) async throws {
        guard ended else { return }
        await revokeBestEffort(token)
        throw InfisicalProviderError.grantEnded
    }

    private func revokeBestEffort(_ token: InfisicalAccessToken) async {
        do {
            try await client.revoke(token, host: credential.host)
        } catch {
            Self.logger.error(
                "infisical revoke failed for token \(TokenFingerprint.of(token.token), privacy: .public): \(String(describing: error), privacy: .public)"
            )
        }
    }
}
