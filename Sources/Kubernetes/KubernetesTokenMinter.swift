import Foundation
import OSLog

/// Per-grant ServiceAccount-token minter.
///
/// The grant end is the one given at construction, moved later to the broker's current end on each
/// broker call (`token(expirationSeconds:grantEndsAt:)`), never earlier.
///
/// Lifetime clamped to the grant is `min(requested expiration_seconds or 3600, seconds left in
/// the grant, rounded up)`: a 720 s grant still mints a minute after it starts. The value sent is
/// that clamp minus 60 s (clock skew), raised to the 600 s floor when the request is 600...659.
/// A request under 600 is `bad_request` and does not call the API.
/// A grant whose seconds left minus 60 are under 600 does not call the API either: a
/// still-unexpired cached token whose expiry is at or before the grant end is served, otherwise
/// `bad_request` names the floor and a new login. A returned `expirationTimestamp` after the grant end is refused;
/// the margin is not added to that window. One cached token, re-minted when remaining life is
/// `≤ min(15 min, lifetime/4)`, or when the call names an `expiration_seconds` and the remaining
/// life is under that minus 60 s while the grant allows longer (#341). Single-flight: a call joins
/// a mint in flight unless it names a longer lifetime than that mint asked for.
///
/// A response whose `expirationTimestamp` has passed or is after the grant end is rejected
/// as `upstream_error` before caching. `endGrant`
/// drops the cache, wipes the master secret, removes the client identity, and a mint that
/// finishes afterwards is not returned. There is no revoke API for this token.
actor KubernetesTokenMinter {
    static let defaultExpirationSeconds = 3600
    static let minimumExpirationSeconds = 600
    /// Subtracted from the grant clamp before the 600 s floor. A server clock this far ahead
    /// still issues an `expirationTimestamp` at or before the grant end. The grant end
    /// remains the upper bound.
    static let clockSkewSeconds = 60
    static let maxReuseSkew: TimeInterval = 15 * 60

    private static let logger = Logger(subsystem: "app.gate425", category: "kubernetes")

    private var credential: KubernetesCredential
    private let client: KubernetesAPIClient
    private let clock: any GitHubClock
    /// Invariant (#373): follows the broker's grant end at each call (`token(expirationSeconds:grantEndsAt:)`),
    /// so an extension of a live login reaches the clamp, reuse and acceptance checks.
    private var grantEndsAt: Date

    private var cached: KubernetesAccessToken?
    /// The mint in flight and the lifetime it sent.
    private var mint: (seconds: Int, task: Task<KubernetesAccessToken, Error>)?
    private var ended = false

    init(
        credential: KubernetesCredential,
        client: KubernetesAPIClient,
        clock: any GitHubClock,
        grantEndsAt: Date
    ) {
        self.credential = credential
        self.client = client
        self.clock = clock
        self.grantEndsAt = grantEndsAt
        // Step A has no app-delegate hook. Part B also calls
        // `KubernetesIdentityPool.process.sweepStale()` at launch. A second call keeps any
        // label this pool has already retained, so two grants do not wipe each other.
        client.sweepStaleIdentities()
    }

    /// Broker path: `passed` is the broker's grant end at call time. The minter's end only moves
    /// later to match it (a live-login extension), never earlier. An ended minter ignores it.
    func token(expirationSeconds: Int?, grantEndsAt passed: Date) async throws -> KubernetesAccessToken {
        if !ended { grantEndsAt = max(grantEndsAt, passed) }
        return try await token(expirationSeconds: expirationSeconds)
    }

    /// `expirationSeconds` nil uses 3600. The value is the caller's request, before the grant clamp.
    func token(expirationSeconds: Int? = nil) async throws -> KubernetesAccessToken {
        guard !ended else {
            Self.logger.error("kubernetes minter refused: ended minter_grant_ends_at=\(self.grantEndsAt.formatted(.iso8601), privacy: .public)")
            throw KubernetesProviderError.grantEnded
        }
        if let expirationSeconds, expirationSeconds < Self.minimumExpirationSeconds {
            throw KubernetesProviderError.badRequest("expiration_seconds must be at least 600")
        }
        let requested = expirationSeconds ?? Self.defaultExpirationSeconds
        let room = secondsTheGrantAllows()
        if room < Self.minimumExpirationSeconds {
            if let cached, serveDespiteShortGrant(cached) {
                return cached
            }
            // Invariant: the minter's end follows the broker's grant end at each call, so this
            // line and the broker's refusal line agree on the end.
            Self.logger.error(
                "kubernetes minter refused: short grant clamped=\(room)s requested=\(requested)s minter_grant_ends_at=\(self.grantEndsAt.formatted(.iso8601), privacy: .public) now=\(self.clock.now().formatted(.iso8601), privacy: .public) cached=\(self.cached != nil)"
            )
            throw KubernetesProviderError.badRequest(
                "token lifetime is under 600 seconds; a new login is required"
            )
        }
        let wanted = min(requested - Self.clockSkewSeconds, room)
        let toSend = max(Self.minimumExpirationSeconds, wanted)
        // A call that names a lifetime needs a token covering it, as far as the grant allows. One
        // that names none takes any reusable token.
        let needed = expirationSeconds == nil ? 0 : wanted
        if let cached, isReusable(cached),
           cached.expiresAt.timeIntervalSince(clock.now()).rounded(.up) >= Double(needed) {
            return cached
        }
        if let mint, mint.seconds >= needed {
            let minted = try await mint.task.value
            try accept(minted)
            return minted
        }
        let credential = self.credential
        let client = self.client
        let task = Task {
            try await client.createToken(credential, expirationSeconds: toSend)
        }
        mint = (toSend, task)
        // A longer mint may have replaced this one while it was in flight.
        defer { if mint?.task == task { mint = nil } }
        do {
            let minted = try await task.value
            try accept(minted)
            cached = minted
            return minted
        } catch {
            if ended { throw KubernetesProviderError.grantEnded }
            throw error
        }
    }

    /// Drops the cache, wipes the master key or token, and removes the client identity.
    /// An in-flight TokenRequest is not cancelled: it has to finish so the minted value can
    /// be dropped instead of returned. Cancelling would not stop the apiserver issuing it.
    /// Async so it matches `KubernetesGrantMinting` / Infisical's fire-and-forget end.
    func endGrant() async {
        ended = true
        mint = nil
        cached = nil
        credential.wipeSecret()
        client.endAccess()
    }

    /// Seconds left in the grant, rounded up, minus the skew: the longest lifetime to send.
    private func secondsTheGrantAllows() -> Int {
        let remaining = grantEndsAt.timeIntervalSince(clock.now())
        let whole = remaining > 0 ? Int(remaining.rounded(.up)) : 0
        return whole - Self.clockSkewSeconds
    }

    /// Reuse while remaining life is greater than `min(15 min, lifetime/4)` and the expiry
    /// does not pass the grant end.
    private func isReusable(_ token: KubernetesAccessToken) -> Bool {
        let now = clock.now()
        guard token.expiresAt <= grantEndsAt, !token.isExpired(at: now) else { return false }
        let lifetime = token.expiresAt.timeIntervalSince(token.issuedAt)
        guard lifetime > 0 else { return false }
        let skew = min(Self.maxReuseSkew, lifetime / 4)
        return token.expiresAt.timeIntervalSince(now) > skew
    }

    /// The grant is too short to mint. Serve a cached token that is still inside the grant.
    private func serveDespiteShortGrant(_ token: KubernetesAccessToken) -> Bool {
        token.expiresAt <= grantEndsAt && !token.isExpired(at: clock.now())
    }

    private func accept(_ token: KubernetesAccessToken) throws {
        if ended {
            Self.logger.error(
                "kubernetes token minted after endGrant dropped \(TokenFingerprint.of(token.token), privacy: .public)"
            )
            throw KubernetesProviderError.grantEnded
        }
        guard !token.isExpired(at: clock.now()) else {
            throw KubernetesProviderError.expiredToken
        }
        if token.expiresAt > grantEndsAt {
            Self.logger.error(
                "kubernetes token expiry is after the grant end \(TokenFingerprint.of(token.token), privacy: .public)"
            )
            throw KubernetesProviderError.upstream(
                status: 200,
                message: "token expirationTimestamp is after the grant end"
            )
        }
    }
}
