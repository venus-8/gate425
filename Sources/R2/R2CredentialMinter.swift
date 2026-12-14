import Foundation

/// Per-grant R2 credential hand-out. Caches the parent access key id and secret until
/// `endGrant`. No JWT. Expiry equals the grant end: the one given at construction, moved later to
/// the broker's current end on each broker call (`temporaryCredential(grantEndsAt:)`), never earlier.
actor R2CredentialMinter {
    private var credential: R2Credential
    /// Invariant (#375): follows the broker's grant end at each call, so an extension of a live
    /// grant reaches the `Expiration` handed out.
    private var grantEndsAt: Date
    private var cached: R2TemporaryCredential?
    private var ended = false

    init(credential: R2Credential, clock: any GitHubClock, grantEndsAt: Date) {
        self.credential = credential
        self.grantEndsAt = grantEndsAt
        _ = clock
    }

    /// Returns the cached parent fields, or copies them once with `Expiration` = grant end.
    /// `passed` is the broker's grant end at call time: the minter's end only moves later to match
    /// it (a live-login extension), never earlier, and a cached credential is re-stamped.
    func temporaryCredential(grantEndsAt passed: Date) throws -> R2TemporaryCredential {
        guard !ended else { throw R2ProviderError.grantEnded }
        grantEndsAt = max(grantEndsAt, passed)
        let exp = Int(grantEndsAt.timeIntervalSince1970.rounded(.down))
        let expiration = Date(timeIntervalSince1970: TimeInterval(exp))
        if let cached, cached.expiration == expiration { return cached }
        if let cached {
            let moved = R2TemporaryCredential(
                accessKeyId: cached.accessKeyId,
                secretAccessKey: cached.secretAccessKey,
                sessionToken: cached.sessionToken,
                expiration: expiration
            )
            self.cached = moved
            return moved
        }
        guard let secretText = utf8String(credential.secretAccessKey), !secretText.isEmpty else {
            throw R2ProviderError.malformedResponse("credential secret is empty")
        }
        let minted = R2TemporaryCredential(
            accessKeyId: credential.accessKeyId,
            secretAccessKey: secretText,
            sessionToken: credential.sessionToken,
            expiration: expiration
        )
        cached = minted
        return minted
    }

    /// Drops the cache and wipes the parent secret. Async to match other grant minters.
    func endGrant() async {
        ended = true
        cached = nil
        credential.wipeSecret()
    }
}

private func utf8String(_ secret: SecretBytes) -> String? {
    secret.withUnsafeBytes { raw in
        guard raw.count > 0 else { return "" }
        return String(bytes: raw, encoding: .utf8)
    }
}
