import Foundation

/// Per-grant R2 credential hand-out. Caches the parent access key id and secret until
/// `endGrant`. No JWT. Expiry equals the grant end (approval + N minutes snapshot).
actor R2CredentialMinter {
    private var credential: R2Credential
    private let grantEndsAt: Date
    private var cached: R2TemporaryCredential?
    private var ended = false

    init(credential: R2Credential, clock: any GitHubClock, grantEndsAt: Date) {
        self.credential = credential
        self.grantEndsAt = grantEndsAt
        _ = clock
    }

    /// Returns the cached parent fields, or copies them once with `Expiration` = grant end.
    func temporaryCredential() throws -> R2TemporaryCredential {
        guard !ended else { throw R2ProviderError.grantEnded }
        if let cached { return cached }
        guard let secretText = utf8String(credential.secretAccessKey), !secretText.isEmpty else {
            throw R2ProviderError.malformedResponse("credential secret is empty")
        }
        let exp = Int(grantEndsAt.timeIntervalSince1970.rounded(.down))
        let minted = R2TemporaryCredential(
            accessKeyId: credential.accessKeyId,
            secretAccessKey: secretText,
            sessionToken: credential.sessionToken,
            expiration: Date(timeIntervalSince1970: TimeInterval(exp))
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
