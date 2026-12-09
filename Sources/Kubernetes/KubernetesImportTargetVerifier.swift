import Foundation

/// Proves a master kubeconfig can TokenRequest for the named Namespace/ServiceAccount.
///
/// Same client path as mint: short `expirationSeconds` at the product floor (600), discard the
/// token, no grant. A throwaway record id installs any client-certificate identity under a label
/// that is not a stored cluster; `endAccess` releases it on every path so import verify never
/// leaves keychain items behind.
enum KubernetesImportTargetVerifier {
    /// Matches `KubernetesTokenMinter.minimumExpirationSeconds` — the API rejects lower values.
    static let expirationSeconds = KubernetesTokenMinter.minimumExpirationSeconds

    /// Runs one TokenRequest for `credential.namespace` / `credential.serviceAccount`.
    /// `makeClient` is the production `KubernetesAPIClient.make` over `KubernetesIdentityPool.process`,
    /// or a test stand-in. The returned token is dropped; the caller never stores it.
    static func verify(
        _ credential: KubernetesCredential,
        makeClient: (UUID) -> KubernetesAPIClient = { recordID in
            KubernetesAPIClient.make(
                recordID: recordID,
                pool: KubernetesIdentityPool.process
            )
        }
    ) async throws {
        let recordID = UUID()
        let client = makeClient(recordID)
        defer { client.endAccess() }
        _ = try await client.createToken(credential, expirationSeconds: expirationSeconds)
    }
}
