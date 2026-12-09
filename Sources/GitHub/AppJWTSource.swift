import Foundation

/// Supplies short-lived GitHub App JWTs, one App at a time. The vault implements this;
/// tests pass a fake. The JWT itself is never cached here — only the installation access token
/// derived from it is.
protocol AppJWTSource: Sendable {
    /// The configured Apps in list order: the order owner → App resolution tries them.
    func appsInOrder() async -> [GitHubAppRecord.ID]
    /// A fresh JWT signed with `app`'s key, `iss` its App ID.
    func appJWT(for app: GitHubAppRecord.ID) async throws -> String
}
