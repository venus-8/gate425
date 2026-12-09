import Foundation

/// Validated Infisical base URL: `https` only; host required; optional
/// port and path prefix for self-hosted; no query, fragment, user or password. Trailing `/` is
/// stripped. Login and revoke URLs are built by appending the Universal Auth paths under this
/// prefix.
struct InfisicalHost: Hashable, Sendable, Codable {
    /// Canonical absolute URL (scheme + host + optional port + optional path prefix).
    let url: URL

    enum ParseError: Error, Equatable, Sendable {
        case empty
        case malformed
        case notHTTPS
        case missingHost
        case userInfoForbidden
        case queryOrFragmentForbidden
    }

    static let loginPathComponents = ["api", "v1", "auth", "universal-auth", "login"]
    static let revokePathComponents = ["api", "v1", "auth", "token", "revoke"]

    var loginURL: URL { appending(Self.loginPathComponents) }
    var revokeURL: URL { appending(Self.revokePathComponents) }

    /// Absolute string without a trailing slash (except the origin form never ends with `/` here).
    var displayString: String { url.absoluteString }

    static func parse(_ string: String) throws -> InfisicalHost {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ParseError.empty }
        guard var components = URLComponents(string: trimmed) else { throw ParseError.malformed }
        guard let scheme = components.scheme?.lowercased(), scheme == "https" else {
            throw ParseError.notHTTPS
        }
        components.scheme = "https"
        guard let host = components.host, !host.isEmpty else { throw ParseError.missingHost }
        if components.user != nil || components.percentEncodedUser != nil
            || components.password != nil || components.percentEncodedPassword != nil
        {
            throw ParseError.userInfoForbidden
        }
        if components.query != nil || components.percentEncodedQuery != nil
            || components.fragment != nil || components.percentEncodedFragment != nil
        {
            throw ParseError.queryOrFragmentForbidden
        }
        var path = components.percentEncodedPath
        if path.hasSuffix("/"), path != "/" {
            path = String(path.dropLast())
        }
        if path == "/" { path = "" }
        components.percentEncodedPath = path
        components.query = nil
        components.fragment = nil
        guard let url = components.url else { throw ParseError.malformed }
        return InfisicalHost(url: url)
    }

    init(url: URL) {
        self.url = url
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self = try InfisicalHost.parse(raw)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(url.absoluteString)
    }

    private func appending(_ components: [String]) -> URL {
        components.reduce(url) { partial, component in
            partial.appending(path: component)
        }
    }
}
