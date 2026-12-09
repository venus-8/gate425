import Foundation

/// Validated Kubernetes API server URL. `https` only; host required;
/// optional port and path prefix; no query, fragment, user or password. A trailing `/` is
/// stripped. TokenRequest URLs append `/api/v1/namespaces/{namespace}/serviceaccounts/{name}/token`
/// under this prefix. Same shape as `InfisicalHost`.
struct KubernetesHost: Hashable, Sendable, Codable {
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

    var displayString: String { url.absoluteString }

    /// Host, and port when the URL has one, for the UserDefaults record (`serverHost`).
    /// Not a request URL: the blob's `server` is what the client calls.
    var serverHost: String {
        guard var host = url.host, !host.isEmpty else { return "" }
        if host.contains(":") { host = "[\(host)]" }
        if let port = url.port { return "\(host):\(port)" }
        return host
    }

    static func parse(_ string: String) throws -> KubernetesHost {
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
        return KubernetesHost(url: url)
    }

    init(url: URL) {
        self.url = url
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self = try KubernetesHost.parse(try container.decode(String.self))
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(url.absoluteString)
    }

    /// `POST` target for a TokenRequest. `namespace` and `serviceAccount` are single path
    /// segments; `appending(path:)` percent-encodes them.
    func tokenURL(namespace: String, serviceAccount: String) -> URL {
        serviceAccountURL(namespace: namespace, serviceAccount: serviceAccount)
            .appending(path: "token")
    }

    /// `GET`/`POST` `/api/v1/namespaces`.
    func namespacesURL() -> URL {
        url.appending(path: "api").appending(path: "v1").appending(path: "namespaces")
    }

    /// `GET`/`POST` `/api/v1/namespaces/{namespace}`.
    func namespaceURL(_ namespace: String) -> URL {
        namespacesURL().appending(path: namespace)
    }

    /// `GET`/`POST` `/api/v1/namespaces/{namespace}/serviceaccounts`.
    func serviceAccountsURL(namespace: String) -> URL {
        namespaceURL(namespace).appending(path: "serviceaccounts")
    }

    /// One ServiceAccount resource URL.
    func serviceAccountURL(namespace: String, serviceAccount: String) -> URL {
        serviceAccountsURL(namespace: namespace).appending(path: serviceAccount)
    }

    /// `GET`/`POST` `/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/rolebindings`.
    func roleBindingsURL(namespace: String) -> URL {
        url
            .appending(path: "apis")
            .appending(path: "rbac.authorization.k8s.io")
            .appending(path: "v1")
            .appending(path: "namespaces")
            .appending(path: namespace)
            .appending(path: "rolebindings")
    }

    /// `POST` `/apis/rbac.authorization.k8s.io/v1/clusterroles`.
    func clusterRolesURL() -> URL {
        url
            .appending(path: "apis")
            .appending(path: "rbac.authorization.k8s.io")
            .appending(path: "v1")
            .appending(path: "clusterroles")
    }

    /// `GET`/`PUT` `/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}`.
    func clusterRoleURL(name: String) -> URL {
        clusterRolesURL().appending(path: name)
    }

    /// `POST` `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`.
    func clusterRoleBindingsURL() -> URL {
        url
            .appending(path: "apis")
            .appending(path: "rbac.authorization.k8s.io")
            .appending(path: "v1")
            .appending(path: "clusterrolebindings")
    }
}
