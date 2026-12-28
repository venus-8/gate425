import Foundation

/// Thin GitHub App HTTP client: installation lookup and scoped access-token mint.
///
/// Session is injected (ephemeral, no cookies, no URL cache, explicit timeouts). The JWT is
/// passed per call from `AppJWTSource`; this type never stores it.
struct GitHubAPIClient: Sendable {
    let session: URLSession
    let baseURL: URL

    static let apiVersion = "2022-11-28"
    static let userAgent = "gate425"
    static let accept = "application/vnd.github+json"

    /// Default production base.
    static let githubAPI = URL(string: "https://api.github.com")!

    /// Request timeout (seconds) for a single HTTP exchange.
    static let requestTimeout: TimeInterval = 30
    /// Resource timeout (seconds) covering redirects and body transfer.
    static let resourceTimeout: TimeInterval = 60

    init(session: URLSession, baseURL: URL = GitHubAPIClient.githubAPI) {
        self.session = session
        self.baseURL = baseURL
    }

    /// Ephemeral session: no cookies, no URL cache, explicit timeouts. `protocolClasses` is for
    /// hermetic tests (`URLProtocol` stubs); production leaves it nil.
    static func makeSession(protocolClasses: [AnyClass]? = nil) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = requestTimeout
        configuration.timeoutIntervalForResource = resourceTimeout
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        if let protocolClasses {
            configuration.protocolClasses = protocolClasses
        }
        return URLSession(configuration: configuration)
    }

    /// `GET /users/{owner}/installation`, then `GET /orgs/{owner}/installation` on 404.
    /// Both 404 → `notInstalled`. Any other non-2xx → `upstream`.
    func installationID(owner: String, jwt: String) async throws -> Int {
        let userURL = baseURL
            .appending(path: "users")
            .appending(path: owner)
            .appending(path: "installation")
        let userResponse = try await getJSON(url: userURL, jwt: jwt)
        if (200..<300).contains(userResponse.status) {
            return try parseInstallationID(userResponse.data)
        }
        if userResponse.status != 404 {
            throw GitHubProviderError.upstream(
                status: userResponse.status,
                message: githubMessage(userResponse.data)
            )
        }

        let orgURL = baseURL
            .appending(path: "orgs")
            .appending(path: owner)
            .appending(path: "installation")
        let orgResponse = try await getJSON(url: orgURL, jwt: jwt)
        if (200..<300).contains(orgResponse.status) {
            return try parseInstallationID(orgResponse.data)
        }
        if orgResponse.status == 404 {
            throw GitHubProviderError.notInstalled(owner: owner)
        }
        throw GitHubProviderError.upstream(
            status: orgResponse.status,
            message: githubMessage(orgResponse.data)
        )
    }

    /// `POST /app/installations/{id}/access_tokens`.
    /// Omits `repositories` when `nil` (owner-wide). Omits `permissions` when `nil` or empty.
    func createAccessToken(
        installationID: Int,
        jwt: String,
        repositories: [String]?,
        permissions: [String: String]?
    ) async throws -> GitHubInstallationToken {
        let url = baseURL
            .appending(path: "app")
            .appending(path: "installations")
            .appending(path: "\(installationID)")
            .appending(path: "access_tokens")
        let bodyData = try encodeAccessTokenBody(repositories: repositories, permissions: permissions)
        let response = try await postJSON(url: url, jwt: jwt, body: bodyData)
        guard (200..<300).contains(response.status) else {
            throw GitHubProviderError.upstream(
                status: response.status,
                message: githubMessage(response.data)
            )
        }
        return try parseAccessToken(response.data)
    }

    /// `GET /app` authenticated as the App (JWT). Returns GitHub's App id, name and slug.
    func getApp(jwt: String) async throws -> GitHubAppInfo {
        let url = baseURL.appending(path: "app")
        let response = try await getJSON(url: url, bearer: jwt)
        guard (200..<300).contains(response.status) else {
            throw GitHubProviderError.upstream(
                status: response.status,
                message: githubMessage(response.data)
            )
        }
        return try parseAppInfo(response.data)
    }

    /// `GET /app/installations` (first page). Each entry is an installation id and the account login.
    func listInstallations(jwt: String) async throws -> [GitHubAppInstallation] {
        let url = baseURL.appending(path: "app").appending(path: "installations")
        let response = try await getJSON(url: url, bearer: jwt)
        guard (200..<300).contains(response.status) else {
            throw GitHubProviderError.upstream(
                status: response.status,
                message: githubMessage(response.data)
            )
        }
        return try parseInstallations(response.data)
    }

    /// `DELETE /installation/token` with the installation token as Bearer. Expects 204.
    /// The caller forgets `token` after this returns; this method does not log or retain it.
    func revokeInstallationToken(_ token: String) async throws {
        let url = baseURL.appending(path: "installation").appending(path: "token")
        var request = URLRequest(url: url)
        request.httpMethod = "DELETE"
        applyHeaders(&request, bearer: token)
        let response = try await perform(request)
        guard response.status == 204 || (200..<300).contains(response.status) else {
            throw GitHubProviderError.upstream(
                status: response.status,
                message: githubMessage(response.data)
            )
        }
    }

    /// Soft cap for `GET /installation/repositories` under a live grant. Paging stops here, and
    /// the reply sets `truncated: true` when GitHub's `total_count` is above it.
    static let installationRepositoriesCap = 1000
    /// GitHub's max `per_page` for that endpoint.
    static let installationRepositoriesPageSize = 100

    /// `GET /installation/repositories` with the installation token as Bearer. Pages until
    /// exhausted or `limit` names (default ``installationRepositoriesCap``). Returns bare
    /// repository names only; never logs or retains `token`.
    func listInstallationRepositories(
        token: String,
        limit: Int = GitHubAPIClient.installationRepositoriesCap
    ) async throws -> (names: [String], truncated: Bool) {
        let cap = max(0, limit)
        guard cap > 0 else { return ([], false) }
        var names: [String] = []
        var total: Int?
        var page = 1
        while names.count < cap {
            let remaining = cap - names.count
            let perPage = min(Self.installationRepositoriesPageSize, remaining)
            var components = URLComponents(
                url: baseURL.appending(path: "installation").appending(path: "repositories"),
                resolvingAgainstBaseURL: false
            )!
            components.queryItems = [
                URLQueryItem(name: "per_page", value: String(perPage)),
                URLQueryItem(name: "page", value: String(page)),
            ]
            guard let url = components.url else {
                throw GitHubProviderError.malformedResponse("installation/repositories URL")
            }
            let response = try await getJSON(url: url, bearer: token)
            guard (200..<300).contains(response.status) else {
                throw GitHubProviderError.upstream(
                    status: response.status,
                    message: githubMessage(response.data)
                )
            }
            let (pageNames, pageTotal) = try parseInstallationRepositoryPage(response.data)
            total = pageTotal ?? total
            names.append(contentsOf: pageNames)
            if pageNames.count < perPage {
                return (names, false)
            }
            page += 1
        }
        // A full page at the cap is not evidence of more; `total_count` is. A reply without it
        // counts as truncated.
        return (Array(names.prefix(cap)), total.map { $0 > cap } ?? true)
    }

    private func parseInstallationRepositoryPage(_ data: Data) throws -> (names: [String], total: Int?) {
        let root: Any
        if data.isEmpty {
            root = [String: Any]()
        } else {
            root = try JSONSerialization.jsonObject(with: data)
        }
        guard let object = root as? [String: Any] else {
            throw GitHubProviderError.malformedResponse("installation/repositories body is not an object")
        }
        guard let repos = object["repositories"] as? [[String: Any]] else {
            throw GitHubProviderError.malformedResponse("installation/repositories missing repositories")
        }
        let names = repos.compactMap { item -> String? in
            guard let name = item["name"] as? String, !name.isEmpty else { return nil }
            return name
        }
        return (names, object["total_count"] as? Int)
    }

    // MARK: - HTTP

    private struct JSONResponse: Sendable {
        let status: Int
        let data: Data
    }

    private func getJSON(url: URL, bearer: String) async throws -> JSONResponse {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        applyHeaders(&request, bearer: bearer)
        return try await perform(request)
    }

    /// JWT-authenticated GET (App JWT for `/app` and installation lookup).
    private func getJSON(url: URL, jwt: String) async throws -> JSONResponse {
        try await getJSON(url: url, bearer: jwt)
    }

    private func postJSON(url: URL, jwt: String, body: Data) async throws -> JSONResponse {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        applyHeaders(&request, bearer: jwt)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        return try await perform(request)
    }

    private func applyHeaders(_ request: inout URLRequest, bearer: String) {
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.setValue(Self.accept, forHTTPHeaderField: "Accept")
        request.setValue(Self.apiVersion, forHTTPHeaderField: "X-GitHub-Api-Version")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
    }

    private func perform(_ request: URLRequest) async throws -> JSONResponse {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw GitHubProviderError.malformedResponse("non-HTTP response")
        }
        return JSONResponse(status: http.statusCode, data: data)
    }

    // MARK: - Encode / parse

    private func encodeAccessTokenBody(
        repositories: [String]?,
        permissions: [String: String]?
    ) throws -> Data {
        var object: [String: Any] = [:]
        if let repositories {
            object["repositories"] = repositories
        }
        if let permissions, !permissions.isEmpty {
            object["permissions"] = permissions
        }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    private func jsonObject(_ data: Data) throws -> [String: Any] {
        if data.isEmpty { return [:] }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw GitHubProviderError.malformedResponse("JSON body is not an object")
        }
        return object
    }

    private func parseInstallationID(_ data: Data) throws -> Int {
        let object = try jsonObject(data)
        if let id = object["id"] as? Int {
            return id
        }
        if let id = object["id"] as? Int64 {
            return Int(id)
        }
        if let number = object["id"] as? NSNumber {
            return number.intValue
        }
        throw GitHubProviderError.malformedResponse("installation id missing")
    }

    private func parseAppInfo(_ data: Data) throws -> GitHubAppInfo {
        let object = try jsonObject(data)
        let id = try parseIntID(object["id"], field: "app id")
        guard let name = object["name"] as? String, !name.isEmpty else {
            throw GitHubProviderError.malformedResponse("app name missing")
        }
        let slug = (object["slug"] as? String) ?? ""
        return GitHubAppInfo(id: id, name: name, slug: slug)
    }

    private func parseInstallations(_ data: Data) throws -> [GitHubAppInstallation] {
        let root: Any
        if data.isEmpty {
            root = []
        } else {
            root = try JSONSerialization.jsonObject(with: data)
        }
        let array: [[String: Any]]
        if let direct = root as? [[String: Any]] {
            array = direct
        } else if let object = root as? [String: Any], let wrapped = object["installations"] as? [[String: Any]] {
            array = wrapped
        } else {
            throw GitHubProviderError.malformedResponse("installations body is not an array")
        }
        return try array.map { item in
            let id = try parseIntID(item["id"], field: "installation id")
            guard let account = item["account"] as? [String: Any],
                  let login = account["login"] as? String, !login.isEmpty
            else {
                throw GitHubProviderError.malformedResponse("installation account.login missing")
            }
            return GitHubAppInstallation(id: id, accountLogin: login)
        }
    }

    private func parseIntID(_ value: Any?, field: String) throws -> Int {
        if let id = value as? Int { return id }
        if let id = value as? Int64 { return Int(id) }
        if let number = value as? NSNumber { return number.intValue }
        throw GitHubProviderError.malformedResponse("\(field) missing")
    }

    private func parseAccessToken(_ data: Data) throws -> GitHubInstallationToken {
        let object = try jsonObject(data)
        guard let token = object["token"] as? String, !token.isEmpty else {
            throw GitHubProviderError.malformedResponse("access_tokens response missing token")
        }
        guard let expiresRaw = object["expires_at"] as? String,
              let expiresAt = Self.parseExpiresAt(expiresRaw)
        else {
            throw GitHubProviderError.malformedResponse("access_tokens response missing expires_at")
        }
        var permissions: [String: String] = [:]
        if let rawPermissions = object["permissions"] as? [String: Any] {
            for (key, value) in rawPermissions {
                if let string = value as? String {
                    permissions[key] = string
                }
            }
        }
        var repositories: [String] = []
        if let repos = object["repositories"] as? [[String: Any]] {
            repositories = repos.compactMap { $0["name"] as? String }
        }
        return GitHubInstallationToken(
            token: token,
            expiresAt: expiresAt,
            permissions: permissions,
            repositories: repositories
        )
    }

    private func githubMessage(_ data: Data) -> String {
        guard let object = try? jsonObject(data),
              let message = object["message"] as? String
        else {
            return ""
        }
        return message
    }

    static func parseExpiresAt(_ raw: String) -> Date? {
        let withFractional = ISO8601DateFormatter()
        withFractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFractional.date(from: raw) { return date }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: raw)
    }
}
