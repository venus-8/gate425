import Foundation

/// Thin Infisical Universal Auth HTTP client: login, revoke, and one-secret GET.
///
/// Session is ephemeral (no cookies, no URL cache, 30 s request / 60 s resource). Redirects are
/// refused: a per-session task delegate completes redirection
/// `nil`, so a 3xx surfaces as `redirectRefused` and the Location is never requested. Secret GET
/// uses the same session and maps every non-success into a miss (never throws for a single item).
struct InfisicalAPIClient: Sendable {
    let session: URLSession
    let clock: any GitHubClock

    static let requestTimeout: TimeInterval = 30
    static let resourceTimeout: TimeInterval = 60
    static let userAgent = "gate425"

    /// Outcome of one `GET /api/v4/secrets/{name}`. Miss messages never carry secret values.
    enum SecretFetchResult: Sendable, Equatable {
        case value(String)
        case miss(message: String)
    }

    init(session: URLSession, clock: any GitHubClock = SystemGitHubClock()) {
        self.session = session
        self.clock = clock
    }

    /// Ephemeral session that refuses HTTP redirects. `protocolClasses` is for hermetic tests.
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
        return URLSession(
            configuration: configuration,
            // Never follow redirects: the login POST carries the client secret.
            delegate: RefuseRedirectsDelegate(),
            delegateQueue: nil
        )
    }

    /// `POST <loginURL>` body `{clientId, clientSecret[, organizationSlug]}`. No Authorization.
    func login(_ credential: InfisicalCredential) async throws -> InfisicalAccessToken {
        let url = credential.host.loginURL
        var body: [String: String] = [
            "clientId": credential.clientId,
            "clientSecret": try secretUTF8(credential.clientSecret),
        ]
        if let slug = credential.organizationSlug {
            body["organizationSlug"] = slug
        }
        let bodyData = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        let response = try await postJSON(url: url, body: bodyData)
        try throwIfRedirectOrError(response)
        return try parseLogin(response.data)
    }

    /// `POST <revokeURL>` body `{accessToken}`.
    func revoke(_ token: InfisicalAccessToken, host: InfisicalHost) async throws {
        let body = try JSONSerialization.data(
            withJSONObject: ["accessToken": token.token],
            options: [.sortedKeys]
        )
        let response = try await postJSON(url: host.revokeURL, body: body)
        try throwIfRedirectOrError(response)
    }

    /// `GET {host}/api/v4/secrets/{secretName}?projectId=&environment=&secretPath=` with Bearer
    /// Host comes from the identity credential. Path and query are percent-encoded.
    /// Redirects are refused. Non-2xx, empty `secret.secretValue`, whitespace-only value, or
    /// transport failure → `.miss` (Ansible reads `(body).secret.secretValue`).
    func fetchSecret(
        secretName: String,
        projectID: String,
        environment: String,
        secretPath: String,
        host: InfisicalHost,
        accessToken: String,
        exactLocation: Bool = false
    ) async -> SecretFetchResult {
        let url: URL
        do {
            url = try Self.secretURL(
                host: host,
                secretName: secretName,
                projectID: projectID,
                environment: environment,
                secretPath: secretPath,
                exactLocation: exactLocation
            )
        } catch {
            return .miss(message: "not returned")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        let response: JSONResponse
        do {
            response = try await send(request)
        } catch {
            return .miss(message: "not returned")
        }
        if (300..<400).contains(response.status) {
            return .miss(message: "\(response.status)")
        }
        guard (200..<300).contains(response.status) else {
            let message = exactLocation ? "" : infisicalMessage(response.data)
            if message.isEmpty {
                return .miss(message: "\(response.status)")
            }
            return .miss(message: message)
        }
        guard let object = try? jsonObject(response.data),
              let secret = object["secret"] as? [String: Any],
              let value = secret["secretValue"] as? String
        else {
            return .miss(message: "not returned")
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .miss(message: "empty")
        }
        // Return the raw value (not trimmed): Ansible consumers expect the stored bytes.
        return .value(value)
    }

    /// Percent-encoded GET URL for one secret under the identity host.
    static func secretURL(
        host: InfisicalHost,
        secretName: String,
        projectID: String,
        environment: String,
        secretPath: String,
        exactLocation: Bool = false
    ) throws -> URL {
        let base = host.url
            .appending(path: "api")
            .appending(path: "v4")
            .appending(path: "secrets")
            .appending(path: secretName)
        guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            throw InfisicalProviderError.malformedResponse("could not build secret URL")
        }
        components.queryItems = [
            URLQueryItem(name: "projectId", value: projectID),
            URLQueryItem(name: "environment", value: environment),
            URLQueryItem(name: "secretPath", value: secretPath),
        ]
        if exactLocation {
            components.queryItems?.append(contentsOf: [
                URLQueryItem(name: "includeImports", value: "false"),
                URLQueryItem(name: "expandSecretReferences", value: "false"),
            ])
            // Infisical decodes form-style query strings. Preserve literal plus signs.
            components.percentEncodedQuery = components.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        }
        guard let url = components.url else {
            throw InfisicalProviderError.malformedResponse("could not build secret URL")
        }
        return url
    }

    // MARK: - HTTP

    private struct JSONResponse: Sendable {
        let status: Int
        let data: Data
    }

    private func postJSON(url: URL, body: Data) async throws -> JSONResponse {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        request.httpBody = body
        return try await send(request)
    }

    private func send(_ request: URLRequest) async throws -> JSONResponse {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw InfisicalProviderError.malformedResponse("non-HTTP response")
        }
        return JSONResponse(status: http.statusCode, data: data)
    }

    private func throwIfRedirectOrError(_ response: JSONResponse) throws {
        if (300..<400).contains(response.status) {
            throw InfisicalProviderError.redirectRefused(status: response.status)
        }
        guard (200..<300).contains(response.status) else {
            throw InfisicalProviderError.upstream(
                status: response.status,
                message: infisicalMessage(response.data)
            )
        }
    }

    private func parseLogin(_ data: Data) throws -> InfisicalAccessToken {
        let object = try jsonObject(data)
        guard let token = object["accessToken"] as? String, !token.isEmpty else {
            throw InfisicalProviderError.malformedResponse("login response missing accessToken")
        }
        let expiresIn: Int
        if let value = object["expiresIn"] as? Int {
            expiresIn = value
        } else if let number = object["expiresIn"] as? NSNumber {
            expiresIn = number.intValue
        } else {
            throw InfisicalProviderError.malformedResponse("login response missing expiresIn")
        }
        guard expiresIn > 0 else {
            throw InfisicalProviderError.malformedResponse("login response expiresIn must be positive")
        }
        let issuedAt = clock.now()
        let expiresAt = issuedAt.addingTimeInterval(TimeInterval(expiresIn))
        return InfisicalAccessToken(token: token, expiresAt: expiresAt, issuedAt: issuedAt)
    }

    private func jsonObject(_ data: Data) throws -> [String: Any] {
        if data.isEmpty { return [:] }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw InfisicalProviderError.malformedResponse("JSON body is not an object")
        }
        return object
    }

    private func infisicalMessage(_ data: Data) -> String {
        guard let object = try? jsonObject(data),
              let message = object["message"] as? String
        else {
            return ""
        }
        return message
    }

    private func secretUTF8(_ secret: SecretBytes) throws -> String {
        try secret.withUnsafeBytes { raw in
            guard raw.count > 0, let text = String(bytes: raw, encoding: .utf8), !text.isEmpty else {
                throw InfisicalCredential.ValidationError.emptyClientSecret
            }
            return text
        }
    }
}

/// Completes every HTTP redirection with `nil` so the 3xx response is the final one.
private final class RefuseRedirectsDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
