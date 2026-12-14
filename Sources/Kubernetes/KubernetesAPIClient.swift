import Foundation

/// TokenRequest client. One ephemeral session, no cookies, no cache, no redirects
/// (a 3xx would replay the client certificate or the master bearer token).
///
/// Server trust is anchored to the kubeconfig CA only. A client-certificate master is
/// presented as a `SecIdentity` installed for this client's lifetime (`endAccess`).
struct KubernetesAPIClient: Sendable {
    let session: URLSession
    let clock: any GitHubClock
    let tls: KubernetesTLSContext
    /// Hermetic tests inject a `URLProtocol`. Live client-certificate calls do not use
    /// `URLSession`: a sandboxed app never receives the client-certificate challenge, and the
    /// handshake then fails with `URLError.secureConnectionFailed` (-1200).
    let usesStubTransport: Bool

    static let requestTimeout: TimeInterval = 30
    static let resourceTimeout: TimeInterval = 60
    static let userAgent = "gate425"
    /// API `message` is copied into `upstream` errors. Cap it so a huge body cannot land in a log.
    static let maximumAPIMessageLength = 300

    init(
        session: URLSession,
        clock: any GitHubClock,
        tls: KubernetesTLSContext,
        usesStubTransport: Bool = false
    ) {
        self.session = session
        self.clock = clock
        self.tls = tls
        self.usesStubTransport = usesStubTransport
    }

    /// `pool` owns the client-certificate identity for `recordID`. Tests pass a stand-in pool.
    /// The process pool is `KubernetesIdentityPool.process`. `protocolClasses` is the hermetic
    /// URL protocol. `endAccess` ends this client: build a new one for the next grant.
    static func make(
        clock: any GitHubClock = SystemGitHubClock(),
        recordID: UUID,
        pool: KubernetesIdentityPool,
        protocolClasses: [AnyClass]? = nil
    ) -> KubernetesAPIClient {
        let tls = KubernetesTLSContext(pool: pool, recordID: recordID)
        let delegate = KubernetesURLSessionDelegate(tls: tls)
        return KubernetesAPIClient(
            session: makeSession(protocolClasses: protocolClasses, delegate: delegate),
            clock: clock,
            tls: tls,
            usesStubTransport: protocolClasses != nil
        )
    }

    static func makeSession(protocolClasses: [AnyClass]? = nil, delegate: URLSessionDelegate) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = requestTimeout
        configuration.timeoutIntervalForResource = resourceTimeout
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        if let protocolClasses {
            configuration.protocolClasses = protocolClasses
        }
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }

    /// `POST …/token` with `expirationSeconds` and no `audiences` or `boundObjectRef`.
    /// The caller has already clamped the lifetime.
    func createToken(
        _ credential: KubernetesCredential,
        expirationSeconds: Int
    ) async throws -> KubernetesAccessToken {
        let url = credential.server.tokenURL(
            namespace: credential.namespace,
            serviceAccount: credential.serviceAccount
        )
        let body = try tokenRequestBody(expirationSeconds: expirationSeconds)
        let data = try await perform(credential, method: "POST", url: url, body: body)
        return try parseToken(data)
    }

    /// `GET /api/v1/namespaces` — metadata.name only. Credential ns/SA are auth only.
    func listNamespaces(_ credential: KubernetesCredential) async throws -> [String] {
        let data = try await perform(
            credential,
            method: "GET",
            url: credential.server.namespacesURL(),
            body: nil
        )
        return try parseNamedList(data, kindHint: "NamespaceList")
    }

    /// `GET /api/v1/namespaces/{namespace}/serviceaccounts` — metadata.name only.
    func listServiceAccounts(
        _ credential: KubernetesCredential,
        namespace: String
    ) async throws -> [String] {
        let ns = try KubernetesCredential.dnsLabel(namespace)
        let data = try await perform(
            credential,
            method: "GET",
            url: credential.server.serviceAccountsURL(namespace: ns),
            body: nil
        )
        return try parseNamedList(data, kindHint: "ServiceAccountList")
    }

    /// `POST /api/v1/namespaces` for `metadata.name`.
    func createNamespace(_ credential: KubernetesCredential, name: String) async throws {
        let ns = try KubernetesCredential.dnsLabel(name)
        let body = try jsonObject([
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": ["name": ns],
        ])
        _ = try await perform(
            credential,
            method: "POST",
            url: credential.server.namespacesURL(),
            body: body
        )
    }

    /// `POST /api/v1/namespaces/{namespace}/serviceaccounts` for `metadata.name`.
    func createServiceAccount(
        _ credential: KubernetesCredential,
        namespace: String,
        name: String
    ) async throws {
        let ns = try KubernetesCredential.dnsLabel(namespace)
        let sa = try KubernetesCredential.dnsLabel(name)
        let body = try jsonObject([
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": ["name": sa, "namespace": ns],
        ])
        _ = try await perform(
            credential,
            method: "POST",
            url: credential.server.serviceAccountsURL(namespace: ns),
            body: body
        )
    }

    /// Namespaced RoleBinding to a built-in ClusterRole (not a ClusterRoleBinding).
    func createRoleBinding(
        _ credential: KubernetesCredential,
        namespace: String,
        name: String,
        serviceAccount: String,
        clusterRole: String
    ) async throws {
        let ns = try KubernetesCredential.dnsLabel(namespace)
        let binding = try KubernetesCredential.dnsLabel(name)
        let sa = try KubernetesCredential.dnsLabel(serviceAccount)
        let role = try KubernetesCredential.dnsLabel(clusterRole)
        let body = try jsonObject([
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": ["name": binding, "namespace": ns],
            "roleRef": [
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": role,
            ],
            "subjects": [[
                "kind": "ServiceAccount",
                "name": sa,
                "namespace": ns,
            ]],
        ])
        _ = try await perform(
            credential,
            method: "POST",
            url: credential.server.roleBindingsURL(namespace: ns),
            body: body
        )
    }

    /// `POST` a cluster-scoped ClusterRole. Rules are the caller's JSON objects
    /// (`apiGroups`, `resources`, `verbs`).
    func createClusterRole(
        _ credential: KubernetesCredential,
        name: String,
        rules: [[String: Any]]
    ) async throws {
        let role = try KubernetesCredential.dnsLabel(name)
        let body = try jsonObject([
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": ["name": role],
            "rules": rules,
        ])
        _ = try await perform(
            credential,
            method: "POST",
            url: credential.server.clusterRolesURL(),
            body: body
        )
    }

    /// `GET` a ClusterRole; returns `metadata.resourceVersion` for a later PUT.
    func clusterRoleResourceVersion(
        _ credential: KubernetesCredential,
        name: String
    ) async throws -> String {
        let role = try KubernetesCredential.dnsLabel(name)
        let data = try await perform(
            credential,
            method: "GET",
            url: credential.server.clusterRoleURL(name: role),
            body: nil
        )
        guard
            let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            let meta = obj["metadata"] as? [String: Any],
            let rv = meta["resourceVersion"] as? String,
            !rv.isEmpty
        else {
            throw KubernetesProviderError.malformedResponse("ClusterRole resourceVersion missing")
        }
        return rv
    }

    /// `PUT` ClusterRole rules. Caller supplies `resourceVersion` from ``clusterRoleResourceVersion``.
    func replaceClusterRole(
        _ credential: KubernetesCredential,
        name: String,
        resourceVersion: String,
        rules: [[String: Any]]
    ) async throws {
        let role = try KubernetesCredential.dnsLabel(name)
        let body = try jsonObject([
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": [
                "name": role,
                "resourceVersion": resourceVersion,
            ],
            "rules": rules,
        ])
        _ = try await perform(
            credential,
            method: "PUT",
            url: credential.server.clusterRoleURL(name: role),
            body: body
        )
    }

    /// ClusterRoleBinding of `clusterRole` to the ServiceAccount in `namespace`.
    func createClusterRoleBinding(
        _ credential: KubernetesCredential,
        name: String,
        namespace: String,
        serviceAccount: String,
        clusterRole: String
    ) async throws {
        let binding = try KubernetesCredential.dnsLabel(name)
        let ns = try KubernetesCredential.dnsLabel(namespace)
        let sa = try KubernetesCredential.dnsLabel(serviceAccount)
        let role = try KubernetesCredential.dnsLabel(clusterRole)
        let body = try jsonObject([
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": ["name": binding],
            "roleRef": [
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": role,
            ],
            "subjects": [[
                "kind": "ServiceAccount",
                "name": sa,
                "namespace": ns,
            ]],
        ])
        _ = try await perform(
            credential,
            method: "POST",
            url: credential.server.clusterRoleBindingsURL(),
            body: body
        )
    }

    /// Drops this grant's hold on the client identity and finishes the session.
    /// Idempotent for the identity. A later `prepare` throws `grantEnded`.
    /// `finishTasksAndInvalidate` lets an in-flight TokenRequest complete (so a late mint
    /// can be dropped) and then refuses new tasks. It does not cancel the request.
    func endAccess() {
        tls.teardown()
        session.finishTasksAndInvalidate()
    }

    /// Deletes client-identity items this pool does not hold. See `KubernetesIdentityPool`.
    func sweepStaleIdentities() {
        tls.sweepStale()
    }

    /// Shared HTTP call. Live calls go through `gate425-k8s` (Go `crypto/tls`, the stack kubectl
    /// uses) and never touch the keychain: URLSession in the app sandbox accepts the server and
    /// then never sends the client certificate. Stub tests stay on URLSession.
    private func perform(
        _ credential: KubernetesCredential,
        method: String,
        url: URL,
        body: Data?
    ) async throws -> Data {
        if !usesStubTransport {
            return try await KubernetesGoTransport.data(
                credential: credential,
                method: method,
                url: url,
                body: body
            )
        }
        guard let caPEM = credential.caPEM else {
            throw KubernetesProviderError.malformedResponse("credential CA is not base64")
        }
        let anchors = try KubernetesCertificatePEM.certificates(in: caPEM, allowMany: true)
        let material = try clientMaterial(credential)
        defer { material?.key.wipe() }
        try tls.prepare(anchors: anchors, material: material)
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        if case .bearer(let token) = credential.master {
            request.setValue("Bearer \(try bearer(token))", forHTTPHeaderField: "Authorization")
        }
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let error as URLError where error.code == .cancelled && tls.takeServerTrustRejected() {
            throw URLError(.serverCertificateUntrusted)
        }
        guard let http = response as? HTTPURLResponse else {
            throw KubernetesProviderError.malformedResponse("non-HTTP response")
        }
        if (300..<400).contains(http.statusCode) {
            throw KubernetesProviderError.redirectRefused(status: http.statusCode)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw KubernetesProviderError.upstream(status: http.statusCode, message: apiMessage(data))
        }
        return data
    }

    private func clientMaterial(_ credential: KubernetesCredential) throws -> ClientCertificateMaterial? {
        guard case .clientCertificate(let certificatePEM, let keyPEM) = credential.master else {
            return nil
        }
        let ders = try KubernetesCertificatePEM.ders(in: certificatePEM, allowMany: false)
        guard let der = ders.first else { throw KubernetesKeyError.malformed }
        let key = try KubernetesPrivateKeyPEM.parse(keyPEM)
        return ClientCertificateMaterial(certificateDER: der, key: key)
    }

    private func tokenRequestBody(expirationSeconds: Int) throws -> Data {
        try jsonObject([
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": ["expirationSeconds": expirationSeconds],
        ])
    }

    private func jsonObject(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    private func parseToken(_ data: Data) throws -> KubernetesAccessToken {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KubernetesProviderError.malformedResponse("token response is not a JSON object")
        }
        guard let status = object["status"] as? [String: Any] else {
            throw KubernetesProviderError.malformedResponse("token response missing status")
        }
        guard let token = status["token"] as? String, !token.isEmpty else {
            throw KubernetesProviderError.malformedResponse("token response missing status.token")
        }
        guard let stamp = status["expirationTimestamp"] as? String,
              let expiresAt = KubernetesTimestamp.parse(stamp)
        else {
            throw KubernetesProviderError.malformedResponse("token response missing status.expirationTimestamp")
        }
        let receivedAt = clock.now()
        guard expiresAt > receivedAt else {
            throw KubernetesProviderError.expiredToken
        }
        return KubernetesAccessToken(token: token, expiresAt: expiresAt, issuedAt: receivedAt)
    }

    /// NamespaceList / ServiceAccountList: `items[].metadata.name`.
    private func parseNamedList(_ data: Data, kindHint: String) throws -> [String] {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KubernetesProviderError.malformedResponse("\(kindHint) is not a JSON object")
        }
        guard let items = object["items"] as? [[String: Any]] else {
            throw KubernetesProviderError.malformedResponse("\(kindHint) missing items")
        }
        var names: [String] = []
        names.reserveCapacity(items.count)
        for item in items {
            guard let metadata = item["metadata"] as? [String: Any],
                  let name = metadata["name"] as? String,
                  !name.isEmpty
            else {
                throw KubernetesProviderError.malformedResponse("\(kindHint) item missing metadata.name")
            }
            names.append(name)
        }
        return names
    }

    private func apiMessage(_ data: Data) -> String {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let message = object["message"] as? String
        else { return "" }
        if message.count <= Self.maximumAPIMessageLength { return message }
        return String(message.prefix(Self.maximumAPIMessageLength))
    }

    private func bearer(_ secret: SecretBytes) throws -> String {
        try secret.withUnsafeBytes { raw in
            guard raw.count > 0, let text = String(bytes: raw, encoding: .utf8), !text.isEmpty else {
                throw KubernetesCredential.ValidationError.emptySecret
            }
            return text
        }
    }
}

final class KubernetesURLSessionDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    let tls: KubernetesTLSContext

    init(tls: KubernetesTLSContext) {
        self.tls = tls
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        tls.handle(challenge, completion: completionHandler)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        tls.handle(challenge, completion: completionHandler)
    }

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
