import Foundation
import Testing
@testable import Gate425

@Suite(.serialized)
struct KubernetesRootImportTests {
    @Test func createPreferredAgentTargetPostsNamespaceSAAndViewRoleBinding() async throws {
        let harness = makeHarness()
        let recorder = PostRecorder()
        KubernetesStubURLProtocol.setHandler { request in
            let path = request.url?.path ?? ""
            if request.httpMethod == "POST" {
                recorder.append(path: path, body: Self.jsonObject(from: request) ?? [:])
                return .json(201, #"{"metadata":{"name":"ok"}}"#)
            }
            return .json(500, #"{"message":"unexpected"}"#)
        }
        // Bearer master: hermetic stub has no SecIdentity (cert path → clientIdentity(-25300)).
        try await KubernetesRootImport.createPreferredAgentTarget(
            try KubernetesFixtures.bearer(),
            client: harness.client
        )
        let posts = recorder.snapshot()
        #expect(posts.map(\.path) == [
            "/api/v1/namespaces",
            "/api/v1/namespaces/agents/serviceaccounts",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        ])
        #expect(posts[0].body["kind"] as? String == "Namespace")
        let nsMeta = posts[0].body["metadata"] as? [String: Any]
        #expect(nsMeta?["name"] as? String == "agents")

        #expect(posts[1].body["kind"] as? String == "ServiceAccount")
        let saMeta = posts[1].body["metadata"] as? [String: Any]
        #expect(saMeta?["name"] as? String == "gate-agent")
        #expect(saMeta?["namespace"] as? String == "agents")

        #expect(posts[2].body["kind"] as? String == "RoleBinding")
        let rbMeta = posts[2].body["metadata"] as? [String: Any]
        #expect(rbMeta?["name"] as? String == "gate-agent-view")
        let roleRef = posts[2].body["roleRef"] as? [String: Any]
        #expect(roleRef?["kind"] as? String == "ClusterRole")
        #expect(roleRef?["name"] as? String == "view")
        let subjects = posts[2].body["subjects"] as? [[String: Any]]
        #expect(subjects?.count == 1)
        #expect(subjects?.first?["kind"] as? String == "ServiceAccount")
        #expect(subjects?.first?["name"] as? String == "gate-agent")
        #expect(subjects?.first?["namespace"] as? String == "agents")

        #expect(posts[3].body["kind"] as? String == "ClusterRole")
        let crMeta = posts[3].body["metadata"] as? [String: Any]
        #expect(crMeta?["name"] as? String == "gate-agent")
        let rules = posts[3].body["rules"] as? [[String: Any]]
        #expect(rules?.count == 5)
        let nsRule = rules?[0]
        #expect(nsRule?["resources"] as? [String] == ["namespaces"])
        #expect(nsRule?["verbs"] as? [String] == [
            "get", "list", "watch", "create", "delete", "patch", "update",
        ])
        let podRule = rules?[1]
        #expect(podRule?["resources"] as? [String] == ["pods", "pods/log"])
        let execRule = rules?[2]
        #expect(execRule?["resources"] as? [String] == ["pods/exec"])
        #expect(execRule?["verbs"] as? [String] == ["create"])
        let coreRule = rules?[3]
        #expect(coreRule?["resources"] as? [String] == ["services", "configmaps", "secrets"])
        let eventsRule = rules?[4]
        #expect(eventsRule?["resources"] as? [String] == ["events"])

        #expect(posts[4].body["kind"] as? String == "ClusterRoleBinding")
        let crbMeta = posts[4].body["metadata"] as? [String: Any]
        #expect(crbMeta?["name"] as? String == "gate-agent")
        let crbRole = posts[4].body["roleRef"] as? [String: Any]
        #expect(crbRole?["name"] as? String == "gate-agent")
        let crbSubjects = posts[4].body["subjects"] as? [[String: Any]]
        #expect(crbSubjects?.first?["name"] as? String == "gate-agent")
        #expect(crbSubjects?.first?["namespace"] as? String == "agents")

        let line = KubernetesRootImport.kubectlCreateLine
        #expect(line.contains("rolebinding gate-agent-view"))
        #expect(line.contains("--clusterrole=view"))
        #expect(line.contains("\"kind\":\"ClusterRole\""))
        #expect(line.contains("\"secrets\""))
        #expect(line.contains("\"namespaces\""))
        // JSONSerialization escapes "/" → pods\/exec in the Option B one-liner.
        #expect(line.contains("pods\\/exec") || line.contains("\"pods/exec\""))
    }

    @Test func createIgnoresAlreadyExists409ExceptClusterRoleReconcile() async throws {
        let harness = makeHarness()
        let methods = MethodRecorder()
        KubernetesStubURLProtocol.setHandler { request in
            let method = request.httpMethod ?? "?"
            let path = request.url?.path ?? ""
            methods.append("\(method) \(path)")
            if method == "POST" {
                return .json(409, #"{"message":"already exists"}"#)
            }
            if method == "GET", path.hasSuffix("/clusterroles/gate-agent") {
                return .json(200, #"{"metadata":{"name":"gate-agent","resourceVersion":"42"}}"#)
            }
            if method == "PUT", path.hasSuffix("/clusterroles/gate-agent") {
                return .json(200, #"{"metadata":{"name":"gate-agent","resourceVersion":"43"}}"#)
            }
            return .json(500, #"{"message":"unexpected \(method) \(path)"}"#)
        }
        try await KubernetesRootImport.createPreferredAgentTarget(
            try KubernetesFixtures.bearer(),
            client: harness.client
        )
        let seen = methods.snapshot()
        #expect(seen.contains("POST /apis/rbac.authorization.k8s.io/v1/clusterroles"))
        #expect(seen.contains("GET /apis/rbac.authorization.k8s.io/v1/clusterroles/gate-agent"))
        #expect(seen.contains("PUT /apis/rbac.authorization.k8s.io/v1/clusterroles/gate-agent"))
        #expect(seen.filter { $0.hasPrefix("POST ") }.count == 5)
    }

    @Test func canSubmitRequiresRootVerifyAndLabels() {
        let root = KubernetesRootImport.IdentityKind.rootAdmin(display: "client-cert (x)")
        let issued = KubernetesRootImport.IdentityKind.issuedServiceAccount(display: "bearer token")
        #expect(!KubernetesRootImport.canSubmit(
            identity: root,
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: false
        ))
        #expect(KubernetesRootImport.canSubmit(
            identity: root,
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: true
        ))
        #expect(!KubernetesRootImport.canSubmit(
            identity: issued,
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: true
        ))
        #expect(!KubernetesRootImport.canSubmit(
            identity: root,
            namespace: "Agents",
            serviceAccount: "gate-agent",
            verifySucceeded: true
        ))
        #expect(!KubernetesRootImport.shouldAttemptCreate(for: issued))
        #expect(KubernetesRootImport.shouldAttemptCreate(for: root))
        #expect(!KubernetesRootImport.shouldProbeCluster(for: issued))
        #expect(KubernetesRootImport.shouldProbeCluster(for: root))
    }

    @Test func classifyBearerIsIssuedServiceAccountNotCreatePath() throws {
        let bearer = KubernetesKubeconfigImport.UserMaterial.bearer(KubernetesFixtures.secret("tok"))
        let kind = KubernetesRootImport.classify(bearer)
        guard case .issuedServiceAccount(let display) = kind else {
            Issue.record("expected issued SA, got \(kind)")
            return
        }
        #expect(display == "bearer token")
        #expect(!KubernetesRootImport.shouldAttemptCreate(for: kind))
        #expect(!KubernetesRootImport.canSubmit(
            identity: kind,
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: true
        ))

        let cert = KubernetesKubeconfigImport.UserMaterial.clientCertificate(
            certificatePEM: KubernetesFixtures.pemData(KubernetesFixtures.leafPEM),
            keyPEM: KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM)
        )
        let root = KubernetesRootImport.classify(cert)
        guard case .rootAdmin(let label) = root else {
            Issue.record("expected root admin, got \(root)")
            return
        }
        #expect(label.contains("client-cert"))
        #expect(KubernetesRootImport.shouldAttemptCreate(for: root))
        KubernetesClusterImporter.wipeUser(cert)
        KubernetesClusterImporter.wipeUser(bearer)
    }

    @Test func listNamespacesAndServiceAccountsParseItems() async throws {
        let harness = makeHarness()
        KubernetesStubURLProtocol.setHandler { request in
            let path = request.url?.path ?? ""
            if path == "/api/v1/namespaces" {
                return .json(200, """
                {"kind":"NamespaceList","items":[
                  {"metadata":{"name":"default"}},
                  {"metadata":{"name":"kube-system"}},
                  {"metadata":{"name":"agents"}}
                ]}
                """)
            }
            if path == "/api/v1/namespaces/agents/serviceaccounts" {
                return .json(200, """
                {"kind":"ServiceAccountList","items":[
                  {"metadata":{"name":"default"}},
                  {"metadata":{"name":"gate-agent"}}
                ]}
                """)
            }
            if path.hasSuffix("/serviceaccounts") {
                return .json(200, #"{"kind":"ServiceAccountList","items":[]}"#)
            }
            return .json(404, #"{"message":"no"}"#)
        }
        let credential = try KubernetesFixtures.bearer()
        let discovery = try await KubernetesRootImport.discover(credential, client: harness.client)
        #expect(discovery.namespaces == ["agents", "default", "kube-system"])
        #expect(discovery.hasAgentServiceAccount)
        #expect(discovery.serviceAccountsByNamespace["agents"] == ["default", "gate-agent"])
        let selection = try #require(KubernetesRootImport.defaultSelection(in: discovery))
        #expect(selection.namespace == "agents")
        #expect(selection.serviceAccount == "gate-agent")
    }

    private struct Harness {
        let client: KubernetesAPIClient
    }

    private final class PostRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var posts: [(path: String, body: [String: Any])] = []

        func append(path: String, body: [String: Any]) {
            lock.withLock { posts.append((path, body)) }
        }

        func snapshot() -> [(path: String, body: [String: Any])] {
            lock.withLock { posts }
        }
    }

    private final class MethodRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var rows: [String] = []

        func append(_ row: String) {
            lock.withLock { rows.append(row) }
        }

        func snapshot() -> [String] {
            lock.withLock { rows }
        }
    }

    private func makeHarness() -> Harness {
        KubernetesStubURLProtocol.reset()
        let installer = KubernetesRecordingInstaller()
        let recordID = UUID()
        let pool = KubernetesIdentityPool(installer: installer)
        let client = KubernetesAPIClient.make(
            clock: SystemGitHubClock(),
            recordID: recordID,
            pool: pool,
            protocolClasses: [KubernetesStubURLProtocol.self]
        )
        return Harness(client: client)
    }

    private static func jsonObject(from request: URLRequest) -> [String: Any]? {
        guard let data = requestBody(request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func requestBody(_ request: URLRequest) -> Data? {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 1024
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let read = stream.read(buffer, maxLength: bufferSize)
            if read > 0 {
                data.append(buffer, count: read)
            } else {
                break
            }
        }
        return data
    }
}
