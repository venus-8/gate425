import Foundation
import Testing
@testable import Gate425

struct KubernetesKubeconfigTests {
    @Test func acceptsClientCertificateAndIgnoresAnotherContextsExec() throws {
        let text = document(user: certUser(), extraContexts: "other")
        let parsed = try KubernetesKubeconfig.parse(text)
        #expect(parsed.contextName == "agents")
        #expect(parsed.server.url.absoluteString == "https://k8s.example:6443")
        guard case .clientCertificate(let certificate, let key) = parsed.user else {
            Issue.record("expected a client certificate")
            return
        }
        #expect(certificate == Data(KubernetesFixtures.leafPEM.utf8))
        #expect(key.hasSameBytes(as: KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM)))
        #expect(String(bytes: parsed.caPEM, encoding: .utf8)?.contains("BEGIN CERTIFICATE") == true)
    }

    @Test func acceptsBearerToken() throws {
        let parsed = try KubernetesKubeconfig.parse(document(user: "    token: sa-master\n"))
        guard case .bearer(let token) = parsed.user else {
            Issue.record("expected a bearer")
            return
        }
        #expect(token.hasSameBytes(as: KubernetesFixtures.secret("sa-master")))
    }

    @Test func acceptsCertificateAuthorityPath() throws {
        let path = NSTemporaryDirectory() + "gate425-ca-\(UUID().uuidString).pem"
        try Data(KubernetesFixtures.caPEM.utf8).write(to: URL(fileURLWithPath: path))
        defer { try? FileManager.default.removeItem(atPath: path) }
        let parsed = try KubernetesKubeconfig.parse(
            document(user: "    token: t\n", clusterExtra: "    certificate-authority: \(path)\n", omitInlineCA: true)
        )
        #expect(parsed.caPEM == Data(KubernetesFixtures.caPEM.utf8))
    }

    @Test func refusesExecAuthProviderBasicBothInsecureAndCleartext() {
        #expect(throws: KubernetesKubeconfigError.exec) {
            try KubernetesKubeconfig.parse(document(user: "    exec:\n      command: aws\n"))
        }
        #expect(throws: KubernetesKubeconfigError.authProvider) {
            try KubernetesKubeconfig.parse(document(user: "    auth-provider:\n      name: oidc\n"))
        }
        #expect(throws: KubernetesKubeconfigError.basicAuth) {
            try KubernetesKubeconfig.parse(document(user: "    username: u\n    password: p\n"))
        }
        #expect(throws: KubernetesKubeconfigError.bothMethods) {
            try KubernetesKubeconfig.parse(document(user: certUser() + "    token: also\n"))
        }
        #expect(throws: KubernetesKubeconfigError.insecureSkipTLSVerify) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", clusterExtra: "    insecure-skip-tls-verify: true\n"))
        }
        #expect(throws: KubernetesKubeconfigError.notHTTPS) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", server: "http://k8s.example"))
        }
    }

    @Test func refusesIncompleteUnexpectedAndSkipFalseIsAllowed() throws {
        #expect(throws: KubernetesKubeconfigError.incompleteClientCertificate) {
            try KubernetesKubeconfig.parse(
                document(user: "    client-certificate-data: \(b64(KubernetesFixtures.leafPEM))\n")
            )
        }
        #expect(throws: KubernetesKubeconfigError.unexpectedAuth) {
            try KubernetesKubeconfig.parse(document(user: "    tokenFile: /tmp/token\n"))
        }
        #expect(throws: KubernetesKubeconfigError.unexpectedAuth) {
            try KubernetesKubeconfig.parse(document(user: "    client-certificate: /tmp/cert.pem\n    client-key: /tmp/key.pem\n"))
        }
        let allowed = try KubernetesKubeconfig.parse(
            document(user: "    token: t\n", clusterExtra: "    insecure-skip-tls-verify: false\n")
        )
        #expect(allowed.contextName == "agents")
        #expect(throws: KubernetesKubeconfigError.missingCA) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", omitInlineCA: true))
        }
        #expect(throws: KubernetesKubeconfigError.unreadableCA) {
            try KubernetesKubeconfig.parse(
                document(
                    user: "    token: t\n",
                    clusterExtra: "    certificate-authority: \(NSTemporaryDirectory())gate425-missing-\(UUID().uuidString).pem\n",
                    omitInlineCA: true
                )
            )
        }
    }

    @Test func hashInsideATokenIsKeptAndACommentAfterWhitespaceIsNot() throws {
        let kept = try KubernetesKubeconfig.parse(document(user: "    token: ab#cd\n"))
        guard case .bearer(let token) = kept.user else {
            Issue.record("expected a bearer")
            return
        }
        #expect(token.hasSameBytes(as: KubernetesFixtures.secret("ab#cd")))
        let commented = try KubernetesKubeconfig.parse(document(user: "    token: ab # not-the-token\n"))
        guard case .bearer(let trimmed) = commented.user else {
            Issue.record("expected a bearer")
            return
        }
        #expect(trimmed.hasSameBytes(as: KubernetesFixtures.secret("ab")))
    }

    @Test func refusesAnchorsAliasesTagsDuplicateNamesControlsAndAnySkip() {
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", server: "&anchor https://k8s.example:6443"))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", server: "*alias"))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", server: "!!str https://k8s.example:6443"))
        }
        let base = document(user: "    token: t\n")
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(base.replacingOccurrences(
                of: "- name: agents\n",
                with: "- name: agents\n  context:\n    cluster: c\n    user: u\n- name: agents\n"
            ))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(base.replacingOccurrences(
                of: "- name: c\n",
                with: "- name: c\n  cluster:\n    server: https://k8s.example:6443\n- name: c\n"
            ))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(base.replacingOccurrences(
                of: "- name: u\n",
                with: "- name: u\n  user:\n    token: other\n- name: u\n"
            ))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(document(user: "    token: \"sa\u{0007}x\"\n"))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", server: "https://k8s.example:6443\u{0001}"))
        }
        #expect(throws: KubernetesKubeconfigError.malformed) {
            try KubernetesKubeconfig.parse(
                document(user: "    token: t\n", clusterExtra: "    certificate-authority-data: YQ\u{0001}\n", omitInlineCA: true)
            )
        }
        #expect(throws: KubernetesKubeconfigError.insecureSkipTLSVerify) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", clusterExtra: "    insecure-skip-tls-verify: 1\n"))
        }
        #expect(throws: KubernetesKubeconfigError.insecureSkipTLSVerify) {
            try KubernetesKubeconfig.parse(document(user: "    token: t\n", clusterExtra: "    insecure-skip-tls-verify:\n      really: yes\n"))
        }
    }

    private func document(
        user: String,
        server: String = "https://k8s.example:6443",
        clusterExtra: String = "",
        omitInlineCA: Bool = false,
        extraContexts: String = ""
    ) -> String {
        let caLine = omitInlineCA ? "" : "    certificate-authority-data: \(b64(KubernetesFixtures.caPEM))\n"
        let userText = user.hasSuffix("\n") ? user : user + "\n"
        let extraContext = extraContexts.isEmpty ? "" : """
        - name: other
          context:
            cluster: c
            user: exec-user
        """
        let extraUser = extraContexts.isEmpty ? "" : """
        - name: exec-user
          user:
            exec:
              command: do-not-run
        """
        return """
        apiVersion: v1
        kind: Config
        preferences: {}
        current-context: agents
        contexts:
        - name: agents
          context:
            cluster: c
            user: u
            namespace: kube-system
        \(extraContext)
        clusters:
        - name: c
          cluster:
            server: \(server)
        \(caLine)\(clusterExtra)
        users:
        - name: u
          user:
        \(userText)\(extraUser)
        """
    }

    private func certUser() -> String {
        """
            client-certificate-data: \(b64(KubernetesFixtures.leafPEM))
            client-key-data: \(b64(KubernetesFixtures.leafKeyPEM))
        """ + "\n"
    }

    private func b64(_ pem: String) -> String {
        Data(pem.utf8).base64EncodedString()
    }
}
