import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

@MainActor
struct KubernetesClusterImporterTests {
    @Test func execRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: "    exec:\n      command: aws\n")
        await #expect(throws: KubernetesKubeconfigError.exec) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: nil
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.clusterStore.clusters().isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func insecureSkipTLSRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(
            user: "    token: t\n",
            clusterExtra: "    insecure-skip-tls-verify: true\n"
        )
        await #expect(throws: KubernetesKubeconfigError.insecureSkipTLSVerify) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: nil
            )
        }
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func notHTTPSRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: "    token: t\n", server: "http://k8s.example")
        await #expect(throws: KubernetesKubeconfigError.notHTTPS) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: nil
            )
        }
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func bothMethodsRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: KubernetesImportRig.certUser() + "    token: also\n")
        await #expect(throws: KubernetesKubeconfigError.bothMethods) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: nil
            )
        }
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func invalidNamespaceRefusedBeforeTouchID() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: "    token: t\n")
        await #expect(throws: KubernetesCredential.ValidationError.invalidName) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "Bad_Namespace",
                serviceAccount: "gate",
                alias: "agents"
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func noBiometryThrowsAndStoresNothing() async {
        let rig = KubernetesImportRig(biometry: false)
        let text = KubernetesImportRig.document(user: "    token: master-token\n")
        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: "agents"
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.clusterStore.clusters().isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func touchIDDeniedStoresNothing() async {
        let rig = KubernetesImportRig(approveBiometry: false)
        let text = KubernetesImportRig.document(user: "    token: master-token\n")
        await #expect(throws: VaultError.cancelled) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                namespace: "agents",
                serviceAccount: "gate",
                alias: "agents"
            )
        }
        #expect(rig.biometricConfirmations == 1)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.clusterStore.clusters().isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func successStoresBlobAndUpsertsRecordWithoutKeyMaterial() async throws {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: "    token: master-token\n")
        let record = try await rig.importer().importCluster(
            kubeconfigText: text,
            namespace: "agents",
            serviceAccount: "gate",
            alias: "  prod  "
        )
        #expect(rig.biometricConfirmations == 1)
        #expect(record.alias == "prod")
        #expect(record.serverHost == "k8s.example:6443")
        #expect(record.namespace == "agents")
        #expect(record.serviceAccount == "gate")
        #expect(record.keychainAccount == KubernetesClusterRecord.keychainAccount(for: record.id))
        #expect(rig.clusterStore.clusters() == [record])
        #expect(rig.keyStore.accounts == [record.keychainAccount])
        #expect(rig.endGrantsIDs.isEmpty)

        let description = String(describing: record)
        #expect(!description.contains("master-token"))

        let loaded = try KeychainKubernetesSecretSource(store: rig.keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.alias == "prod")
        #expect(loaded.namespace == "agents")
        #expect(loaded.serviceAccount == "gate")
        guard case .bearer(let token) = loaded.master else {
            Issue.record("expected bearer master")
            return
        }
        #expect(token.hasSameBytes(as: KubernetesFixtures.secret("master-token")))
        #expect(!String(describing: loaded).contains("master-token"))
    }

    @Test func clientCertificateImportStoresBlobAndRecordDescriptionHasNoPEM() async throws {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: KubernetesImportRig.certUser())
        let record = try await rig.importer().importCluster(
            kubeconfigText: text,
            namespace: "agents",
            serviceAccount: "gate",
            alias: "cert-cluster"
        )
        #expect(record.alias == "cert-cluster")
        #expect(rig.keyStore.accounts == [record.keychainAccount])
        #expect(rig.endGrantsIDs.isEmpty)

        let recordDescription = String(describing: record)
        #expect(!recordDescription.contains("BEGIN"))
        #expect(!recordDescription.contains(KubernetesFixtures.leafPEM))
        #expect(!recordDescription.contains(KubernetesFixtures.leafKeyPEM))

        let loaded = try KeychainKubernetesSecretSource(store: rig.keyStore)
            .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        guard case .clientCertificate(let certificate, let key) = loaded.master else {
            Issue.record("expected client certificate master")
            return
        }
        #expect(certificate == Data(KubernetesFixtures.leafPEM.utf8))
        #expect(key.hasSameBytes(as: KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM)))
        let loadedDescription = String(describing: loaded)
        #expect(!loadedDescription.contains("BEGIN"))
        #expect(!loadedDescription.contains(KubernetesFixtures.leafKeyPEM))
    }

    @Test func chosenContextWithExecRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.multiContextWithBadOther(
            otherUser: "    exec:\n      command: aws\n"
        )
        let listed = try? KubernetesKubeconfig.contexts(text)
        #expect(listed?.current == "agents")
        #expect(listed?.names.contains("bad") == true)
        await #expect(throws: KubernetesKubeconfigError.exec) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                contextName: "bad",
                namespace: "agents",
                serviceAccount: "gate",
                alias: "x"
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func chosenContextWithInsecureSkipTLSRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.multiContextWithBadOther(
            otherClusterExtra: "    insecure-skip-tls-verify: true\n",
            otherUser: "    token: t\n"
        )
        await #expect(throws: KubernetesKubeconfigError.insecureSkipTLSVerify) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                contextName: "bad",
                namespace: "agents",
                serviceAccount: "gate",
                alias: "x"
            )
        }
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func chosenContextWithBothMethodsRefusedBeforeAnyWrite() async {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.multiContextWithBadOther(
            otherUser: KubernetesImportRig.certUser() + "    token: also\n"
        )
        await #expect(throws: KubernetesKubeconfigError.bothMethods) {
            try await rig.importer().importCluster(
                kubeconfigText: text,
                contextName: "bad",
                namespace: "agents",
                serviceAccount: "gate",
                alias: "x"
            )
        }
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func blankAliasDefaultsToContextName() async throws {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.document(user: "    token: t\n")
        let record = try await rig.importer().importCluster(
            kubeconfigText: text,
            namespace: "agents",
            serviceAccount: "gate",
            alias: ""
        )
        #expect(record.alias == "agents")
    }

    @Test func selectedContextOverridesCurrent() async throws {
        let rig = KubernetesImportRig()
        let text = KubernetesImportRig.multiContextDocument()
        let listed = try KubernetesKubeconfig.contexts(text)
        #expect(listed.current == "agents")
        #expect(listed.names.contains("other-ok"))
        let record = try await rig.importer().importCluster(
            kubeconfigText: text,
            contextName: "other-ok",
            namespace: "ns-b",
            serviceAccount: "sa-b",
            alias: nil
        )
        #expect(record.alias == "other-ok")
        #expect(record.serverHost == "other.example:6443")
    }

    @Test func unsupportedDefaultKeepsAlternateContextAvailableForVerification() async throws {
        let text = KubernetesImportRig.multiContextDocument()
            .replacingOccurrences(of: "    token: first", with: "    exec:\n      command: fixture")
            .replacingOccurrences(of: "    token: second", with: KubernetesImportRig.certUser())
        var draft = KubernetesKubeconfigDraft()
        draft.load(text, origin: .pasted)
        let snapshot = draft.displaySnapshot
        #expect(snapshot.selectedContext == "agents")
        #expect(snapshot.contextNames == ["agents", "other-ok"])
        #expect(throws: KubernetesKubeconfigError.exec) {
            try KubernetesKubeconfig.parse(draft.text, contextName: snapshot.selectedContext)
        }

        draft.selectContext("other-ok")
        let rig = KubernetesImportRig()
        let record = try await rig.importer().importCluster(
            kubeconfigText: draft.text,
            contextName: draft.selectedContext,
            namespace: "ns-b",
            serviceAccount: "sa-b",
            alias: nil
        )
        #expect(record.serverHost == "other.example:6443")
        #expect(rig.verifyCalls == 1)
        #expect(rig.verifyBeforeBiometry)
    }

    @Test func importOnAMacWithoutTouchIDUsesThePasswordWhenAllowed() async throws {
        let rig = KubernetesImportRig(biometry: false)
        let keys = MemoryKeyStore()
        let text = KubernetesImportRig.document(user: "    token: synthetic\n")
        rig.passwordApproval = true
        let record = try await rig.importer(store: keys).importCluster(
            kubeconfigText: text, namespace: "agents", serviceAccount: "gate", alias: "mini-k8s"
        )

        #expect(record.atRestMode == .password)
        #expect(rig.clusterStore.clusters() == [record])
        #expect(keys.passwordAccounts == [record.keychainAccount])
        #expect(rig.passwordConfirmations == 1)
        #expect(rig.biometricConfirmations == 0)

        let renamed = try await rig.importer(store: keys).rename(id: record.id, alias: "mini-k8s-ai")
        #expect(renamed.atRestMode == .password)
        #expect(rig.passwordConfirmations == 2)
    }

    @Test func aBiometricClusterIsNeverRewrittenWithThePassword() async throws {
        let rig = KubernetesImportRig()
        let keys = MemoryKeyStore()
        let text = KubernetesImportRig.document(user: "    token: synthetic\n")
        let record = try await rig.importer(store: keys).importCluster(
            kubeconfigText: text, namespace: "agents", serviceAccount: "gate", alias: "laptop"
        )
        let blob = keys.stored(account: record.keychainAccount)
        rig.biometry = false
        rig.passwordApproval = true

        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer(store: keys).importCluster(
                kubeconfigText: text, namespace: "other", serviceAccount: "gate", alias: "laptop",
                replacing: record.id
            )
        }
        await #expect(throws: VaultError.noBiometry) {
            try await rig.importer(store: keys).rename(id: record.id, alias: "mini")
        }

        #expect(rig.passwordConfirmations == 0)
        #expect(rig.clusterStore.clusters() == [record])
        #expect(keys.stored(account: record.keychainAccount) == blob)
        #expect(keys.passwordAccounts.isEmpty)
    }

    @Test func replaceKeepsIdOverwritesKeychainAndEndsGrants() async throws {
        let rig = KubernetesImportRig()
        let first = try await rig.importer().importCluster(
            kubeconfigText: KubernetesImportRig.document(user: "    token: old-token\n"),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "first"
        )
        #expect(rig.endGrantsIDs.isEmpty)

        let replaced = try await rig.importer().importCluster(
            kubeconfigText: KubernetesImportRig.document(
                user: "    token: new-token\n",
                server: "https://other.example:8443"
            ),
            namespace: "prod",
            serviceAccount: "runner",
            alias: "second",
            replacing: first.id
        )
        #expect(replaced.id == first.id)
        #expect(replaced.keychainAccount == first.keychainAccount)
        #expect(replaced.alias == "second")
        #expect(replaced.serverHost == "other.example:8443")
        #expect(replaced.namespace == "prod")
        #expect(replaced.serviceAccount == "runner")
        #expect(rig.clusterStore.clusters().count == 1)
        #expect(rig.clusterStore.clusters()[0].id == first.id)
        #expect(rig.keyStore.accounts == [first.keychainAccount])
        #expect(rig.endGrantsIDs == [first.id])

        let loaded = try KeychainKubernetesSecretSource(store: rig.keyStore)
            .load(for: replaced, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        guard case .bearer(let token) = loaded.master else {
            Issue.record("expected bearer master")
            return
        }
        #expect(token.hasSameBytes(as: KubernetesFixtures.secret("new-token")))
    }

    @Test func replaceUnknownIdRefusesBeforeStore() async {
        let rig = KubernetesImportRig()
        await #expect(throws: VaultError.notConfigured) {
            try await rig.importer().importCluster(
                kubeconfigText: KubernetesImportRig.document(user: "    token: t\n"),
                namespace: "agents",
                serviceAccount: "gate",
                alias: "x",
                replacing: UUID()
            )
        }
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func removeDeletesRecordAndKeychainAndEndsGrants() async throws {
        let rig = KubernetesImportRig()
        let record = try await rig.importer().importCluster(
            kubeconfigText: KubernetesImportRig.document(user: "    token: t\n"),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "agents"
        )
        try await rig.importer().remove(id: record.id)
        #expect(rig.clusterStore.clusters().isEmpty)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.endGrantsIDs == [record.id])
    }

    @Test func verifyFailureStoresNothingAndSkipsTouchID() async {
        let rig = KubernetesImportRig(verifyError: KubernetesProviderError.upstream(
            status: 404,
            message: "serviceaccounts \"gate\" not found"
        ))
        await #expect(throws: KubernetesProviderError.upstream(
            status: 404,
            message: "serviceaccounts \"gate\" not found"
        )) {
            try await rig.importer().importCluster(
                kubeconfigText: KubernetesImportRig.document(user: "    token: master-token\n"),
                namespace: "agents",
                serviceAccount: "gate",
                alias: "agents"
            )
        }
        #expect(rig.verifyCalls == 1)
        #expect(rig.biometricConfirmations == 0)
        #expect(rig.keyStore.accounts.isEmpty)
        #expect(rig.clusterStore.clusters().isEmpty)
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func verifyRunsBeforeTouchIDOnSuccess() async throws {
        let rig = KubernetesImportRig()
        _ = try await rig.importer().importCluster(
            kubeconfigText: KubernetesImportRig.document(user: "    token: master-token\n"),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "agents"
        )
        #expect(rig.verifyCalls == 1)
        #expect(rig.biometricConfirmations == 1)
        #expect(rig.verifyBeforeBiometry == true)
    }

    @Test func replaceAlsoVerifiesTokenTarget() async throws {
        let rig = KubernetesImportRig()
        let first = try await rig.importer().importCluster(
            kubeconfigText: KubernetesImportRig.document(user: "    token: old-token\n"),
            namespace: "agents",
            serviceAccount: "gate",
            alias: "first"
        )
        #expect(rig.verifyCalls == 1)

        rig.verifyError = KubernetesProviderError.upstream(status: 403, message: "forbidden")
        await #expect(throws: KubernetesProviderError.upstream(status: 403, message: "forbidden")) {
            try await rig.importer().importCluster(
                kubeconfigText: KubernetesImportRig.document(user: "    token: new-token\n"),
                namespace: "missing",
                serviceAccount: "nope",
                alias: "second",
                replacing: first.id
            )
        }
        #expect(rig.verifyCalls == 2)
        #expect(rig.biometricConfirmations == 1)
        #expect(rig.clusterStore.clusters().count == 1)
        #expect(rig.clusterStore.clusters()[0].namespace == "agents")
        #expect(rig.endGrantsIDs.isEmpty)
    }

    @Test func verifySentenceMapsNotFoundAndForbidden() {
        #expect(
            KubernetesSettingsFormatting.errorSentence(
                KubernetesProviderError.upstream(status: 404, message: "not found")
            )
            == "That Namespace or ServiceAccount was not found on the cluster."
        )
        #expect(
            KubernetesSettingsFormatting.errorSentence(
                KubernetesProviderError.upstream(status: 403, message: "forbidden")
            )
            == "The imported credential is forbidden to mint tokens for that ServiceAccount."
        )
        #expect(
            KubernetesSettingsFormatting.errorSentence(
                URLError(.secureConnectionFailed)
            )
            == "TLS handshake with the cluster failed."
        )
    }
}

@MainActor
private final class KubernetesImportRig {
    let keyStore = InfisicalMemoryKeyStore()
    let clusterStore: KubernetesClusterStore
    let suiteName: String
    var biometry: Bool
    var approveBiometry: Bool
    var verifyError: (any Error)?
    var passwordApproval = false
    private(set) var passwordConfirmations = 0
    private(set) var biometricConfirmations = 0
    private(set) var verifyCalls = 0
    private(set) var verifyBeforeBiometry = false
    private(set) var endGrantsIDs: [UUID] = []
    let fixedNow = Date(timeIntervalSince1970: 1_796_083_200)

    init(
        biometry: Bool = true,
        approveBiometry: Bool = true,
        verifyError: (any Error)? = nil
    ) {
        suiteName = "gate425-kubernetes-import-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        clusterStore = KubernetesClusterStore(defaults: defaults)
        self.biometry = biometry
        self.approveBiometry = approveBiometry
        self.verifyError = verifyError
    }

    deinit {
        UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
    }

    func importer(store: (any KeyStore)? = nil) -> KubernetesClusterImporter {
        var importer = KubernetesClusterImporter(
            secretSource: KeychainKubernetesSecretSource(store: store ?? keyStore),
            clusterStore: clusterStore,
            biometryAvailable: { [weak self] in self?.biometry ?? false },
            confirmWithBiometry: { [weak self] in
                guard let self else { return nil }
                self.biometricConfirmations += 1
                guard self.approveBiometry else { return nil }
                return VaultAuthorization(context: LAContext())
            },
            endClusterGrants: { [weak self] id in
                self?.endGrantsIDs.append(id)
            },
            verifyTokenTarget: { [weak self] _ in
                guard let self else { return }
                self.verifyCalls += 1
                self.verifyBeforeBiometry = self.biometricConfirmations == 0
                if let verifyError = self.verifyError {
                    throw verifyError
                }
            },
            now: { [fixedNow] in fixedNow }
        )
        importer.passwordApproval = { [weak self] in self?.passwordApproval ?? false }
        importer.confirmWithPassword = { [weak self] in
            self?.passwordConfirmations += 1
            return VaultAuthorization(context: LAContext(), factor: .password)
        }
        return importer
    }

    static func document(
        user: String,
        server: String = "https://k8s.example:6443",
        clusterExtra: String = "",
        omitInlineCA: Bool = false
    ) -> String {
        let caLine = omitInlineCA ? "" : "    certificate-authority-data: \(b64(KubernetesFixtures.caPEM))\n"
        let userText = user.hasSuffix("\n") ? user : user + "\n"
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
        clusters:
        - name: c
          cluster:
            server: \(server)
        \(caLine)\(clusterExtra)
        users:
        - name: u
          user:
        \(userText)
        """
    }

    static func multiContextDocument() -> String {
        """
        apiVersion: v1
        kind: Config
        preferences: {}
        current-context: agents
        contexts:
        - name: agents
          context:
            cluster: c
            user: u
        - name: other-ok
          context:
            cluster: other
            user: u2
        clusters:
        - name: c
          cluster:
            server: https://k8s.example:6443
            certificate-authority-data: \(b64(KubernetesFixtures.caPEM))
        - name: other
          cluster:
            server: https://other.example:6443
            certificate-authority-data: \(b64(KubernetesFixtures.caPEM))
        users:
        - name: u
          user:
            token: first
        - name: u2
          user:
            token: second
        """
    }

    /// `current-context` stays on the clean `agents` context; `bad` is the chosen one.
    static func multiContextWithBadOther(
        otherClusterExtra: String = "",
        otherUser: String
    ) -> String {
        let userText = otherUser.hasSuffix("\n") ? otherUser : otherUser + "\n"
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
        - name: bad
          context:
            cluster: bad-c
            user: bad-u
        clusters:
        - name: c
          cluster:
            server: https://k8s.example:6443
            certificate-authority-data: \(b64(KubernetesFixtures.caPEM))
        - name: bad-c
          cluster:
            server: https://bad.example:6443
            certificate-authority-data: \(b64(KubernetesFixtures.caPEM))
        \(otherClusterExtra)
        users:
        - name: u
          user:
            token: first
        - name: bad-u
          user:
        \(userText)
        """
    }

    static func certUser() -> String {
        """
            client-certificate-data: \(b64(KubernetesFixtures.leafPEM))
            client-key-data: \(b64(KubernetesFixtures.leafKeyPEM))
        """ + "\n"
    }

    private static func b64(_ pem: String) -> String {
        Data(pem.utf8).base64EncodedString()
    }
}
