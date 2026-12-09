import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

struct KubernetesStoreTests {
    @Test func bearerBlobRoundTripAndDescriptionOmitsToken() throws {
        let token = "master-bearer-MUST-NOT-APPEAR"
        let credential = try KubernetesFixtures.bearer(token: token)
        let text = String(describing: credential)
        #expect(text.contains("https://k8s.example:6443"))
        #expect(text.contains("namespace: agents"))
        #expect(text.contains("serviceAccount: gate"))
        #expect(text.contains("alias: agents"))
        #expect(text.contains("master: <redacted>"))
        #expect(!text.contains(token))
        #expect(!text.contains("BEGIN"))
        #expect(!text.contains(credential.caData))

        let blob = try credential.serialize()
        defer { blob.wipe() }
        let json = try blob.withUnsafeBytes { String(bytes: $0, encoding: .utf8) ?? "" }
        #expect(json.contains(token))
        let restored = try KubernetesCredential.deserialize(blob)
        defer { restored.wipeSecret() }
        #expect(restored.server == credential.server)
        #expect(restored.namespace == "agents")
        #expect(restored.serviceAccount == "gate")
        #expect(restored.alias == "agents")
        #expect(restored.caData == credential.caData)
        guard case .bearer(let restoredToken) = restored.master else {
            Issue.record("expected a bearer master")
            return
        }
        #expect(restoredToken.hasSameBytes(as: KubernetesFixtures.secret(token)))
        let access = KubernetesAccessToken(
            token: token,
            expiresAt: Date(timeIntervalSince1970: 10),
            issuedAt: Date(timeIntervalSince1970: 1)
        )
        #expect(!String(describing: access).contains(token))
    }

    @Test func certificateBlobRoundTripAndDescriptionOmitsKey() throws {
        let credential = try KubernetesFixtures.certificate()
        let text = String(describing: credential)
        #expect(!text.contains("PRIVATE KEY"))
        #expect(!text.contains("BEGIN CERTIFICATE"))
        let blob = try credential.serialize()
        defer { blob.wipe() }
        let restored = try KubernetesCredential.deserialize(blob)
        defer { restored.wipeSecret() }
        guard case .clientCertificate(let certificatePEM, let keyPEM) = restored.master else {
            Issue.record("expected a client certificate")
            return
        }
        #expect(certificatePEM == Data(KubernetesFixtures.leafPEM.utf8))
        #expect(keyPEM.hasSameBytes(as: KubernetesFixtures.secret(KubernetesFixtures.leafKeyPEM)))
    }

    @Test func refusesBothMastersUnknownFieldAndBadNames() throws {
        let credential = try KubernetesFixtures.bearer()
        let blob = try credential.serialize()
        defer { blob.wipe() }
        let json = try blob.withUnsafeBytes { Data($0) }
        let object = try #require(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        var both = object
        both["clientCertificateData"] = Data(KubernetesFixtures.leafPEM.utf8).base64EncodedString()
        both["clientKeyData"] = Data(KubernetesFixtures.leafKeyPEM.utf8).base64EncodedString()
        #expect(throws: KubernetesCredential.ValidationError.bothMasters) {
            try Self.credential(both)
        }
        var extra = object
        extra["exec"] = "no"
        #expect(throws: KubernetesProviderError.malformedResponse("credential blob has an unexpected field")) {
            try Self.credential(extra)
        }
        #expect(throws: KubernetesCredential.ValidationError.emptyAlias) {
            try KubernetesCredential(
                server: try KubernetesHost.parse("https://k8s.example"),
                caPEM: KubernetesFixtures.pemData(KubernetesFixtures.caPEM),
                namespace: "agents",
                serviceAccount: "gate",
                alias: "   ",
                master: .bearer(KubernetesFixtures.secret("t"))
            )
        }
        #expect(throws: KubernetesCredential.ValidationError.invalidName) {
            try KubernetesCredential.dnsLabel("Bad_Name")
        }
        #expect(try KubernetesCredential.dnsLabel("a") == "a")
        #expect(try KubernetesCredential.dnsLabel("gate-425") == "gate-425")
    }

    @Test func clusterListResolveAndLenientDrop() throws {
        let suite = "KubernetesStoreTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = KubernetesClusterStore(defaults: defaults)
        let id = UUID()
        let record = KubernetesClusterRecord(
            id: id,
            alias: "Agents",
            serverHost: "k8s.example:6443",
            namespace: "agents",
            serviceAccount: "gate",
            keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        store.upsert(record)
        #expect(store.resolve("agents") == .found(record))
        #expect(store.resolve(id.uuidString) == .found(record))
        #expect(store.resolve(nil) == .found(record))
        let otherID = UUID()
        let other = KubernetesClusterRecord(
            id: otherID,
            alias: "other",
            serverHost: "other.example",
            namespace: "ns",
            serviceAccount: "sa",
            keychainAccount: KubernetesClusterRecord.keychainAccount(for: otherID),
            importedAt: record.importedAt
        )
        store.upsert(other)
        #expect(store.resolve(nil) == .ambiguous)
        #expect(store.resolve("missing") == .unknown)

        var rows = try #require(
            try JSONSerialization.jsonObject(with: defaults.data(forKey: KubernetesClusterStore.clustersKey)!) as? [[String: Any]]
        )
        rows.append(["id": UUID().uuidString, "alias": "bad name!", "serverHost": "h", "namespace": "n", "serviceAccount": "s", "keychainAccount": "nope", "importedAt": 0])
        defaults.set(try JSONSerialization.data(withJSONObject: rows), forKey: KubernetesClusterStore.clustersKey)
        #expect(store.clusters().count == 2)
        store.remove(id: id)
        store.remove(id: otherID)
        #expect(store.clusters().isEmpty)
        #expect(store.resolve(nil) == .notConfigured)
        #expect(store.resolve("prod") == .notConfigured)
    }

    @Test func secretSourceRoundTripUsesBlobServer() throws {
        let keyStore = InfisicalMemoryKeyStore()
        let source = KeychainKubernetesSecretSource(store: keyStore)
        let id = UUID()
        let record = KubernetesClusterRecord(
            id: id,
            alias: "agents",
            serverHost: "display-only.example",
            namespace: "agents",
            serviceAccount: "gate",
            keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let credential = try KubernetesFixtures.bearer(server: "https://real.example:6443/k8s")
        try source.store(credential, for: record)
        let loaded = try source.load(for: record, authorization: VaultAuthorization(context: LAContext()))
        defer { loaded.wipeSecret() }
        #expect(loaded.server.url.absoluteString == "https://real.example:6443/k8s")
        #expect(loaded.server.serverHost == "real.example:6443")
        #expect(keyStore.accounts == [record.keychainAccount])
        try source.remove(for: record)
        #expect(keyStore.accounts.isEmpty)
    }

    private static func credential(_ object: [String: Any]) throws -> KubernetesCredential {
        var data = try JSONSerialization.data(withJSONObject: object)
        let blob = SecretBytes.consuming(&data)
        defer { blob.wipe() }
        return try KubernetesCredential.deserialize(blob)
    }
}
