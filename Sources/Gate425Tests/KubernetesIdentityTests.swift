import Foundation
import Testing
@testable import Gate425

struct KubernetesIdentityTests {
    @Test func rsaPKCS1AndPKCS8Sign() throws {
        try assertSigns(KubernetesFixtures.rsaPKCS1, algorithm: .rsaSignatureMessagePKCS1v15SHA256)
        try assertSigns(KubernetesFixtures.rsaPKCS8, algorithm: .rsaSignatureMessagePKCS1v15SHA256)
    }

    @Test func rsaShorterThanGitHubFloorStillParses() throws {
        let parsed = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.rsa512PKCS1))
        defer { parsed.wipe() }
        let key = try parsed.secKey()
        #expect(SecKeyCopyPublicKey(key) != nil)
    }

    @Test func ellipticSEC1AndPKCS8SignAndMatchTheCA() throws {
        try assertSigns(KubernetesFixtures.ecSEC1, algorithm: .ecdsaSignatureMessageX962SHA256)
        try assertSigns(KubernetesFixtures.ecPKCS8, algorithm: .ecdsaSignatureMessageX962SHA256)
        try assertSigns(KubernetesFixtures.ec384SEC1, algorithm: .ecdsaSignatureMessageX962SHA256)
        let sec1 = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.ecSEC1))
        let pkcs8 = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(KubernetesFixtures.ecPKCS8))
        defer { sec1.wipe(); pkcs8.wipe() }
        #expect(try sec1.applicationLabel() == pkcs8.applicationLabel())
        let caDER = try #require(try KubernetesCertificatePEM.ders(in: Data(KubernetesFixtures.caPEM.utf8), allowMany: false).first)
        #expect(try sec1.applicationLabel() == KubernetesCertificatePEM.applicationLabel(certificateDER: caDER))
        let leafDER = try #require(try KubernetesCertificatePEM.ders(in: Data(KubernetesFixtures.leafPEM.utf8), allowMany: false).first)
        #expect(try sec1.applicationLabel() != KubernetesCertificatePEM.applicationLabel(certificateDER: leafDER))
    }

    /// A CA whose notAfter is application-tagged UTCTime is refused by Security until the
    /// tag class is universal. Import anchors that CA.
    @Test func applicationTaggedUTCTimeStillParsesAsCertificate() throws {
        let original = try #require(
            try KubernetesCertificatePEM.ders(in: Data(KubernetesFixtures.caPEM.utf8), allowMany: false).first
        )
        var broken = [UInt8](original)
        let timeAt = try #require(broken.indices.first { index in
            index + 15 <= broken.count
                && broken[index] == 0x17
                && broken[index + 1] == 0x0d
                && broken[(index + 2)..<(index + 14)].allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
                && broken[index + 14] == 0x5a
        })
        broken[timeAt] = 0x57
        let corrupted = Data(broken)
        #expect(SecCertificateCreateWithData(nil, corrupted as CFData) == nil)
        let repaired = KubernetesCertificatePEM.repairingApplicationTaggedUTCTime(corrupted)
        #expect(repaired[timeAt] == 0x17)
        #expect(SecCertificateCreateWithData(nil, repaired as CFData) != nil)
        let parsed = try #require(
            try KubernetesCertificatePEM.ders(in: Data(pemCertificate(repaired).utf8), allowMany: false).first
        )
        #expect(SecCertificateCreateWithData(nil, parsed as CFData) != nil)
        let unrelated = Data([0x57, 0x0d, 0x41])
        #expect(KubernetesCertificatePEM.repairingApplicationTaggedUTCTime(unrelated) == unrelated)
    }

    private func pemCertificate(_ der: Data) -> String {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
    }

    @Test func encryptedAndGarbagePEMAreRefused() {
        #expect(throws: KubernetesKeyError.encrypted) {
            try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"))
        }
        #expect(throws: KubernetesKeyError.notPEM) {
            try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret("not a pem"))
        }
    }

    /// Identity lookup must not rely on `kSecAttrLabel` alone on `kSecClassIdentity`.
    @Test func identityQueriesUseApplicationTagAndCertificateLabel() {
        let label = "gate425.kubernetes.00000000-0000-0000-0000-000000000001"
        let group = "XXXXXXXXXX.app.gate425"
        let byTag = KeychainKubernetesClientIdentity.identityByApplicationTagQuery(label: label, group: group)
        #expect(byTag[kSecClass as String] as? String == (kSecClassIdentity as String))
        #expect(byTag[kSecAttrApplicationTag as String] as? Data == Data(label.utf8))
        #expect(byTag[kSecAttrLabel as String] == nil)
        #expect(byTag[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(byTag[kSecAttrAccessGroup as String] as? String == group)
        #expect(byTag[kSecAttrSynchronizable as String] as? Bool == false)

        let byCert = KeychainKubernetesClientIdentity.certificateByLabelQuery(label: label, group: group)
        #expect(byCert[kSecClass as String] as? String == (kSecClassCertificate as String))
        #expect(byCert[kSecAttrLabel as String] as? String == label)
        #expect(byCert[kSecAttrApplicationTag as String] == nil)
        #expect(byCert[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(byCert[kSecAttrAccessGroup as String] as? String == group)

        let attrs = KeychainKubernetesClientIdentity.certificateAttributesByLabelQuery(label: label, group: group)
        #expect(attrs[kSecReturnAttributes as String] as? Bool == true)
        #expect(attrs[kSecReturnRef as String] == nil)
        #expect(attrs[kSecAttrLabel as String] as? String == label)
    }

    @Test func serverTrustAnchorsOnlyToTheImportedCA() throws {
        let leaf = try #require(try certificate(KubernetesFixtures.leafPEM))
        let ca = try #require(try certificate(KubernetesFixtures.caPEM))
        let other = try #require(try certificate(KubernetesFixtures.otherPEM))
        let trust = try #require(trust(leaf))
        #expect(KubernetesServerTrust.evaluate(trust, anchors: [ca], host: "gate425-test-leaf"))
        #expect(KubernetesServerTrust.evaluate(trust, anchors: [other], host: "gate425-test-leaf") == false)
        #expect(KubernetesServerTrust.evaluate(trust, anchors: [], host: "gate425-test-leaf") == false)
        #expect(KubernetesServerTrust.evaluate(trust, anchors: [ca], host: "not-the-leaf.example") == false)
        #expect(KubernetesServerTrust.evaluate(trust, anchors: [ca], host: "") == false)
    }

    /// The fixture leaf is valid for ten years. URLSession's SSL policy rejects that with
    /// errSecCertificateValidityPeriodTooLong before the hostname. Import must still trust it
    /// for its own name and refuse a different name.
    @Test func longLivedLeafTrustsItsNameAndRejectsAnother() throws {
        let leaf = try #require(try certificate(KubernetesFixtures.leafPEM))
        let ca = try #require(try certificate(KubernetesFixtures.caPEM))
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(
            leaf,
            SecPolicyCreateSSL(true, "gate425-test-leaf" as CFString),
            &trust
        )
        let created = try #require(status == errSecSuccess ? trust : nil)
        #expect(KubernetesServerTrust.evaluate(created, anchors: [ca], host: "gate425-test-leaf"))
        #expect(KubernetesServerTrust.evaluate(created, anchors: [ca], host: "not-the-leaf.example") == false)
    }

    private func assertSigns(_ pem: String, algorithm: SecKeyAlgorithm) throws {
        let parsed = try KubernetesPrivateKeyPEM.parse(KubernetesFixtures.secret(pem))
        defer { parsed.wipe() }
        let key = try parsed.secKey()
        #expect(SecKeyIsAlgorithmSupported(key, .sign, algorithm))
        let message = Data("gate425-kubernetes".utf8)
        var error: Unmanaged<CFError>?
        let signature = SecKeyCreateSignature(key, algorithm, message as CFData, &error)
        let signed = try #require(signature)
        let publicKey = try #require(SecKeyCopyPublicKey(key))
        #expect(SecKeyVerifySignature(publicKey, algorithm, message as CFData, signed, &error))
    }

    private func certificate(_ pem: String) throws -> SecCertificate? {
        let der = try KubernetesCertificatePEM.ders(in: Data(pem.utf8), allowMany: false).first
        guard let der else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }

    private func trust(_ certificate: SecCertificate) -> SecTrust? {
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust)
        guard status == errSecSuccess else { return nil }
        return trust
    }
}
