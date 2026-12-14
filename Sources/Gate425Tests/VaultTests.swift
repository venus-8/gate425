import Foundation
import LocalAuthentication
import Security
import Testing
@testable import Gate425

/// Vault: PEM parsing, DER validation, RS256 app JWT, zeroing, and the import/load flow
/// through an in-memory `KeyStore`. The real data-protection keychain needs a signed build with
/// the access-group entitlement, so `KeychainKeyStore` is covered here only by its pure parts
/// (query shape, status mapping, access-group match, refusal without the entitlement).
struct VaultTests {
    // MARK: - PEM

    @Test func pkcs1PEMParsesToItsDER() throws {
        let der = Fixture.rsa2048
        let parsed = try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(der, label: "RSA PRIVATE KEY")))
        #expect(Fixture.data(parsed) == der)
    }

    @Test func pkcs8PEMUnwrapsToTheSamePKCS1DER() throws {
        let der = Fixture.rsa2048
        let pkcs8 = Fixture.pkcs8(der, algorithm: Fixture.rsaAlgorithm)
        let parsed = try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(pkcs8, label: "PRIVATE KEY")))
        #expect(Fixture.data(parsed) == der)
    }

    @Test func crlfAndSurroundingWhitespaceAreAccepted() throws {
        let der = Fixture.rsa2048
        var text = Data("\n  \r\n".utf8)
        text.append(Fixture.pem(der, label: "RSA PRIVATE KEY", lineEnding: "\r\n"))
        text.append(Data("\n\n".utf8))
        let parsed = try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(text))
        #expect(Fixture.data(parsed) == der)
    }

    @Test func encryptedPEMIsRejected() {
        let legacy = Fixture.pem(
            Fixture.rsa2048,
            label: "RSA PRIVATE KEY",
            headers: ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF"]
        )
        #expect(throws: VaultError.invalidKey(.encrypted)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(legacy))
        }
        let pkcs8 = Fixture.pem(Fixture.rsa2048, label: "ENCRYPTED PRIVATE KEY")
        #expect(throws: VaultError.invalidKey(.encrypted)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(pkcs8))
        }
    }

    @Test func ecAndOtherKeyTypesAreRejected() {
        let ecLabel = Fixture.pem(Data(Fixture.tlv(0x30, Fixture.tlv(0x02, [1]))), label: "EC PRIVATE KEY")
        #expect(throws: VaultError.invalidKey(.unsupportedType)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(ecLabel))
        }
        let ecPKCS8 = Fixture.pkcs8(Data(repeating: 0x11, count: 40), algorithm: Fixture.ecAlgorithm)
        #expect(throws: VaultError.invalidKey(.unsupportedType)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(ecPKCS8, label: "PRIVATE KEY")))
        }
        let openSSH = Fixture.pem(Data(repeating: 0x22, count: 48), label: "OPENSSH PRIVATE KEY")
        #expect(throws: VaultError.invalidKey(.unsupportedType)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(openSSH))
        }
        var multiPrime = Fixture.rsa2048
        // 30 82 LL LL | 02 01 <version>: version 1 is the multi-prime form.
        multiPrime[multiPrime.startIndex + 6] = 1
        #expect(throws: VaultError.invalidKey(.unsupportedType)) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(multiPrime, label: "RSA PRIVATE KEY")))
        }
    }

    @Test func malformedOrTruncatedDERIsRejected() {
        let der = Fixture.rsa2048
        let body = der.dropFirst(4)
        var wrongTag = der
        wrongTag[wrongTag.startIndex + 4] = 0x04
        let cases: [(String, Data)] = [
            ("truncated", der.dropFirst(0).dropLast(10)),
            ("trailing byte", der + Data([0x00])),
            ("indefinite length", Data([0x30, 0x80]) + body + Data([0x00, 0x00])),
            ("length past the end", Data([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF]) + body),
            ("non-minimal length", Data([0x30, 0x83, 0x00]) + der[der.startIndex + 2..<der.startIndex + 4] + body),
            ("version not an INTEGER", wrongTag),
            ("empty SEQUENCE", Data([0x30, 0x00])),
            ("truncated PKCS#8 payload", Fixture.pkcs8(der.dropFirst(0).dropLast(10), algorithm: Fixture.rsaAlgorithm)),
        ]
        for (name, bytes) in cases {
            let label = name.contains("PKCS#8") ? "PRIVATE KEY" : "RSA PRIVATE KEY"
            #expect(throws: VaultError.invalidKey(.malformedDER), "\(name)") {
                try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(bytes, label: label)))
            }
        }
    }

    @Test func badArmourOrBase64IsRejected() {
        let good = String(decoding: Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY"), as: UTF8.self)
        var lines = good.split(separator: "\n").map(String.init)
        let begin = lines.removeFirst()
        let end = lines.removeLast()
        let cases: [(String, String)] = [
            ("no armour", lines.joined(separator: "\n")),
            ("mismatched END", ([begin] + lines + ["-----END PRIVATE KEY-----"]).joined(separator: "\n")),
            ("bad character", ([begin, "*" + lines[0].dropFirst()] + lines.dropFirst() + [end]).joined(separator: "\n")),
            ("padding mid-body", ([begin, "AA=="] + lines + [end]).joined(separator: "\n")),
            ("partial quantum", ([begin, "AAA"] + [end]).joined(separator: "\n")),
            ("text after END", good + "trailer\n"),
            ("empty body", [begin, end].joined(separator: "\n")),
        ]
        for (name, text) in cases {
            #expect(throws: VaultError.invalidKey(.notPEM), "\(name)") {
                try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Data(text.utf8)))
            }
        }
    }

    @Test func rsaKeyBelow2048BitsIsRejected() {
        let small = Fixture.makeRSA(bits: 1024)
        #expect(throws: VaultError.invalidKey(.keyTooSmall(bits: 1024))) {
            try PrivateKeyPEM.pkcs1DER(fromPEM: Fixture.secret(Fixture.pem(small, label: "RSA PRIVATE KEY")))
        }
        #expect(throws: VaultError.invalidKey(.keyTooSmall(bits: 1024))) {
            try VaultKey(pkcs1DER: Fixture.secret(small))
        }
    }

    // MARK: - JWT

    @Test func appJWTHasExactHeaderAndClaimsAndVerifiesWithThePublicKey() throws {
        let key = try VaultKey(pkcs1DER: Fixture.secret(Fixture.rsa2048))
        let signer = AppJWTSigner(appID: "123456", clock: { Date(timeIntervalSince1970: 1_700_000_000.9) })
        let jwt = try signer.sign(with: key)
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        try #require(parts.count == 3)
        #expect(Fixture.base64URLDecodeString(parts[0]) == #"{"alg":"RS256","typ":"JWT"}"#)
        #expect(Fixture.base64URLDecodeString(parts[1]) == #"{"iat":1699999940,"exp":1700000540,"iss":"123456"}"#)
        for part in parts {
            #expect(!part.contains("=") && !part.contains("+") && !part.contains("/"))
        }
        let signature = try #require(Fixture.base64URLDecode(parts[2]))
        #expect(signature.count == 256)
        let publicKey = Fixture.publicKey(fromPKCS1: Fixture.rsa2048)
        #expect(Fixture.verify(publicKey, message: parts[0] + "." + parts[1], signature: signature))
        let tamperedClaims = AppJWTSigner.base64URL(Data(#"{"iat":1699999940,"exp":1700000540,"iss":"999"}"#.utf8))
        #expect(!Fixture.verify(publicKey, message: parts[0] + "." + tamperedClaims, signature: signature))
    }

    @Test func base64URLUsesTheURLAlphabetWithoutPadding() {
        #expect(AppJWTSigner.base64URL(Data([0xFB, 0xFF])) == "-_8")
        #expect(AppJWTSigner.base64URL(Data([0x00])) == "AA")
    }

    // MARK: - Zeroing

    @Test func consumingZeroesTheSourceDataAndWipeZeroesTheBuffer() {
        var data = Data("-----BEGIN RSA PRIVATE KEY-----".utf8)
        let count = data.count
        let secret = SecretBytes.consuming(&data)
        #expect(data.count == count)
        #expect(data.allSatisfy { $0 == 0 })
        #expect(!secret.isZeroed)
        secret.wipe()
        #expect(secret.isZeroed)
    }

    @Test func vaultKeyStillSignsAfterItsInputBufferIsWiped() throws {
        let der = Fixture.secret(Fixture.rsa2048)
        let key = try VaultKey(pkcs1DER: der)
        der.wipe()
        #expect(der.isZeroed)
        let message = "payload"
        let signature = try key.sign(Data(message.utf8))
        #expect(Fixture.verify(Fixture.publicKey(fromPKCS1: Fixture.rsa2048), message: message, signature: signature))
        key.drop()
        #expect(!key.isLoaded)
        #expect(throws: VaultError.keyNotLoaded) { try key.sign(Data(message.utf8)) }
    }

    // MARK: - Vault flow (in-memory KeyStore)

    @Test func importStoresPKCS1DERZeroesThePEMAndSavesConfig() async throws {
        let harness = Harness()
        let pem = Fixture.secret(Fixture.pem(Fixture.pkcs8(Fixture.rsa2048, algorithm: Fixture.rsaAlgorithm), label: "PRIVATE KEY"))
        let authorization = VaultAuthorization(context: LAContext())

        let record = try await harness.vault.importKey(pem: pem, appID: " 123456 ", alias: "app-one", authorization: authorization)

        #expect(pem.isZeroed)
        #expect(harness.store.storedDER == Fixture.rsa2048)
        #expect(harness.store.liveAuthorizationOnLoad == [true])
        #expect(authorization.isInvalidated)
        #expect(harness.configStore.apps() == [record])
        #expect(record.appID == "123456")
        #expect(record.alias == "app-one")
        #expect(record.keychainAccount == GitHubAppRecord.keychainAccount(for: record.id, mode: .biometric))
        #expect(await harness.vault.isConfigured())
        #expect(await harness.vault.isKeyLoaded == false)
    }

    @Test func importWithoutBiometryIsRefusedAndStoresNothing() async {
        let harness = Harness(biometry: false)
        let pem = Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY"))
        let authorization = VaultAuthorization(context: LAContext())
        await #expect(throws: VaultError.noBiometry) {
            try await harness.vault.importKey(pem: pem, appID: "1", alias: "a", authorization: authorization)
        }
        #expect(pem.isZeroed)
        #expect(authorization.isInvalidated)
        #expect(harness.store.storedDER == nil)
        #expect(harness.configStore.apps().isEmpty)
    }

    @Test func importRefusesBadConfigOrKeyBeforeTouchingTheStore() async {
        let harness = Harness()
        let goodPEM = { Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY")) }
        await #expect(throws: VaultError.invalidConfig) {
            try await harness.vault.importKey(pem: goodPEM(), appID: "12a", alias: "app", authorization: Fixture.authorization())
        }
        await #expect(throws: VaultError.invalidConfig) {
            try await harness.vault.importKey(pem: goodPEM(), appID: "12", alias: "bad\nalias", authorization: Fixture.authorization())
        }
        let encrypted = Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "ENCRYPTED PRIVATE KEY"))
        await #expect(throws: VaultError.invalidKey(.encrypted)) {
            try await harness.vault.importKey(pem: encrypted, appID: "12", alias: "app", authorization: Fixture.authorization())
        }
        #expect(encrypted.isZeroed)
        #expect(harness.store.storedDER == nil)
        #expect(harness.store.storeCalls == 0)
    }

    @Test func failedRotationKeepsReadableKeyAndOriginalRecord() async throws {
        let harness = Harness()
        let old = try await harness.vault.importKey(
            pem: Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY")),
            appID: "12", alias: "original", authorization: Fixture.authorization()
        )
        let replacement = Fixture.secret(Fixture.pem(Fixture.makeRSA(bits: 2048), label: "RSA PRIVATE KEY"))
        let authorization = Fixture.authorization()
        harness.store.loadFailure = .authorizationRequired
        await #expect(throws: VaultError.authorizationRequired) {
            try await harness.vault.importKey(pem: replacement, appID: "12", alias: "new", authorization: authorization)
        }
        #expect(authorization.isInvalidated)
        #expect(replacement.isZeroed)
        #expect(harness.configStore.apps() == [old])
        #expect(harness.store.accounts == [old.keychainAccount])
        harness.store.loadFailure = nil
        try await harness.vault.load(authorization: Fixture.authorization())
        #expect(harness.store.storedDER == Fixture.rsa2048)
    }

    @Test func failedRemovalOfOldKeyRollsBackRotation() async throws {
        let harness = Harness()
        let old = try await harness.vault.importKey(
            pem: Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY")),
            appID: "12", alias: "original", authorization: Fixture.authorization()
        )
        harness.store.refuseDelete(account: old.keychainAccount)
        await #expect(throws: VaultError.keychain(errSecIO)) {
            try await harness.vault.importKey(
                pem: Fixture.secret(Fixture.pem(Fixture.makeRSA(bits: 2048), label: "RSA PRIVATE KEY")),
                appID: "12", alias: "new", authorization: Fixture.authorization()
            )
        }
        #expect(harness.configStore.apps() == [old])
        #expect(harness.store.accounts == [old.keychainAccount])
        try await harness.vault.load(authorization: Fixture.authorization())
        #expect(harness.store.storedDER == Fixture.rsa2048)
    }

    @Test func failedReadBackDeletesTheStoredItemAndSavesNoConfig() async {
        let harness = Harness()
        harness.store.loadFailure = .authorizationRequired
        let pem = Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY"))
        await #expect(throws: VaultError.authorizationRequired) {
            try await harness.vault.importKey(pem: pem, appID: "12", alias: "app", authorization: Fixture.authorization())
        }
        #expect(harness.store.storeCalls == 1)
        #expect(harness.store.storedDER == nil)
        #expect(harness.configStore.apps().isEmpty)
    }

    @Test func appJWTNeedsConfigAndALoadedKey() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let harness = Harness(clock: { now })
        await #expect(throws: VaultError.notConfigured) { try await harness.vault.appJWT(for: UUID()) }
        await #expect(throws: VaultError.notConfigured) {
            try await harness.vault.load(authorization: Fixture.authorization())
        }

        let pem = Fixture.secret(Fixture.pem(Fixture.rsa2048, label: "RSA PRIVATE KEY"))
        let app = try await harness.vault.importKey(pem: pem, appID: "42", alias: "app", authorization: Fixture.authorization())
        await #expect(throws: VaultError.keyNotLoaded) { try await harness.vault.appJWT(for: app.id) }

        let authorization = Fixture.authorization()
        try await harness.vault.load(authorization: authorization)
        #expect(authorization.isInvalidated)
        #expect(await harness.vault.isKeyLoaded)

        let jwt = try await harness.vault.appJWT(for: app.id)
        let parts = jwt.split(separator: ".").map(String.init)
        try #require(parts.count == 3)
        #expect(Fixture.base64URLDecodeString(parts[1]) == #"{"iat":1799999940,"exp":1800000540,"iss":"42"}"#)
        let signature = try #require(Fixture.base64URLDecode(parts[2]))
        #expect(Fixture.verify(Fixture.publicKey(fromPKCS1: Fixture.rsa2048), message: parts[0] + "." + parts[1], signature: signature))

        await harness.vault.drop()
        #expect(await harness.vault.isKeyLoaded == false)
        await #expect(throws: VaultError.keyNotLoaded) { try await harness.vault.appJWT(for: app.id) }
    }

    @Test func vaultIsTheGitHubProvidersJWTSource() async {
        let source: any AppJWTSource = Harness().vault
        #expect(await source.appsInOrder().isEmpty)
        await #expect(throws: VaultError.notConfigured) { try await source.appJWT(for: UUID()) }
    }

    @Test func loadWithConfigButNoStoredKeyIsNotConfigured() async throws {
        let harness = Harness()
        harness.configStore.saveApps([GitHubAppRecord(
            id: UUID(), appID: "7", alias: nil, atRestMode: .biometric, keychainAccount: "github-app-private-key.x"
        )])
        await #expect(throws: VaultError.notConfigured) {
            try await harness.vault.load(authorization: Fixture.authorization())
        }
        #expect(await harness.vault.isConfigured() == false)
    }

    // MARK: - Errors, config, keychain shape

    @Test func vaultErrorsMapToWireCodes() {
        #expect(VaultError.notConfigured.wireCode.rawValue == "not_configured")
        #expect(VaultError.noBiometry.wireCode.rawValue == "no_biometry")
        #expect(VaultError.authorizationRequired.wireCode == .denied)
        #expect(VaultError.cancelled.wireCode == .denied)
        #expect(VaultError.invalidKey(.encrypted).wireCode == .badRequest)
        #expect(VaultError.invalidConfig.wireCode == .badRequest)
        #expect(VaultError.keyNotLoaded.wireCode == .internalError)
        #expect(VaultError.missingEntitlement.wireCode == .internalError)
        #expect(VaultError.keychain(errSecParam).wireCode == .internalError)
    }

    @Test func keychainStatusesMapToVaultErrors() {
        #expect(KeychainKeyStore.mapped(status: errSecItemNotFound) == .notConfigured)
        #expect(KeychainKeyStore.mapped(status: errSecUserCanceled) == .cancelled)
        #expect(KeychainKeyStore.mapped(status: errSecAuthFailed) == .authorizationRequired)
        #expect(KeychainKeyStore.mapped(status: errSecInteractionNotAllowed) == .authorizationRequired)
        #expect(KeychainKeyStore.mapped(status: errSecMissingEntitlement) == .missingEntitlement)
        #expect(KeychainKeyStore.mapped(status: errSecParam) == .keychain(errSecParam))
    }

    @Test func keychainQueryAddressesTheDataProtectionItem() {
        let query = KeychainKeyStore.baseQuery(accessGroup: "2ZZ7AW39AW.app.gate425", account: "github-app-private-key")
        #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
        #expect(query[kSecAttrService as String] as? String == "app.gate425.vault")
        #expect(query[kSecAttrAccount as String] as? String == "github-app-private-key")
        #expect(query[kSecAttrAccessGroup as String] as? String == "2ZZ7AW39AW.app.gate425")
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(query[kSecAttrAccessible as String] == nil)
        #expect(query[kSecValueData as String] == nil)
    }

    @Test func accessGroupMatchesOnlyTeamPrefixedGate425() {
        #expect(KeychainKeyStore.isGate425AccessGroup("2ZZ7AW39AW.app.gate425"))
        #expect(!KeychainKeyStore.isGate425AccessGroup("app.gate425"))
        #expect(!KeychainKeyStore.isGate425AccessGroup("2zz7aw39aw.app.gate425"))
        #expect(!KeychainKeyStore.isGate425AccessGroup("2ZZ7AW39A.app.gate425"))
        #expect(!KeychainKeyStore.isGate425AccessGroup("2ZZ7AW39AW.app.gate425.other"))
        #expect(!KeychainKeyStore.isGate425AccessGroup("2ZZ7AW39AW.app.passsumo"))
    }

    @Test func keychainStoreWithoutTheEntitlementRefusesEveryCall() {
        let store = KeychainKeyStore(accessGroup: { nil })
        let account = "github-app-private-key"
        #expect(throws: VaultError.missingEntitlement) { try store.exists(account: account) }
        #expect(throws: VaultError.missingEntitlement) { try store.delete(account: account) }
        #expect(throws: VaultError.missingEntitlement) { try store.store(pkcs1DER: Fixture.secret(Data([1])), account: account) }
        #expect(throws: VaultError.missingEntitlement) { try store.load(account: account, authorization: Fixture.authorization()) }
    }

    @Test func configAcceptsDigitsAppIDAndAnOptionalPrintableAlias() throws {
        #expect(try VaultConfig(appID: " 123 \n", alias: " My App 2 ") == VaultConfig(appID: "123", alias: "My App 2"))
        #expect(try VaultConfig(appID: "123", alias: nil).alias == nil)
        #expect(try VaultConfig(appID: "123", alias: "   ").alias == nil)
        #expect(try VaultConfig(appID: "123", alias: "Kanade AI · личный").alias == "Kanade AI · личный")
        for appID in ["", "12a", "1\"", String(repeating: "1", count: 21)] {
            #expect(throws: VaultError.invalidConfig, "\(appID)") { try VaultConfig(appID: appID, alias: "a") }
        }
        for alias in ["a\nb", "a\u{202E}b", "a\u{0}b", String(repeating: "x", count: 101)] {
            #expect(throws: VaultError.invalidConfig, "\(alias)") { try VaultConfig(appID: "1", alias: alias) }
        }
    }
}

// MARK: - Fixtures

private enum Fixture {
    /// One 2048-bit RSA key per test run, as PKCS#1 DER (`SecKeyCopyExternalRepresentation`).
    static let rsa2048: Data = makeRSA(bits: 2048)

    static let rsaOID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
    static let ecPublicKeyOID: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    static let prime256v1OID: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    static var rsaAlgorithm: [UInt8] { tlv(0x30, tlv(0x06, rsaOID) + [0x05, 0x00]) }
    static var ecAlgorithm: [UInt8] { tlv(0x30, tlv(0x06, ecPublicKeyOID) + tlv(0x06, prime256v1OID)) }

    static func makeRSA(bits: Int) -> Data {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
        ]
        var error: Unmanaged<CFError>?
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)!
        return SecKeyCopyExternalRepresentation(key, &error)! as Data
    }

    static func publicKey(fromPKCS1 der: Data) -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        let privateKey = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)!
        return SecKeyCopyPublicKey(privateKey)!
    }

    static func verify(_ publicKey: SecKey, message: String, signature: Data) -> Bool {
        SecKeyVerifySignature(
            publicKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            Data(message.utf8) as CFData,
            signature as CFData,
            nil
        )
    }

    static func pem(_ der: Data, label: String, lineEnding: String = "\n", headers: [String] = []) -> Data {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            .split(separator: "\n").map(String.init)
        let lines = ["-----BEGIN \(label)-----"] + headers + (headers.isEmpty ? [] : [""]) + body
            + ["-----END \(label)-----"]
        return Data((lines.joined(separator: lineEnding) + lineEnding).utf8)
    }

    static func length(_ count: Int) -> [UInt8] {
        if count < 0x80 { return [UInt8(count)] }
        var bytes: [UInt8] = []
        var value = count
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func tlv(_ tag: UInt8, _ contents: [UInt8]) -> [UInt8] {
        [tag] + length(contents.count) + contents
    }

    static func pkcs8(_ inner: Data, algorithm: [UInt8]) -> Data {
        Data(tlv(0x30, tlv(0x02, [0]) + algorithm + tlv(0x04, [UInt8](inner))))
    }

    static func secret(_ data: Data) -> SecretBytes {
        data.withUnsafeBytes { SecretBytes(copying: $0) }
    }

    static func data(_ secret: SecretBytes) -> Data {
        secret.withUnsafeBytes { Data($0) }
    }

    static func authorization() -> VaultAuthorization {
        VaultAuthorization(context: LAContext())
    }

    static func base64URLDecode(_ text: String) -> Data? {
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while standard.count % 4 != 0 { standard += "=" }
        return Data(base64Encoded: standard)
    }

    static func base64URLDecodeString(_ text: String) -> String? {
        base64URLDecode(text).map { String(decoding: $0, as: UTF8.self) }
    }
}

/// `KeyStore` in memory. Records whether each `load` saw a live (not yet invalidated)
/// authorization, so the tests see that the vault reads before it invalidates.
private final class InMemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var liveOnLoad: [Bool] = []
    private var loadedAccounts: [String] = []
    private var stores = 0
    private var failure: VaultError?
    private var blockedDelete: String?

    /// The one stored item's DER; `nil` when none (or several) are stored.
    var storedDER: Data? { lock.withLock { items.count == 1 ? items.values.first : nil } }
    var accounts: Set<String> { lock.withLock { Set(items.keys) } }
    func stored(account: String) -> Data? { lock.withLock { items[account] } }
    var liveAuthorizationOnLoad: [Bool] { lock.withLock { liveOnLoad } }
    var loadAccounts: [String] { lock.withLock { loadedAccounts } }
    var storeCalls: Int { lock.withLock { stores } }
    var loadFailure: VaultError? {
        get { lock.withLock { failure } }
        set { lock.withLock { failure = newValue } }
    }

    func store(pkcs1DER: SecretBytes, account: String, authorization: VaultAuthorization? = nil) throws {
        let copy = pkcs1DER.withUnsafeBytes { Data($0) }
        lock.withLock {
            stores += 1
            items[account] = copy
        }
    }

    func load(account: String, authorization: VaultAuthorization) throws -> SecretBytes {
        try lock.withLock {
            liveOnLoad.append(!authorization.isInvalidated)
            loadedAccounts.append(account)
            if let failure { throw failure }
            guard let stored = items[account] else { throw VaultError.notConfigured }
            return stored.withUnsafeBytes { SecretBytes(copying: $0) }
        }
    }

    func refuseDelete(account: String) {
        lock.withLock { blockedDelete = account }
    }

    func delete(account: String) throws {
        try lock.withLock {
            if account == blockedDelete { throw VaultError.keychain(errSecIO) }
            items[account] = nil
        }
    }

    func exists(account: String) throws -> Bool {
        lock.withLock { items[account] != nil }
    }
}

/// A `Vault` over an in-memory store and a throwaway UserDefaults suite.
private struct Harness {
    let store: InMemoryKeyStore
    let configStore: VaultConfigStore
    let vault: Vault

    init(biometry: Bool = true, clock: @escaping @Sendable () -> Date = { Date() }) {
        let suite = "gate425-vault-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let store = InMemoryKeyStore()
        let configStore = VaultConfigStore(defaults: defaults)
        self.store = store
        self.configStore = configStore
        vault = Vault(store: store, configStore: configStore, biometryAvailable: { biometry }, clock: clock)
    }
}
