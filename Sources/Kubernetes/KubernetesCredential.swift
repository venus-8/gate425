import Foundation

/// One imported cluster: the API server, the CA, the namespace and ServiceAccount named at
/// import, the alias, and exactly one master (client certificate + key, or a bearer token).
/// The whole value is one keychain JSON blob ("What is stored where"). The key
/// or the token is `SecretBytes`, wiped with the grant, and absent from `description`.
struct KubernetesCredential: Sendable {
    let server: KubernetesHost
    /// Canonical base64 of the CA PEM (no whitespace). Public.
    let caData: String
    let namespace: String
    let serviceAccount: String
    let alias: String
    let master: Master

    enum Master: Sendable {
        case clientCertificate(certificatePEM: Data, keyPEM: SecretBytes)
        case bearer(SecretBytes)
    }

    enum ValidationError: Error, Equatable, Sendable {
        case invalidName
        case emptyAlias
        case invalidAlias
        case emptyCA
        case missingMaster
        case bothMasters
        case emptySecret
    }

    /// DNS-1123 label: the namespace and the ServiceAccount name. A slash or a dot would
    /// change the TokenRequest path.
    static func dnsLabel(_ raw: String) throws -> String {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...63).contains(value.utf8.count) else { throw ValidationError.invalidName }
        let scalars = Array(value.unicodeScalars)
        func ok(_ scalar: Unicode.Scalar) -> Bool {
            switch scalar {
            case "a"..."z", "0"..."9", "-": true
            default: false
            }
        }
        guard let first = scalars.first, let last = scalars.last, ok(first), ok(last),
              first != "-", last != "-", scalars.allSatisfy(ok)
        else { throw ValidationError.invalidName }
        return value
    }

    init(
        server: KubernetesHost,
        caPEM: Data,
        namespace: String,
        serviceAccount: String,
        alias: String,
        master: Master
    ) throws {
        let caBytes = try KubernetesCertificatePEM.ders(in: caPEM, allowMany: true)
        guard !caBytes.isEmpty else { throw ValidationError.emptyCA }
        switch master {
        case .clientCertificate(let certificatePEM, let keyPEM):
            _ = try KubernetesCertificatePEM.ders(in: certificatePEM, allowMany: false)
            let parsed = try KubernetesPrivateKeyPEM.parse(keyPEM)
            parsed.wipe()
            guard !keyPEM.isZeroed, keyPEM.count > 0 else { throw ValidationError.emptySecret }
        case .bearer(let token):
            guard token.count > 0, !token.isZeroed else { throw ValidationError.emptySecret }
            guard token.withUnsafeBytes({ String(bytes: $0, encoding: .utf8) }) != nil else {
                throw ValidationError.emptySecret
            }
        }
        self.server = server
        self.caData = caPEM.base64EncodedString()
        self.namespace = try Self.dnsLabel(namespace)
        self.serviceAccount = try Self.dnsLabel(serviceAccount)
        self.alias = try Self.requireAlias(alias)
        self.master = master
    }

    func serialize() throws -> SecretBytes {
        var object: [String: String] = [
            "server": server.url.absoluteString,
            "caData": caData,
            "namespace": namespace,
            "serviceAccount": serviceAccount,
            "alias": alias,
        ]
        switch master {
        case .clientCertificate(let certificatePEM, let keyPEM):
            object["clientCertificateData"] = certificatePEM.base64EncodedString()
            object["clientKeyData"] = try utf8(keyPEM).base64Data
        case .bearer(let token):
            object["token"] = try utf8(token).text
        }
        var data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return SecretBytes.consuming(&data)
    }

    static func deserialize(_ blob: SecretBytes) throws -> KubernetesCredential {
        let object: [String: Any] = try blob.withUnsafeBytes { raw in
            guard raw.count > 0,
                  let json = try JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any]
            else { throw KubernetesProviderError.malformedResponse("credential blob is not a JSON object") }
            return json
        }
        let allowed: Set<String> = [
            "server", "caData", "namespace", "serviceAccount", "alias",
            "clientCertificateData", "clientKeyData", "token",
        ]
        guard Set(object.keys).isSubset(of: allowed) else {
            throw KubernetesProviderError.malformedResponse("credential blob has an unexpected field")
        }
        guard let serverRaw = object["server"] as? String,
              let caData = object["caData"] as? String,
              let namespace = object["namespace"] as? String,
              let serviceAccount = object["serviceAccount"] as? String,
              let alias = object["alias"] as? String
        else { throw KubernetesProviderError.malformedResponse("credential blob is missing a field") }
        guard let caPEM = Data(base64Encoded: caData) else {
            throw KubernetesProviderError.malformedResponse("credential blob CA is not base64")
        }
        let hasCert = object["clientCertificateData"] != nil || object["clientKeyData"] != nil
        let hasToken = object["token"] != nil
        if hasCert && hasToken { throw ValidationError.bothMasters }
        let master: Master
        if let certificateData = object["clientCertificateData"] as? String,
           let keyData = object["clientKeyData"] as? String
        {
            guard let certificatePEM = Data(base64Encoded: certificateData) else {
                throw KubernetesProviderError.malformedResponse("credential blob certificate is not base64")
            }
            guard let keyDecoded = Data(base64Encoded: keyData) else {
                throw KubernetesProviderError.malformedResponse("credential blob key is not base64")
            }
            var keyCopy = keyDecoded
            let keyPEM = SecretBytes.consuming(&keyCopy)
            master = .clientCertificate(certificatePEM: certificatePEM, keyPEM: keyPEM)
        } else if hasCert {
            throw ValidationError.missingMaster
        } else if let token = object["token"] as? String, !token.isEmpty {
            var tokenData = Data(token.utf8)
            master = .bearer(SecretBytes.consuming(&tokenData))
        } else {
            throw ValidationError.missingMaster
        }
        let server = try KubernetesHost.parse(serverRaw)
        return try KubernetesCredential(
            server: server,
            caPEM: caPEM,
            namespace: namespace,
            serviceAccount: serviceAccount,
            alias: alias,
            master: master
        )
    }

    /// The same credential under another alias (Rename), validated like an import's.
    /// Shares the master's `SecretBytes`: wiping either copy wipes both, so a caller wipes once.
    func withAlias(_ alias: String) throws -> KubernetesCredential {
        guard let caPEM else { throw KubernetesProviderError.malformedResponse("credential blob CA is not base64") }
        return try KubernetesCredential(
            server: server,
            caPEM: caPEM,
            namespace: namespace,
            serviceAccount: serviceAccount,
            alias: alias,
            master: master
        )
    }

    func wipeSecret() {
        switch master {
        case .clientCertificate(_, let keyPEM): keyPEM.wipe()
        case .bearer(let token): token.wipe()
        }
    }

    var caPEM: Data? { Data(base64Encoded: caData) }

    private static func requireAlias(_ alias: String) throws -> String {
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else { throw ValidationError.emptyAlias }
            return value
        } catch is ValidationError {
            throw ValidationError.emptyAlias
        } catch {
            throw ValidationError.invalidAlias
        }
    }
}

extension KubernetesCredential: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "KubernetesCredential(server: \(server.displayString), namespace: \(namespace), "
            + "serviceAccount: \(serviceAccount), alias: \(alias), master: <redacted>)"
    }

    var debugDescription: String { description }
}

private struct UTF8Secret {
    let text: String
    var base64Data: String { Data(text.utf8).base64EncodedString() }
}

private func utf8(_ secret: SecretBytes) throws -> UTF8Secret {
    try secret.withUnsafeBytes { raw in
        guard raw.count > 0, let text = String(bytes: raw, encoding: .utf8), !text.isEmpty else {
            throw KubernetesCredential.ValidationError.emptySecret
        }
        return UTF8Secret(text: text)
    }
}
