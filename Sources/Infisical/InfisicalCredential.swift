import Foundation

/// Universal Auth credential for one Infisical machine identity. The whole value serialises to one
/// JSON blob held in the keychain. `clientSecret` is wiped with
/// grant; `description` / `debugDescription` never print it.
struct InfisicalCredential: Sendable {
    let host: InfisicalHost
    let clientId: String
    let clientSecret: SecretBytes
    let organizationSlug: String?
    /// Alias recorded at import, under Touch ID. `nil` when the identity has none, and when an
    /// older blob has no `alias` field. Issue compares this to the label the sheet showed.
    let alias: String?
    /// nil preserves full-identity access for existing imports. An empty list denies all reads.
    let allowedSecrets: [InfisicalSecretLocation]?

    enum ValidationError: Error, Equatable, Sendable {
        case emptyClientId
        case emptyClientSecret
        case invalidAllowedSecrets
    }

    /// Trims `clientId`, `organizationSlug` and `alias`; empty slug or alias → `nil`. Refuses
    /// empty id or secret. Alias charset is the importer's (`VaultConfig.normalizedAlias`).
    init(
        host: InfisicalHost,
        clientId: String,
        clientSecret: SecretBytes,
        organizationSlug: String?,
        alias: String? = nil,
        allowedSecrets: [InfisicalSecretLocation]? = nil
    ) throws {
        let id = clientId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty else { throw ValidationError.emptyClientId }
        guard clientSecret.count > 0, !clientSecret.isZeroed else { throw ValidationError.emptyClientSecret }
        guard allowedSecrets?.allSatisfy(\.isValid) != false else {
            throw ValidationError.invalidAllowedSecrets
        }
        let slug = organizationSlug?.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAlias = alias?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.host = host
        self.clientId = id
        self.clientSecret = clientSecret
        self.organizationSlug = (slug?.isEmpty == false) ? slug : nil
        self.alias = (trimmedAlias?.isEmpty == false) ? trimmedAlias : nil
        self.allowedSecrets = allowedSecrets
    }

    /// JSON containing the Universal Auth fields and optional alias and allowed secrets.
    /// `alias` is omitted when nil so a blob written before the field still round-trips.
    func serialize() throws -> SecretBytes {
        guard let secretText = utf8String(clientSecret), !secretText.isEmpty else {
            throw ValidationError.emptyClientSecret
        }
        var object: [String: Any] = [
            "host": host.url.absoluteString,
            "clientId": clientId,
        ]
        if let organizationSlug {
            object["organizationSlug"] = organizationSlug
        }
        if let alias {
            object["alias"] = alias
        }
        if let allowedSecrets {
            // Older versions cannot enforce the list. Their reader requires `clientSecret`.
            object["restrictedClientSecret"] = secretText
            object["allowedSecrets"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(allowedSecrets))
        } else {
            object["clientSecret"] = secretText
        }
        var data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return SecretBytes.consuming(&data)
    }

    /// Inverse of `serialize`. Host and secrets come from the blob only (never from UserDefaults).
    static func deserialize(_ blob: SecretBytes) throws -> InfisicalCredential {
        let object: [String: Any] = try blob.withUnsafeBytes { raw in
            guard raw.count > 0,
                  let json = try JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any]
            else {
                throw InfisicalProviderError.malformedResponse("credential blob is not a JSON object")
            }
            return json
        }
        guard let hostRaw = object["host"] as? String else {
            throw InfisicalProviderError.malformedResponse("credential blob missing host")
        }
        guard let clientId = object["clientId"] as? String else {
            throw InfisicalProviderError.malformedResponse("credential blob missing clientId")
        }
        let slug = object["organizationSlug"] as? String
        // Missing or empty `alias` is nil (blobs written before the field had none).
        let alias = object["alias"] as? String
        let allowedSecrets: [InfisicalSecretLocation]?
        if let rawRules = object["allowedSecrets"] {
            guard let rules = rawRules as? [[String: String]] else {
                throw ValidationError.invalidAllowedSecrets
            }
            allowedSecrets = try JSONDecoder().decode(
                [InfisicalSecretLocation].self,
                from: JSONSerialization.data(withJSONObject: rules)
            )
        } else {
            allowedSecrets = nil
        }
        let secretField = allowedSecrets == nil ? "clientSecret" : "restrictedClientSecret"
        guard let secretText = object[secretField] as? String, !secretText.isEmpty else {
            throw InfisicalProviderError.malformedResponse("credential blob missing client secret")
        }
        var secretData = Data(secretText.utf8)
        let secret = SecretBytes.consuming(&secretData)
        let host = try InfisicalHost.parse(hostRaw)
        return try InfisicalCredential(
            host: host,
            clientId: clientId,
            clientSecret: secret,
            organizationSlug: slug,
            alias: alias,
            allowedSecrets: allowedSecrets
        )
    }

    /// The same credential under another alias (Rename). Shares `clientSecret`: wiping
    /// either copy wipes both, so a caller wipes once.
    func withAlias(_ alias: String?) throws -> InfisicalCredential {
        try InfisicalCredential(
            host: host,
            clientId: clientId,
            clientSecret: clientSecret,
            organizationSlug: organizationSlug,
            alias: alias,
            allowedSecrets: allowedSecrets
        )
    }

    func withAllowedSecrets(_ allowedSecrets: [InfisicalSecretLocation]?) throws -> InfisicalCredential {
        try InfisicalCredential(
            host: host,
            clientId: clientId,
            clientSecret: clientSecret,
            organizationSlug: organizationSlug,
            alias: alias,
            allowedSecrets: allowedSecrets
        )
    }

    func wipeSecret() {
        clientSecret.wipe()
    }
}

extension InfisicalCredential: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "InfisicalCredential(host: \(host.displayString), clientId: \(clientId), "
            + "organizationSlug: \(organizationSlug ?? "nil"), alias: \(alias ?? "nil"), clientSecret: <redacted>)"
    }

    var debugDescription: String { description }
}

private func utf8String(_ secret: SecretBytes) -> String? {
    secret.withUnsafeBytes { raw in
        guard raw.count > 0 else { return "" }
        return String(bytes: raw, encoding: .utf8)
    }
}
