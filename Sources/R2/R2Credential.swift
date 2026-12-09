import Foundation

/// Parent R2 access key for one profile. The whole value serialises to one JSON blob held in the
/// keychain. `secretAccessKey` is wiped with the grant; `description` / `debugDescription`
/// never print it or the access key id.
struct R2Credential: Sendable {
    let accessKeyId: String
    let secretAccessKey: SecretBytes
    /// Alias recorded at import, under Touch ID. Issue compares this to the label the sheet showed.
    let alias: String
    /// Optional STS-style session token. Plain `String`, not wiped; absent in blobs written
    ///
    let sessionToken: String?

    enum ValidationError: Error, Equatable, Sendable {
        case emptyAccessKeyId
        case emptySecretAccessKey
        case emptyAlias
        case invalidAlias
    }

    /// Trims every string field; refuses empties. Alias charset is `VaultConfig.normalizedAlias`.
    init(
        accessKeyId: String,
        secretAccessKey: SecretBytes,
        alias: String,
        sessionToken: String? = nil
    ) throws {
        let keyId = accessKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !keyId.isEmpty else { throw ValidationError.emptyAccessKeyId }
        guard secretAccessKey.count > 0, !secretAccessKey.isZeroed else {
            throw ValidationError.emptySecretAccessKey
        }
        self.accessKeyId = keyId
        self.secretAccessKey = secretAccessKey
        self.alias = try Self.requireAlias(alias)
        // Trimmed; blank means none.
        let token = sessionToken?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.sessionToken = (token?.isEmpty ?? true) ? nil : token
    }

    /// JSON object `{accessKeyId, secretAccessKey, alias[, sessionToken]}` as `SecretBytes`.
    func serialize() throws -> SecretBytes {
        guard let secretText = utf8String(secretAccessKey), !secretText.isEmpty else {
            throw ValidationError.emptySecretAccessKey
        }
        var object: [String: String] = [
            "accessKeyId": accessKeyId,
            "secretAccessKey": secretText,
            "alias": alias,
        ]
        if let sessionToken { object["sessionToken"] = sessionToken }
        var data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return SecretBytes.consuming(&data)
    }

    /// Inverse of `serialize`. Access key id and secret come from the blob only (never from
    /// UserDefaults).
    static func deserialize(_ blob: SecretBytes) throws -> R2Credential {
        let object: [String: Any] = try blob.withUnsafeBytes { raw in
            guard raw.count > 0,
                  let json = try JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any]
            else {
                throw R2ProviderError.malformedResponse("credential blob is not a JSON object")
            }
            return json
        }
        guard let accessKeyId = object["accessKeyId"] as? String else {
            throw R2ProviderError.malformedResponse("credential blob missing accessKeyId")
        }
        guard let secretText = object["secretAccessKey"] as? String, !secretText.isEmpty else {
            throw R2ProviderError.malformedResponse("credential blob missing secretAccessKey")
        }
        guard let alias = object["alias"] as? String else {
            throw R2ProviderError.malformedResponse("credential blob missing alias")
        }
        // Optional: a blob written before has no `sessionToken`.
        let sessionToken = object["sessionToken"] as? String
        var secretData = Data(secretText.utf8)
        let secret = SecretBytes.consuming(&secretData)
        return try R2Credential(
            accessKeyId: accessKeyId,
            secretAccessKey: secret,
            alias: alias,
            sessionToken: sessionToken
        )
    }

    /// The same credential under another alias. Shares `secretAccessKey`: wiping either copy
    /// wipes both, so a caller wipes once.
    func withAlias(_ alias: String) throws -> R2Credential {
        try R2Credential(
            accessKeyId: accessKeyId,
            secretAccessKey: secretAccessKey,
            alias: alias,
            sessionToken: sessionToken
        )
    }

    func wipeSecret() {
        secretAccessKey.wipe()
    }

    private static func requireAlias(_ alias: String) throws -> String {
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else {
                throw ValidationError.emptyAlias
            }
            return value
        } catch is ValidationError {
            throw ValidationError.emptyAlias
        } catch {
            throw ValidationError.invalidAlias
        }
    }
}

extension R2Credential: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "R2Credential(alias: \(alias), accessKeyId: <redacted>, secretAccessKey: <redacted>, sessionToken: <redacted>)"
    }

    var debugDescription: String { description }
}

private func utf8String(_ secret: SecretBytes) -> String? {
    secret.withUnsafeBytes { raw in
        guard raw.count > 0 else { return "" }
        return String(bytes: raw, encoding: .utf8)
    }
}
