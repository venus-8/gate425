import Foundation

/// Parent R2 fields for the AWS SDK `credential_process` JSON. No JWT.
/// `description` redacts the secret.
struct R2TemporaryCredential: Sendable, Equatable {
    /// Parent access key id from the keychain blob.
    let accessKeyId: String
    /// Parent secret access key from the keychain blob (cached in process memory for the grant).
    let secretAccessKey: String
    /// Session token stored with the profile; nil when the profile has none.
    let sessionToken: String?
    /// Grant end, RFC3339 UTC in the credential_process JSON.
    let expiration: Date

    init(accessKeyId: String, secretAccessKey: String, sessionToken: String? = nil, expiration: Date) {
        self.accessKeyId = accessKeyId
        self.secretAccessKey = secretAccessKey
        self.sessionToken = sessionToken
        self.expiration = expiration
    }

    /// AWS SDK credential_process shape. Keys and `Version` are fixed. `SessionToken` only when
    /// the profile has one.
    var credentialProcessJSON: AgentJSON {
        var object: [String: AgentJSON] = [
            "Version": .number(1),
            "AccessKeyId": .string(accessKeyId),
            "SecretAccessKey": .string(secretAccessKey),
            "Expiration": .string(expiration.formatted(.iso8601)),
        ]
        if let sessionToken { object["SessionToken"] = .string(sessionToken) }
        return .object(object)
    }

    /// UTF-8 bytes of the credential_process JSON object only (no trailing newline).
    func credentialProcessData() throws -> Data {
        try AgentJSONCoding.encode(credentialProcessJSON)
    }
}

extension R2TemporaryCredential: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "R2TemporaryCredential(accessKeyId: <redacted>, secretAccessKey: <redacted>, sessionToken: <redacted>, "
            + "expiration: \(expiration.timeIntervalSince1970))"
    }

    var debugDescription: String { description }
}
