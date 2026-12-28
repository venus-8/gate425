import Foundation

/// Display data for one imported cluster in UserDefaults. Never holds a certificate, key,
/// token, or CA — only `serverHost` for the UI. The keychain account is
/// `kubernetes-cluster.<uuid lowercase>`.
struct KubernetesClusterRecord: Codable, Equatable, Sendable, Identifiable, ProtectedRecord {
    let id: UUID
    var alias: String
    /// Host shown in Settings and catalog. Never used as the request URL.
    var serverHost: String
    var namespace: String
    var serviceAccount: String
    var keychainAccount: String
    var importedAt: Date
    var atRestMode: VaultAtRestMode

    static let keychainAccountPrefix = "kubernetes-cluster."

    static func keychainAccount(for id: UUID) -> String {
        keychainAccountPrefix + id.uuidString.lowercased()
    }

    static func isValidKeychainAccount(_ value: String, for id: UUID) -> Bool {
        value == keychainAccount(for: id)
    }

    var displayName: String { alias }

    init(
        id: UUID,
        alias: String,
        serverHost: String,
        namespace: String,
        serviceAccount: String,
        keychainAccount: String,
        importedAt: Date,
        atRestMode: VaultAtRestMode = .biometric
    ) {
        self.id = id
        self.alias = alias
        self.serverHost = serverHost
        self.namespace = namespace
        self.serviceAccount = serviceAccount
        self.keychainAccount = keychainAccount
        self.importedAt = importedAt
        self.atRestMode = atRestMode
    }

    private enum CodingKeys: String, CodingKey {
        case id, alias, serverHost, namespace, serviceAccount, keychainAccount, importedAt, atRestMode
    }

    /// Refuses a mismatched keychain account, an empty display host, or a name that is not a
    /// DNS label. An alias that no longer validates fails the decode so the store drops the row.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        serverHost = try container.decode(String.self, forKey: .serverHost)
        namespace = try container.decode(String.self, forKey: .namespace)
        serviceAccount = try container.decode(String.self, forKey: .serviceAccount)
        keychainAccount = try container.decode(String.self, forKey: .keychainAccount)
        importedAt = try container.decode(Date.self, forKey: .importedAt)
        atRestMode = try container.decodeIfPresent(VaultAtRestMode.self, forKey: .atRestMode) ?? .biometric
        guard Self.isValidKeychainAccount(keychainAccount, for: id) else {
            throw DecodingError.dataCorruptedError(
                forKey: .keychainAccount,
                in: container,
                debugDescription: "keychainAccount must be kubernetes-cluster.<uuid>"
            )
        }
        let rawAlias = try container.decode(String.self, forKey: .alias)
        guard let alias = try? VaultConfig.normalizedAlias(rawAlias) else {
            throw DecodingError.dataCorruptedError(
                forKey: .alias,
                in: container,
                debugDescription: "alias is empty or not a display alias"
            )
        }
        self.alias = alias
        guard !serverHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw DecodingError.dataCorruptedError(
                forKey: .serverHost,
                in: container,
                debugDescription: "serverHost is empty"
            )
        }
        guard (try? KubernetesCredential.dnsLabel(namespace)) != nil,
              (try? KubernetesCredential.dnsLabel(serviceAccount)) != nil
        else {
            throw DecodingError.dataCorruptedError(
                forKey: .namespace,
                in: container,
                debugDescription: "namespace or serviceAccount is not a DNS label"
            )
        }
    }
}
