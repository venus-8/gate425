import Foundation

/// Cluster list in UserDefaults under `vault.kubernetesClusters` (JSON). Display data only;
/// the credential blob lives in the keychain (`KubernetesSecretSource`). Pattern:
/// `InfisicalIdentityStore`.
struct KubernetesClusterStore: @unchecked Sendable {
    static let clustersKey = "vault.kubernetesClusters"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    enum ResolveResult: Equatable, Sendable {
        case found(KubernetesClusterRecord)
        case notConfigured
        case ambiguous
        case unknown
    }

    /// Clusters in list order. A record that does not decode is left out; the first of a
    /// repeated id or keychain account wins.
    func clusters() -> [KubernetesClusterRecord] {
        guard let data = defaults.data(forKey: Self.clustersKey),
              let decoded = try? JSONDecoder().decode([LenientRecord].self, from: data)
        else { return [] }
        var ids = Set<UUID>()
        var accounts = Set<String>()
        return decoded.compactMap(\.record).filter { record in
            guard !ids.contains(record.id), !accounts.contains(record.keychainAccount) else {
                return false
            }
            ids.insert(record.id)
            accounts.insert(record.keychainAccount)
            return true
        }
    }

    func save(_ clusters: [KubernetesClusterRecord]) {
        guard let data = try? JSONEncoder().encode(clusters) else { return }
        defaults.set(data, forKey: Self.clustersKey)
    }

    func upsert(_ record: KubernetesClusterRecord) {
        var list = clusters()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        save(list)
    }

    func remove(id: UUID) {
        save(clusters().filter { $0.id != id })
    }

    /// `selector` is a record id string or alias, case-insensitive. Empty list →
    /// `notConfigured` even when a name was passed. `nil` with exactly one cluster →
    /// that one; with several → `ambiguous`. Unknown name on a non-empty list → `unknown`.
    func resolve(_ selector: String?) -> ResolveResult {
        Self.resolve(selector, in: clusters())
    }

    static func resolve(_ selector: String?, in list: [KubernetesClusterRecord]) -> ResolveResult {
        guard !list.isEmpty else { return .notConfigured }
        guard let raw = selector?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            switch list.count {
            case 1: return .found(list[0])
            default: return .ambiguous
            }
        }
        let needle = raw.lowercased()
        if let byID = list.first(where: { $0.id.uuidString.lowercased() == needle }) {
            return .found(byID)
        }
        let byAlias = list.filter { $0.alias.lowercased() == needle }
        switch byAlias.count {
        case 0: return .unknown
        case 1: return .found(byAlias[0])
        default: return .ambiguous
        }
    }

    private struct LenientRecord: Decodable {
        let record: KubernetesClusterRecord?

        init(from decoder: Decoder) throws {
            record = try? KubernetesClusterRecord(from: decoder)
        }
    }
}
