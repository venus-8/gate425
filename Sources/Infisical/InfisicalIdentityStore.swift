import Foundation

/// Infisical identity list in UserDefaults under `vault.infisicalIdentities` (JSON). Display data
/// only; the credential blob lives in the keychain (`InfisicalSecretSource`). Pattern:
/// `VaultConfigStore`.
struct InfisicalIdentityStore: @unchecked Sendable {
    static let identitiesKey = "vault.infisicalIdentities"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Outcome of `resolve(_:)`: identity selector → one record, or why none.
    enum ResolveResult: Equatable, Sendable {
        case found(InfisicalIdentityRecord)
        case notConfigured
        case ambiguous
        case unknown
    }

    /// Identities in list order. A record that does not decode is left out; the first of a
    /// repeated id or keychain account wins.
    func identities() -> [InfisicalIdentityRecord] {
        guard let data = defaults.data(forKey: Self.identitiesKey),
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

    func save(_ identities: [InfisicalIdentityRecord]) {
        guard let data = try? JSONEncoder().encode(identities) else { return }
        defaults.set(data, forKey: Self.identitiesKey)
    }

    /// Replaces the record with the same id in place, or appends it.
    func upsert(_ record: InfisicalIdentityRecord) {
        var list = identities()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        save(list)
    }

    func remove(id: UUID) {
        save(identities().filter { $0.id != id })
    }

    /// `selector` is a record id string or `displayName`, case-insensitive. `nil` with exactly one
    /// identity → that one; with zero → `notConfigured`; with several → `ambiguous`. Unknown
    /// selector → `unknown`.
    func resolve(_ selector: String?) -> ResolveResult {
        Self.resolve(selector, in: identities())
    }

    /// Same rules as `resolve(_:)` against a list the caller already loaded. The broker uses this
    /// so a test list is not the owner's UserDefaults.
    static func resolve(_ selector: String?, in list: [InfisicalIdentityRecord]) -> ResolveResult {
        guard let raw = selector?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            switch list.count {
            case 0: return .notConfigured
            case 1: return .found(list[0])
            default: return .ambiguous
            }
        }
        let needle = raw.lowercased()
        if let byID = list.first(where: { $0.id.uuidString.lowercased() == needle }) {
            return .found(byID)
        }
        let byName = list.filter { $0.displayName.lowercased() == needle }
        switch byName.count {
        case 0: return .unknown
        case 1: return .found(byName[0])
        default: return .ambiguous
        }
    }

    private struct LenientRecord: Decodable {
        let record: InfisicalIdentityRecord?

        init(from decoder: Decoder) throws {
            record = try? InfisicalIdentityRecord(from: decoder)
        }
    }
}
